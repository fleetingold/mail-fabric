// Windows named-pipe transport for the Rust implementation. The byte stream is
// the only thing this module owns; the frozen mf/0 frame/hello/envelope/ack,
// certificate/SAK admission and the one-fsync journal are layered above it by
// `stream.rs` and `server.rs`, exactly as for the other bindings.
//
// The listener creates every instance with an explicit, protected DACL that
// grants full control only to LOCAL SYSTEM and the current user (see
// `pipe_acl_windows.rs`); Everyone and ANONYMOUS LOGON are absent, inherited
// ACEs are disabled, and PIPE_REJECT_REMOTE_CLIENTS is kept. A failure to build
// the descriptor fails the listener instead of falling back to the process
// default DACL.
//
// Scope limits match the Node/Go bindings: byte-mode pipe, no TLS over the
// pipe. Read/write deadlines are no-ops because synchronous ReadFile/WriteFile
// cannot be cancelled by a deadline; the transport protocol itself is
// request/ack and does not depend on deadlines. Windows caps one pipe name at
// 255 instances, so 1000-connection benches remain NOT_IMPLEMENTED rather than
// approximated.

use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::pipe_acl_windows::PipeSecurity;
use super::stream::ReadWrite;
use super::{Error, Result};

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_NO_DATA: u32 = 232;
const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
const ERROR_PIPE_CONNECTED: u32 = 535;

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer_size: u32,
        in_buffer_size: u32,
        default_timeout: u32,
        security_attributes: *mut c_void,
    ) -> *mut c_void;
    fn ConnectNamedPipe(handle: *mut c_void, overlapped: *mut c_void) -> i32;
    fn CreateFileW(
        name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: *mut c_void,
    ) -> *mut c_void;
    fn ReadFile(
        handle: *mut c_void,
        buffer: *mut u8,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        handle: *mut c_void,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

fn wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

fn last_error_code() -> u32 {
    unsafe { GetLastError() }
}



fn invalid_handle(handle: *mut c_void) -> bool {
    handle.is_null() || handle as isize == -1
}

struct Handle(*mut c_void);

// The raw pipe handle is only used from the owning connection thread; moving it
// between threads is safe and required for the accept loop.
unsafe impl Send for Handle {}

impl Handle {
    fn is_valid(&self) -> bool {
        !invalid_handle(self.0)
    }

    fn close(&mut self) {
        if self.is_valid() {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct PipeStream {
    handle: Handle,
}

impl PipeStream {
    fn new(handle: *mut c_void) -> Self {
        Self {
            handle: Handle(handle),
        }
    }
}

impl Read for PipeStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut read = 0u32;
        let ok = unsafe {
            ReadFile(
                self.handle.0,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let code = last_error_code();
            if matches!(
                code,
                ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA | ERROR_INVALID_HANDLE
            ) {
                return Ok(0);
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(read as usize)
    }
}

impl Write for PipeStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                self.handle.0,
                buffer.as_ptr(),
                buffer.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let code = last_error_code();
            if matches!(code, ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "named pipe closed"));
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ReadWrite for PipeStream {
    fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn shutdown(&mut self) {
        self.handle.close();
    }
}

fn create_instance(name: &str, security: &PipeSecurity) -> io::Result<Handle> {
    let path = wide(&pipe_path(name));
    let mut attributes = security.attributes();
    let handle = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &mut attributes as *mut _ as *mut c_void,
        )
    };
    if invalid_handle(handle) {
        return Err(io::Error::from_raw_os_error(last_error_code() as i32));
    }
    Ok(Handle(handle))
}

fn connect(handle: &Handle) -> io::Result<()> {
    let ok = unsafe { ConnectNamedPipe(handle.0, std::ptr::null_mut()) };
    if ok != 0 {
        return Ok(());
    }
    let code = last_error_code();
    if code == ERROR_PIPE_CONNECTED {
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(code as i32))
}

pub struct PipeListener {
    name: String,
    receiver: Receiver<PipeStream>,
    closed: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

pub fn listen(name: &str) -> Result<PipeListener> {
    let security = Arc::new(
        PipeSecurity::new()
            .map_err(|err| Error::new("E_UNAVAILABLE", format!("named pipe DACL: {err}")))?,
    );
    let first = create_instance(name, &security)
        .map_err(|err| Error::new("E_UNAVAILABLE", format!("named pipe listener: {err}")))?;
    let (sender, receiver) = mpsc::channel();
    let closed = Arc::new(AtomicBool::new(false));
    let thread_closed = closed.clone();
    let thread_name = name.to_string();
    let thread = thread::Builder::new()
        .name(format!("mf-rust-pipe-{name}"))
        .spawn(move || accept_loop(thread_name, first, sender, thread_closed, security))
        .map_err(|err| Error::new("E_INTERNAL", format!("cannot spawn pipe acceptor: {err}")))?;
    Ok(PipeListener {
        name: name.to_string(),
        receiver,
        closed,
        thread: Some(thread),
    })
}

fn next_instance(
    name: &str,
    closed: &AtomicBool,
    security: &PipeSecurity,
) -> Option<Handle> {
    loop {
        if closed.load(Ordering::SeqCst) {
            return None;
        }
        match create_instance(name, security) {
            Ok(handle) => return Some(handle),
            Err(err) => {
                let code = err.raw_os_error().unwrap_or(0) as u32;
                if code == ERROR_PIPE_BUSY || code == ERROR_ACCESS_DENIED {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                return None;
            }
        }
    }
}

fn accept_loop(
    name: String,
    first: Handle,
    sender: Sender<PipeStream>,
    closed: Arc<AtomicBool>,
    security: Arc<PipeSecurity>,
) {
    let mut current = first;
    loop {
        if closed.load(Ordering::SeqCst) {
            break;
        }
        if connect(&current).is_err() {
            break;
        }
        let stream = PipeStream::new(current.0);
        // Ownership of the raw handle moved into `stream`; the local `current`
        // must not close it again. `next_instance` produces the next pending
        // instance before the handoff so a client never sees a listen gap.
        current.0 = std::ptr::null_mut();
        let next = next_instance(&name, &closed, &security);
        if sender.send(stream).is_err() {
            break;
        }
        match next {
            Some(handle) => current = handle,
            None => break,
        }
    }
    // `current` is closed by dropping the Handle wrapper here.
}

impl PipeListener {
    pub fn accept(&mut self) -> Result<PipeStream> {
        self.receiver
            .recv()
            .map_err(|_| Error::new("E_UNAVAILABLE", "named pipe listener is closed"))
    }

    pub fn close(&mut self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // A synchronous ConnectNamedPipe cannot be cancelled. Dialing the pipe
        // once wakes the accept loop with a dummy connection, which is dropped.
        if let Ok(dummy) = dial(&self.name, Duration::from_millis(500)) {
            drop(dummy);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for PipeListener {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn dial(name: &str, timeout: Duration) -> Result<PipeStream> {
    let path = wide(&pipe_path(name));
    let deadline = Instant::now() + timeout;
    loop {
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if !invalid_handle(handle) {
            return Ok(PipeStream::new(handle));
        }
        let code = last_error_code();
        if code != ERROR_PIPE_BUSY && code != ERROR_FILE_NOT_FOUND {
            return Err(Error::new(
                "E_UNAVAILABLE",
                format!(
                    "cannot open named pipe {name:?}: {}",
                    io::Error::from_raw_os_error(code as i32)
                ),
            ));
        }
        if Instant::now() >= deadline {
            return Err(Error::new(
                "E_UNAVAILABLE",
                format!("dial named pipe {name:?}: timeout after {timeout:?}"),
            ));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(test)]
mod tests {
    use crate::transport::pipe_acl_windows::{
        read_live_dacl, ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_ALL_ACCESS,
        LOCAL_SYSTEM_SID,
    };
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_NAME: AtomicUsize = AtomicUsize::new(0);

    fn unique_name(label: &str) -> String {
        format!(
            "mf-rust-{label}-{}-{}",
            std::process::id(),
            NEXT_NAME.fetch_add(1, Ordering::SeqCst)
        )
    }

    #[test]
    fn live_dacl_grants_only_system_and_current_user() {
        let name = unique_name("acl");
        let security = PipeSecurity::new().expect("pipe security descriptor");
        let handle = create_instance(&name, &security).expect("pipe instance");
        let live = read_live_dacl(handle.0).expect("live DACL");
        drop(handle);

        assert!(
            live.protected,
            "pipe DACL is not protected; inherited ACEs could grant Everyone"
        );
        let user = security.user_sid();
        let expected = if user == LOCAL_SYSTEM_SID { 1 } else { 2 };
        assert_eq!(
            live.entries.len(),
            expected,
            "unexpected ACE count: {:?}",
            live.entries
        );
        for entry in &live.entries {
            assert_eq!(
                entry.ace_type, ACCESS_ALLOWED_ACE_TYPE,
                "unexpected ACE type in {}",
                entry.sid
            );
            assert_eq!(
                entry.mask & FILE_ALL_ACCESS, FILE_ALL_ACCESS,
                "ACE {} does not grant full control (mask {:#x})",
                entry.sid, entry.mask
            );
            assert!(
                entry.sid == LOCAL_SYSTEM_SID || entry.sid == user,
                "DACL grants unexpected SID {} (user {}, system {})",
                entry.sid,
                user,
                LOCAL_SYSTEM_SID
            );
        }
        assert!(
            live.entries
                .iter()
                .all(|entry| entry.ace_type != ACCESS_DENIED_ACE_TYPE),
            "unexpected deny ACE in the pipe DACL"
        );
        assert!(live.entries.iter().any(|entry| entry.sid == LOCAL_SYSTEM_SID));
        assert!(live.entries.iter().any(|entry| entry.sid == user));
        for broad in ["S-1-1-0", "S-1-5-7", "S-1-5-32-544"] {
            assert!(
                !live.entries.iter().any(|entry| entry.sid == broad),
                "live DACL grants {broad}"
            );
        }
    }

    #[test]
    fn acl_does_not_break_loopback_roundtrip() {
        let name = unique_name("loop");
        let mut listener = listen(&name).expect("listener with explicit DACL");
        let mut client = dial(&name, Duration::from_secs(2)).expect("loopback dial");
        let mut server = listener.accept().expect("accepted connection");

        let live = read_live_dacl(client.handle.0).expect("live client-side DACL");
        assert!(live.protected);
        assert!(live.entries.iter().any(|entry| entry.sid == LOCAL_SYSTEM_SID));

        client.write_all(b"ping").expect("client write");
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).expect("server read");
        assert_eq!(&buf, b"ping");
        server.write_all(b"pong").expect("server write");
        client.read_exact(&mut buf).expect("client read");
        assert_eq!(&buf, b"pong");

        client.shutdown();
        server.shutdown();
        listener.close();
    }
}
