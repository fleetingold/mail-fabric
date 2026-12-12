// POSIX AF_UNIX transport for the Rust implementation. As with the named pipe,
// this module owns only the byte stream; the frozen frame/hello/trust/journal
// layers are shared with the TCP bindings. TLS is not layered over a Unix
// socket (there is no TLS record layer defined for it in the profile).

use std::io::{self, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
use std::time::Duration;

use super::stream::ReadWrite;
use super::{Error, Result};

pub struct UnixStream {
    inner: StdUnixStream,
}

impl Read for UnixStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Write for UnixStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl ReadWrite for UnixStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }

    fn shutdown(&mut self) {
        let _ = self.inner.shutdown(std::net::Shutdown::Both);
    }
}

pub struct UnixListener {
    inner: StdUnixListener,
    path: String,
}

pub fn listen(path: &str) -> Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(Error::proto(format!(
                    "unix socket path exists and is not a socket: {path}"
                )));
            }
            std::fs::remove_file(path).map_err(|err| {
                Error::new("E_UNAVAILABLE", format!("cannot remove stale unix socket: {err}"))
            })?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(Error::new(
                "E_UNAVAILABLE",
                format!("cannot inspect unix socket path: {err}"),
            ))
        }
    }
    let inner = StdUnixListener::bind(path)
        .map_err(|err| Error::new("E_UNAVAILABLE", format!("cannot bind unix socket: {err}")))?;
    Ok(UnixListener {
        inner,
        path: path.to_string(),
    })
}

impl UnixListener {
    pub fn accept(&mut self) -> Result<UnixStream> {
        let (stream, _) = self
            .inner
            .accept()
            .map_err(|err| Error::new("E_UNAVAILABLE", format!("unix accept failed: {err}")))?;
        Ok(UnixStream { inner: stream })
    }
}

impl Drop for UnixListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn connect(path: &str, timeout: Duration) -> Result<UnixStream> {
    let _ = timeout;
    let stream = StdUnixStream::connect(path).map_err(|err| {
        Error::new(
            "E_UNAVAILABLE",
            format!("cannot connect to unix socket {path}: {err}"),
        )
    })?;
    Ok(UnixStream { inner: stream })
}
