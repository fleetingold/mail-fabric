// Windows named-pipe DACL construction and live verification.
//
// A pipe created with a NULL SECURITY_ATTRIBUTES inherits the process default
// DACL, which on a normal desktop grants Everyone read access (and may grant
// anonymous/network logons). This module builds an explicit, protected DACL
// that grants full control only to LOCAL SYSTEM and the current user:
//
//   O:<user>G:<user>D:P(A;;GA;;;SY)(A;;GA;;;<user>)
//
// `D:P` sets SE_DACL_PROTECTED, so no inherited ACE can ever widen it. Everyone
// (S-1-1-0) and ANONYMOUS LOGON (S-1-5-7) are absent and therefore denied.
// There is deliberately no deny ACE for Everyone: an explicit deny would also
// deny the current user and SYSTEM. Any failure to build the descriptor fails
// the listener; this module never falls back to the default DACL.
//
// `read_live_dacl` queries the security descriptor attached to the live pipe
// object with GetSecurityInfo and walks its ACL, so tests verify the DACL the
// kernel actually applied rather than the SDDL string this process intended.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const SDDL_REVISION_1: u32 = 1;
pub(crate) const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

#[cfg(test)]
const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
#[cfg(test)]
const SE_KERNEL_OBJECT: u32 = 6;
#[cfg(test)]
const DACL_SECURITY_INFORMATION: u32 = 0x0004;
#[cfg(test)]
const SE_DACL_PROTECTED: u16 = 0x1000;
#[cfg(test)]
pub(crate) const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
#[cfg(test)]
pub(crate) const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// SDDL `GA` is mapped to the pipe's concrete full-control mask
/// (FILE_ALL_ACCESS = 0x1F01FF) when the descriptor is created.
#[cfg(test)]
pub(crate) const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

#[repr(C)]
pub(crate) struct SecurityAttributes {
    length: u32,
    security_descriptor: *mut c_void,
    inherit_handle: i32,
}

#[cfg(test)]
#[repr(C)]
struct AclSizeInformation {
    ace_count: u32,
    acl_bytes_in_use: u32,
    acl_bytes_free: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, text: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

#[cfg(test)]
#[link(name = "advapi32")]
extern "system" {
    fn GetSecurityInfo(
        handle: *mut c_void,
        object_type: u32,
        security_information: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn GetSecurityDescriptorDacl(
        descriptor: *mut c_void,
        present: *mut i32,
        dacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn GetAclInformation(
        acl: *mut c_void,
        information: *mut c_void,
        length: u32,
        class: u32,
    ) -> i32;
    fn GetAce(acl: *mut c_void, index: u32, ace: *mut *mut c_void) -> i32;
}

fn wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

fn sid_to_string(sid: *mut c_void) -> io::Result<String> {
    let mut text: *mut u16 = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut text) };
    if ok == 0 || text.is_null() {
        return Err(last_error());
    }
    let mut length = 0usize;
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
    }
    let units = unsafe { std::slice::from_raw_parts(text, length) };
    let value = String::from_utf16_lossy(units);
    unsafe {
        LocalFree(text as *mut c_void);
    }
    Ok(value)
}

pub(crate) fn current_user_sid() -> io::Result<String> {
    let mut token: *mut c_void = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return Err(last_error());
    }
    let result = (|| {
        let mut needed = 0u32;
        unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "token user information has zero length",
            ));
        }
        // TOKEN_USER starts with a pointer; keep the buffer pointer-aligned.
        let words = (needed as usize + std::mem::size_of::<usize>() - 1)
            / std::mem::size_of::<usize>();
        let mut buffer = vec![0usize; words];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buffer.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        let sid = unsafe { *(buffer.as_ptr() as *const *mut c_void) };
        if sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "token user SID is null",
            ));
        }
        sid_to_string(sid)
    })();
    unsafe {
        CloseHandle(token);
    }
    result
}

pub(crate) fn sddl_for_user(user_sid: &str) -> String {
    let mut dacl = String::from("(A;;GA;;;SY)");
    if user_sid != LOCAL_SYSTEM_SID {
        dacl.push_str(&format!("(A;;GA;;;{user_sid})"));
    }
    format!("O:{user_sid}G:{user_sid}D:P{dacl}")
}

/// An owned security descriptor plus the SDDL it was built from. The descriptor
/// is reused for every pipe instance and freed only when the last Arc drops.
pub(crate) struct PipeSecurity {
    descriptor: *mut c_void,
    #[cfg(test)]
    user_sid: String,
    #[cfg(test)]
    sddl: String,
}

// The descriptor is immutable after construction and LocalAlloc memory is
// process-wide; the pointer is safe to share with the accept thread.
unsafe impl Send for PipeSecurity {}
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    pub(crate) fn new() -> io::Result<Self> {
        let user_sid = current_user_sid()?;
        let sddl = sddl_for_user(&user_sid);
        let text = wide(&sddl);
        let mut descriptor: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("cannot build named-pipe security descriptor {sddl:?}: {}", last_error()),
            ));
        }
        Ok(Self {
            descriptor,
            #[cfg(test)]
            user_sid,
            #[cfg(test)]
            sddl,
        })
    }

    #[cfg(test)]
    pub(crate) fn user_sid(&self) -> &str {
        &self.user_sid
    }

    #[cfg(test)]
    pub(crate) fn sddl(&self) -> &str {
        &self.sddl
    }

    /// Build the SECURITY_ATTRIBUTES value handed to CreateNamedPipeW. The
    /// caller must keep the returned value alive (and unmodified) for the
    /// duration of the CreateNamedPipeW call.
    pub(crate) fn attributes(&self) -> SecurityAttributes {
        SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: self.descriptor,
            inherit_handle: 0,
        }
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        if !self.descriptor.is_null() {
            unsafe {
                LocalFree(self.descriptor);
            }
            self.descriptor = ptr::null_mut();
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AceEntry {
    pub ace_type: u8,
    pub mask: u32,
    pub sid: String,
}

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct LiveDacl {
    pub protected: bool,
    pub entries: Vec<AceEntry>,
}

/// Read the DACL the kernel actually attached to a live pipe handle.
#[cfg(test)]
pub(crate) fn read_live_dacl(handle: *mut c_void) -> io::Result<LiveDacl> {
    if handle.is_null() || handle as isize == -1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "live DACL query needs a valid pipe handle",
        ));
    }
    let mut descriptor: *mut c_void = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let result = (|| {
        // SECURITY_DESCRIPTOR: Revision (u8), Sbz1 (u8), Control (u16).
        let control = unsafe { *(descriptor.add(2) as *const u16) };
        let protected = control & SE_DACL_PROTECTED != 0;
        let mut present = 0i32;
        let mut dacl: *mut c_void = ptr::null_mut();
        let mut defaulted = 0i32;
        let ok = unsafe {
            GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
        };
        if ok == 0 {
            return Err(last_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "live pipe has no DACL",
            ));
        }
        let mut size = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        let ok = unsafe {
            GetAclInformation(
                dacl,
                &mut size as *mut AclSizeInformation as *mut c_void,
                std::mem::size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        let mut entries = Vec::with_capacity(size.ace_count as usize);
        for index in 0..size.ace_count {
            let mut ace: *mut c_void = ptr::null_mut();
            let ok = unsafe { GetAce(dacl, index, &mut ace) };
            if ok == 0 || ace.is_null() {
                return Err(last_error());
            }
            let bytes = ace as *const u8;
            let ace_type = unsafe { *bytes };
            let mask = unsafe { *(bytes.add(4) as *const u32) };
            // ACCESS_ALLOWED_ACE / ACCESS_DENIED_ACE place SidStart at offset 8.
            let sid_pointer = unsafe { bytes.add(8) as *mut c_void };
            let sid = sid_to_string(sid_pointer)?;
            entries.push(AceEntry {
                ace_type,
                mask,
                sid,
            });
        }
        Ok(LiveDacl { protected, entries })
    })();
    unsafe {
        LocalFree(descriptor);
    }
    result
}

// ---------------------------------------------------------------------------
// SDDL unit tests (no kernel object needed)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const USER_SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    #[test]
    fn sddl_is_protected_and_least_privilege() {
        let sddl = sddl_for_user(USER_SID);
        assert_eq!(
            sddl,
            format!("O:{USER_SID}G:{USER_SID}D:P(A;;GA;;;SY)(A;;GA;;;{USER_SID})")
        );
        for broad in [";;;WD)", ";;;AN)", ";;;BU)", ";;;AU)"] {
            assert!(!sddl.contains(broad), "SDDL {sddl:?} grants broad SID {broad}");
        }
    }

    #[test]
    fn sddl_for_system_has_one_ace() {
        let sddl = sddl_for_user(LOCAL_SYSTEM_SID);
        assert_eq!(sddl, "O:S-1-5-18G:S-1-5-18D:P(A;;GA;;;SY)");
        assert_eq!(sddl.matches("(A;;GA;;;").count(), 1);
    }

    #[test]
    fn current_user_sid_is_resolved() {
        let sid = current_user_sid().expect("current user SID");
        assert!(sid.starts_with("S-1-"), "unexpected SID {sid}");
        let security = PipeSecurity::new().expect("pipe security descriptor");
        assert!(security.sddl().contains(&format!(";;;{sid})")) || sid == LOCAL_SYSTEM_SID);
        assert!(security.sddl().contains("D:P"));
    }
}
