//! Windows process-token SID lookup and owner-only `SecurityDescriptor` construction.
//!
//! Listed in `.cargo/windows-only` so Linux mutation shards skip it and the Windows mutation job
//! tests it natively.

#![cfg(windows)]

use std::io;
use std::mem::size_of;

use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use widestring::{U16CStr, U16CString};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::security::windows_pipe_sddl;

struct TokenHandle(HANDLE);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` was opened by `OpenProcessToken` and is closed exactly once here.
        unsafe { CloseHandle(self.0) };
    }
}

/// RAII guard for Win32 heap allocations freed via `LocalFree` (e.g., `GetSecurityInfo`
/// descriptors and `ConvertSidToStringSidW` buffers).
pub(crate) struct LocalMem(pub(crate) HLOCAL);

impl Drop for LocalMem {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by a Win32 API documented to require `LocalFree` (or is
        // null, for which `LocalFree` is a documented no-op) and is freed exactly once here.
        unsafe { LocalFree(self.0) };
    }
}

/// Validates that `needed` bytes returned by `GetTokenInformation(TokenUser)` can hold `TOKEN_USER`.
fn check_token_user_len(needed: u32) -> io::Result<usize> {
    let bytes = usize::try_from(needed).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "token length"))?;
    if bytes < size_of::<TOKEN_USER>() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short TOKEN_USER buffer"));
    }
    Ok(bytes)
}

/// Builds the protected owner-only `SecurityDescriptor` for the broker's named pipe.
pub fn owner_only_security_descriptor() -> io::Result<SecurityDescriptor> {
    let sid = current_user_sid()?;
    let sddl = U16CString::from_str(windows_pipe_sddl(&sid.to_string_lossy()))
        .expect("SDDL string never contains an interior NUL");
    SecurityDescriptor::deserialize(&sddl)
}

/// Reads the current process token's user SID string (`S-1-5-...`).
pub fn current_user_sid() -> io::Result<U16CString> {
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle requiring no close.
    user_sid_for_process(unsafe { GetCurrentProcess() })
}

/// Reads the user SID string (`S-1-5-...`) from the primary token of `process`.
pub(crate) fn user_sid_for_process(process: HANDLE) -> io::Result<U16CString> {
    // SAFETY: Every Win32 call is checked before reading output buffers, `buffer` is `u64`-aligned
    // to satisfy `TOKEN_USER`, and both the token handle and `ConvertSidToStringSidW` string are
    // freed on all paths.
    unsafe {
        let mut raw_token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut raw_token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = TokenHandle(raw_token);

        let mut needed: u32 = 0;
        GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let alloc_bytes = check_token_user_len(needed)?;

        let mut buffer = vec![0u64; alloc_bytes.div_ceil(size_of::<u64>())];
        if GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), needed, &mut needed) == 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = check_token_user_len(needed)?;

        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let Some(ptr) = std::ptr::NonNull::new(text) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "null SID string"));
        };
        let _guard = LocalMem(ptr.as_ptr().cast::<core::ffi::c_void>() as HLOCAL);
        let sid = U16CStr::from_ptr_str(ptr.as_ptr()).to_ucstring();
        Ok(sid)
    }
}

#[cfg(test)]
mod tests {
    use interprocess::os::windows::security_descriptor::AsSecurityDescriptorExt;
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};

    use super::*;

    #[test]
    fn current_user_sid_and_descriptor_succeed() {
        assert!(check_token_user_len(0).is_err());
        assert!(check_token_user_len((size_of::<TOKEN_USER>() - 1) as u32).is_err());
        assert_eq!(check_token_user_len(size_of::<TOKEN_USER>() as u32).unwrap(), size_of::<TOKEN_USER>());

        let sid = current_user_sid().expect("read current user SID");
        let text = sid.to_string_lossy();
        assert!(text.starts_with("S-1-"), "unexpected SID format: {text}");
        let sd = owner_only_security_descriptor().expect("build owner-only descriptor");
        let sddl = sd
            .serialize(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, |s| s.to_string_lossy())
            .expect("serialize owner-only descriptor");
        let (owner, dacl) =
            sddl.split_once("D:P(").unwrap_or_else(|| panic!("expected protected owner-only DACL in SDDL, got {sddl}"));
        let owner_sid =
            owner.strip_prefix("O:").unwrap_or_else(|| panic!("expected explicit owner in SDDL, got {sddl}"));
        assert!(!owner_sid.is_empty(), "expected non-empty owner SID in SDDL, got {sddl}");
        assert_eq!(dacl, format!("A;;GA;;;{owner_sid})(A;;GA;;;SY)"), "unexpected DACL in SDDL: {sddl}");
    }
}
