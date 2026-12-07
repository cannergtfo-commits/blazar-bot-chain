//! Authenticode check for NVRTC DLLs (Windows, feature `cuda`; R-T6-M2).
//!
//! `WinVerifyTrust` with `WINTRUST_ACTION_GENERIC_VERIFY_V2` on the already-open file
//! handle (so the checked bytes are the ones later loaded), no UI, no network revocation
//! fetch (`WTD_CACHE_ONLY_URL_RETRIEVAL`), then the leaf signer's simple display name must
//! be exactly "NVIDIA Corporation". Unsigned or otherwise-signed files return `Ok(false)`
//! (the caller then falls back to the hash pins).

use crate::GpuError;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;
use windows_sys::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain,
    WTHelperProvDataFromStateData, WinVerifyTrust,
};

/// Required leaf-certificate subject (simple display name).
pub const NVIDIA_SIGNER: &str = "NVIDIA Corporation";

/// `true` if `file` (open at `path`) carries a valid Authenticode signature whose signer
/// is [`NVIDIA_SIGNER`].
pub(crate) fn signed_by_nvidia(path: &Path, file: &std::fs::File) -> Result<bool, GpuError> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(core::iter::once(0))
        .collect();
    let mut fi = WINTRUST_FILE_INFO {
        cbStruct: u32::try_from(core::mem::size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
        pcwszFilePath: wide.as_ptr(),
        hFile: file.as_raw_handle(),
        pgKnownSubject: core::ptr::null_mut(),
    };
    let mut wd = WINTRUST_DATA {
        cbStruct: u32::try_from(core::mem::size_of::<WINTRUST_DATA>()).unwrap_or(0),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..WINTRUST_DATA::default()
    };
    wd.Anonymous.pFile = &raw mut fi;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `wd` is a fully initialised WINTRUST_DATA whose pFile points at `fi`, which
    // points at `wide` (NUL-terminated) and a live file handle; all outlive the call.
    let status = unsafe {
        WinVerifyTrust(
            core::ptr::null_mut(),
            &raw mut action,
            (&raw mut wd).cast::<core::ffi::c_void>(),
        )
    };
    let name = if status == 0 { signer_name(&wd) } else { None };
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: releases the state data the VERIFY call above allocated (same structures).
    let _ = unsafe {
        WinVerifyTrust(
            core::ptr::null_mut(),
            &raw mut action,
            (&raw mut wd).cast::<core::ffi::c_void>(),
        )
    };
    Ok(name.as_deref() == Some(NVIDIA_SIGNER))
}

/// Leaf signer's simple display name from a successful VERIFY's state data.
fn signer_name(wd: &WINTRUST_DATA) -> Option<String> {
    // SAFETY: hWVTStateData came from a successful WTD_STATEACTION_VERIFY and is released
    // only after this function returns; every pointer is null-checked before use.
    unsafe {
        let prov = WTHelperProvDataFromStateData(wd.hWVTStateData);
        if prov.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
            return None;
        }
        let cert = (*(*sgnr).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        let mut buf = [0u16; 256];
        let n = CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            core::ptr::null(),
            buf.as_mut_ptr(),
            256,
        );
        let len = usize::try_from(n).ok()?.checked_sub(1)?;
        Some(String::from_utf16_lossy(buf.get(..len)?))
    }
}
