//! Shared-library loading policy (R-T6-M2).
//!
//! * [`harden_dll_search`] (Windows): `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`
//!   so every later load by bare name (the CUDA driver `nvcuda.dll` that `cudarc` opens,
//!   `OpenCL.dll` that `opencl3` opens, and anything those load) searches only System32,
//!   never the current directory, the executable's directory or `PATH`. `bbc-miner` calls
//!   it first thing in `main`; the device-open paths call it again (it runs once).
//! * [`nvrtc_candidates`]: where NVRTC may come from. NVRTC is never loaded by bare name on
//!   Windows: only from an absolute path (flag / `BBC_NVRTC_PATH`, else `%CUDA_PATH%\bin`),
//!   and the file must then pass the checks in the `nvrtc` module.

use crate::GpuError;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// NVRTC (CUDA 12.x) library file name on this platform.
pub const NVRTC_FILE: &str = if cfg!(windows) {
    "nvrtc64_120_0.dll"
} else {
    "libnvrtc.so.12"
};

/// Environment variable naming the NVRTC library (absolute file or directory).
pub const ENV_NVRTC_PATH: &str = "BBC_NVRTC_PATH";

/// Restrict the default DLL search path to System32 (Windows; a no-op elsewhere).
/// Idempotent. Returns `false` if Windows refused (very old systems without KB2533623).
pub fn harden_dll_search() -> bool {
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        static DONE: OnceLock<bool> = OnceLock::new();
        *DONE.get_or_init(|| {
            use windows_sys::Win32::System::LibraryLoader::{
                LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
            };
            // SAFETY: plain Win32 call with a valid flag constant; no pointers involved.
            unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
        })
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// [`harden_dll_search`] or an error: every GPU device-open path calls this, so a GPU
/// backend fails closed (instead of loading driver DLLs with the default, planting-prone
/// search order) if Windows refused to restrict the search path.
pub fn require_hardened_dll_search() -> Result<(), GpuError> {
    if harden_dll_search() {
        Ok(())
    } else {
        Err(GpuError::NoDevice(DLL_HARDEN_FAILED.into()))
    }
}

/// Message for a refused `SetDefaultDllDirectories` (start-up warning and device error).
pub const DLL_HARDEN_FAILED: &str = "Windows refused SetDefaultDllDirectories (System32-only DLL \
     search; needs Windows 8+ or KB2533623): GPU backends are disabled because driver DLLs could \
     be loaded from the current directory or PATH";

/// Where to look for NVRTC, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NvrtcCandidate {
    /// An absolute file path.
    Path(PathBuf),
    /// A bare soname for the system dynamic linker (Linux only; never used on Windows).
    SystemName(&'static str),
}

/// NVRTC candidates. `explicit` (the `--nvrtc` flag) wins, then `BBC_NVRTC_PATH`; either
/// one, if set, is the **only** candidate and must be absolute (a directory gets
/// [`NVRTC_FILE`] appended). Otherwise `CUDA_PATH`, then (Linux) the usual toolkit
/// directories and finally the system soname. `env` reads an environment variable.
pub fn nvrtc_candidates(
    explicit: Option<&Path>,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Vec<NvrtcCandidate>, GpuError> {
    let given = explicit.map(Path::to_path_buf).or_else(|| {
        env(ENV_NVRTC_PATH)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    if let Some(p) = given {
        if !p.is_absolute() {
            return Err(GpuError::Invalid(format!(
                "NVRTC path must be absolute (got {}); see docs/MINING.md",
                p.display()
            )));
        }
        let file = if p.is_dir() { p.join(NVRTC_FILE) } else { p };
        return Ok(vec![NvrtcCandidate::Path(file)]);
    }
    let mut out = Vec::new();
    if let Some(cp) = env("CUDA_PATH")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        let sub = if cfg!(windows) { "bin" } else { "lib64" };
        out.push(NvrtcCandidate::Path(cp.join(sub).join(NVRTC_FILE)));
    }
    if !cfg!(windows) {
        for d in ["/usr/local/cuda/lib64", "/usr/local/cuda-12/lib64"] {
            out.push(NvrtcCandidate::Path(Path::new(d).join(NVRTC_FILE)));
        }
        out.push(NvrtcCandidate::SystemName(NVRTC_FILE));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_path_is_the_only_candidate_and_must_be_absolute() {
        let none = |_: &str| None;
        assert!(nvrtc_candidates(Some(Path::new("nvrtc.dll")), &none).is_err());
        assert!(nvrtc_candidates(Some(Path::new("./x/nvrtc.dll")), &none).is_err());
        let env = |k: &str| (k == ENV_NVRTC_PATH).then(|| OsString::from("rel/dir"));
        assert!(nvrtc_candidates(None, &env).is_err());
        let abs = std::env::temp_dir().join("bbc-no-such-nvrtc.so");
        let c = nvrtc_candidates(Some(&abs), &none);
        assert_eq!(c, Ok(vec![NvrtcCandidate::Path(abs.clone())]));
        // A directory gets the platform file name appended.
        let dir = std::env::temp_dir();
        let c = nvrtc_candidates(Some(&dir), &none);
        assert_eq!(c, Ok(vec![NvrtcCandidate::Path(dir.join(NVRTC_FILE))]));
        // The flag beats the environment.
        let env = |k: &str| (k == ENV_NVRTC_PATH).then(|| OsString::from("/elsewhere"));
        let c = nvrtc_candidates(Some(&abs), &env);
        assert_eq!(c, Ok(vec![NvrtcCandidate::Path(abs)]));
    }

    #[cfg(unix)]
    #[test]
    fn default_order_and_no_relative_cuda_path() {
        let env = |k: &str| (k == "CUDA_PATH").then(|| OsString::from("relative/cuda"));
        let c = nvrtc_candidates(None, &env).unwrap_or_default();
        assert!(c.iter().all(|x| match x {
            NvrtcCandidate::Path(p) => p.is_absolute(),
            NvrtcCandidate::SystemName(_) => !cfg!(windows),
        }));
        let env = |k: &str| (k == "CUDA_PATH").then(|| OsString::from("/opt/cuda"));
        let c = nvrtc_candidates(None, &env).unwrap_or_default();
        let sub = if cfg!(windows) { "bin" } else { "lib64" };
        assert_eq!(
            c.first(),
            Some(&NvrtcCandidate::Path(
                Path::new("/opt/cuda").join(sub).join(NVRTC_FILE)
            ))
        );
        assert!(harden_dll_search());
        assert_eq!(require_hardened_dll_search(), Ok(()));
    }
}
