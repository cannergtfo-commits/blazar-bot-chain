//! NVRTC (CUDA 12.x runtime compiler) loaded from an absolute, verified path (R-T6-M2).
//!
//! `cudarc`'s own NVRTC loader tries bare library names, which on Windows would search the
//! current directory and `PATH` (DLL planting). This module instead:
//!
//! 1. takes candidates from [`crate::dll::nvrtc_candidates`] (flag / `BBC_NVRTC_PATH`,
//!    then `CUDA_PATH`; never a bare name on Windows);
//! 2. on Windows, opens each DLL (the NVRTC DLL and every `nvrtc-builtins64_*.dll` beside
//!    it) with share mode `FILE_SHARE_READ` only, so the file cannot be replaced or
//!    modified until it is loaded, and accepts it only if its SHA3-256 is in
//!    [`PINNED_SHA3`] **or** listed in `BBC_NVRTC_TRUST_SHA3` (explicit opt-in). There is
//!    deliberately no Authenticode path (R2-L3): NVIDIA ships NVRTC unsigned (the CUDA
//!    12.0-12.9 redist and the pip wheel DLLs have no signature), and "any valid signer
//!    named NVIDIA Corporation" would admit any NVIDIA-signed DLL (a downgrade, or one
//!    signed with the leaked, revoked 2022 certificates) without adding real coverage;
//! 3. loads the builtins and then NVRTC with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
//!    LOAD_LIBRARY_SEARCH_SYSTEM32`, so their own imports resolve only from that verified
//!    directory and System32;
//! 4. requires `nvrtcVersion` major 12.
//!
//! On Linux the library is opened by absolute path (or the system soname as a last
//! resort, which `dlopen` resolves through the system linker paths, never the current
//! directory); there is no signature scheme to check.

use crate::GpuError;
use crate::dll::{NvrtcCandidate, nvrtc_candidates};
use core::ffi::{c_char, c_int, c_void};
use std::ffi::{CString, OsString};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

/// Environment variable: comma-separated SHA3-256 hex digests of NVRTC DLLs the user
/// explicitly trusts in addition to [`PINNED_SHA3`] (Windows only).
pub const ENV_TRUST_SHA3: &str = "BBC_NVRTC_TRUST_SHA3";

/// SHA3-256 of the NVRTC DLLs in NVIDIA's official `cuda_nvrtc` Windows x86_64 redist
/// archives (developer.download.nvidia.com/compute/cuda/redist, archive sha256 checked
/// against NVIDIA's redistrib JSON). The pip wheel `nvidia-cuda-nvrtc-cu12==12.9.86`
/// ships byte-identical DLLs. `(version, file, sha3-256)`.
pub const PINNED_SHA3: &[(&str, &str, &str)] = &[
    (
        "12.9.86",
        "nvrtc64_120_0.dll",
        "2f59d8709f75d096e005415ac99fa4109e0b488ba494feb196c506b9cf2f132a",
    ),
    (
        "12.9.86",
        "nvrtc-builtins64_129.dll",
        "683b649941f96101f96c1dd19a12c33894776bf8895778add950b1720446ed51",
    ),
    (
        "12.8.93",
        "nvrtc64_120_0.dll",
        "7faa57dc755177d55c56b4888a1664e14f65850085336ff55ef1475147c6ef34",
    ),
    (
        "12.8.93",
        "nvrtc-builtins64_128.dll",
        "fbb8a5583383ae6d49c612c2d62c31cb1548992ee7963f366c1facb06ead29d0",
    ),
    (
        "12.6.85",
        "nvrtc64_120_0.dll",
        "424506e6d0f79ec4db489621f912ccb33f82b1196af3ab58a6d2001462ef3b71",
    ),
    (
        "12.6.85",
        "nvrtc-builtins64_126.dll",
        "96b53288e03cd9d28b05950ed15deaaf4d11f7f45435ce39ccd44bbecf3ef143",
    ),
    (
        "12.4.127",
        "nvrtc64_120_0.dll",
        "3174b056240c5b127b7345a1e8343946785651aa0347876d66a208bc23f134e4",
    ),
    (
        "12.4.127",
        "nvrtc-builtins64_124.dll",
        "8276af8f26546f81707e2047962e8ee9347a90d3d0175d7d734dfd280c274c4f",
    ),
    (
        "12.0.140",
        "nvrtc64_120_0.dll",
        "4ab33d4e9989e263adefdc5fff9a5cdbd4781543e3f2e8273b28e68419c7898b",
    ),
    (
        "12.0.140",
        "nvrtc-builtins64_120.dll",
        "9750c9aac3042a54cec33b4113867d7ddaf3f75460de009389c8bf9b4497b9ac",
    ),
];

/// Lower-case hex of a digest.
pub fn hex(d: &[u8]) -> String {
    use core::fmt::Write as _;
    d.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// SHA3-256 of `bytes`.
pub fn sha3_256(bytes: &[u8]) -> [u8; 32] {
    use sha3::Digest as _;
    sha3::Sha3_256::digest(bytes).into()
}

/// Is a DLL with this SHA3-256 trusted by pin or by the user's `BBC_NVRTC_TRUST_SHA3`
/// list (`extra`)? Returns the reason.
pub fn trusted_by_hash(digest: &[u8; 32], extra: Option<&OsString>) -> Option<String> {
    let h = hex(digest);
    if let Some((ver, file, _)) = PINNED_SHA3.iter().find(|(_, _, p)| *p == h) {
        return Some(format!("SHA3-256 pin of NVIDIA redist {ver} {file}"));
    }
    let extra = extra.and_then(|e| e.to_str()).unwrap_or("");
    extra
        .split(',')
        .map(|x| x.trim().to_ascii_lowercase())
        .any(|x| x.len() == 64 && x == h)
        .then(|| format!("listed in {ENV_TRUST_SHA3}"))
}

type Prog = *mut c_void;
type FnVersion = unsafe extern "C" fn(*mut c_int, *mut c_int) -> c_int;
type FnCreate = unsafe extern "C" fn(
    *mut Prog,
    *const c_char,
    *const c_char,
    c_int,
    *const *const c_char,
    *const *const c_char,
) -> c_int;
type FnCompile = unsafe extern "C" fn(Prog, c_int, *const *const c_char) -> c_int;
type FnSize = unsafe extern "C" fn(Prog, *mut usize) -> c_int;
type FnGet = unsafe extern "C" fn(Prog, *mut c_char) -> c_int;
type FnDestroy = unsafe extern "C" fn(*mut Prog) -> c_int;

/// A loaded, verified NVRTC.
pub(crate) struct Nvrtc {
    version: FnVersion,
    create: FnCreate,
    compile: FnCompile,
    log_size: FnSize,
    log: FnGet,
    ptx_size: FnSize,
    ptx: FnGet,
    destroy: FnDestroy,
    /// Where it was loaded from and why it was trusted.
    pub(crate) origin: String,
    // Declared last: the function pointers above must not outlive the libraries.
    _libs: Vec<libloading::Library>,
}

fn sym<T: Copy>(lib: &libloading::Library, name: &[u8]) -> Result<T, GpuError> {
    // SAFETY: every caller passes the NVRTC C API name with its documented signature as
    // `T` (see the Fn* aliases, from nvrtc.h of CUDA 12). The copied fn pointer is stored
    // in `Nvrtc` next to the `Library`, which is kept loaded for as long as the pointer.
    let s = unsafe { lib.get::<T>(name) };
    s.map(|s| *s)
        .map_err(|e| GpuError::NoDevice(format!("NVRTC symbol: {e}")))
}

#[cfg(windows)]
fn open_verified(
    path: &Path,
    extra: Option<&OsString>,
) -> Result<(std::fs::File, String), GpuError> {
    use std::io::Read as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|e| GpuError::NoDevice(format!("{}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)
        .map_err(|e| GpuError::NoDevice(format!("{}: {e}", path.display())))?;
    let digest = sha3_256(&bytes);
    if let Some(why) = trusted_by_hash(&digest, extra) {
        return Ok((f, why));
    }
    Err(GpuError::NoDevice(format!(
        "{} is not a pinned NVIDIA NVRTC build (SHA3-256 {}); use an official CUDA 12 \
         NVRTC redist listed in docs/MINING.md or, if you trust this file, add its hash to \
         {ENV_TRUST_SHA3} (docs/MINING.md)",
        path.display(),
        hex(&digest)
    )))
}

#[cfg(windows)]
fn load_windows(path: &Path) -> Result<(Vec<libloading::Library>, String), GpuError> {
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    crate::dll::require_hardened_dll_search()?;
    let extra = std::env::var_os(ENV_TRUST_SHA3);
    let dir = path
        .parent()
        .ok_or_else(|| GpuError::NoDevice("NVRTC path has no directory".into()))?;
    let mut builtins: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| GpuError::NoDevice(format!("{}: {e}", dir.display())))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                let n = n.to_ascii_lowercase();
                n.starts_with("nvrtc-builtins64_") && n.ends_with(".dll")
            })
        })
        .collect();
    builtins.sort();
    if builtins.is_empty() {
        return Err(GpuError::NoDevice(format!(
            "no nvrtc-builtins64_*.dll next to {}",
            path.display()
        )));
    }
    let mut held = Vec::new();
    let mut why = Vec::new();
    for b in builtins.iter().chain(core::iter::once(&path.to_path_buf())) {
        let (f, w) = open_verified(b, extra.as_ref())?;
        held.push(f);
        why.push(w);
    }
    let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
    let mut libs = Vec::new();
    for b in builtins.iter().chain(core::iter::once(&path.to_path_buf())) {
        // SAFETY: `b` is an absolute path to a DLL verified above (SHA3-256 pin of an
        // NVIDIA build, or the user's explicit BBC_NVRTC_TRUST_SHA3 opt-in) and still held open without write/delete sharing, so the
        // loaded image is the verified one. Its initialisers are NVIDIA's NVRTC runtime.
        let lib = unsafe { libloading::os::windows::Library::load_with_flags(b, flags) }
            .map_err(|e| GpuError::NoDevice(format!("{}: {e}", b.display())))?;
        libs.push(libloading::Library::from(lib));
    }
    drop(held);
    let origin = format!(
        "{} ({})",
        path.display(),
        why.last().map(String::as_str).unwrap_or("")
    );
    Ok((libs, origin))
}

#[cfg(not(windows))]
fn load_unix(c: &NvrtcCandidate) -> Result<(Vec<libloading::Library>, String), GpuError> {
    let lib = match c {
        NvrtcCandidate::Path(p) => {
            // SAFETY: absolute path to the CUDA toolkit's NVRTC; loading runs its
            // initialisers, the same as linking against it.
            unsafe { libloading::Library::new(p) }
                .map_err(|e| GpuError::NoDevice(format!("{}: {e}", p.display())))?
        }
        NvrtcCandidate::SystemName(n) => {
            // SAFETY: a soname resolved by the system dynamic linker (ld.so.cache and the
            // standard directories; dlopen never searches the current directory).
            unsafe { libloading::Library::new(*n) }
                .map_err(|e| GpuError::NoDevice(format!("{n}: {e}")))?
        }
    };
    let origin = match c {
        NvrtcCandidate::Path(p) => p.display().to_string(),
        NvrtcCandidate::SystemName(n) => format!("{n} (system linker path)"),
    };
    Ok((vec![lib], origin))
}

impl Nvrtc {
    /// Find, verify and load NVRTC (see the module docs).
    pub(crate) fn load(explicit: Option<&Path>) -> Result<Self, GpuError> {
        let cands = nvrtc_candidates(explicit, &|k| std::env::var_os(k))?;
        let mut errors = Vec::new();
        for c in &cands {
            #[cfg(windows)]
            let r = match c {
                NvrtcCandidate::Path(p) if p.is_file() => load_windows(p),
                NvrtcCandidate::Path(p) => {
                    Err(GpuError::NoDevice(format!("{} not found", p.display())))
                }
                NvrtcCandidate::SystemName(_) => continue,
            };
            #[cfg(not(windows))]
            let r = match c {
                NvrtcCandidate::Path(p) if !p.is_file() => {
                    Err(GpuError::NoDevice(format!("{} not found", p.display())))
                }
                _ => load_unix(c),
            };
            match r.and_then(|(libs, origin)| Self::bind(libs, origin)) {
                Ok(n) => return Ok(n),
                Err(e) => errors.push(e.to_string()),
            }
        }
        if errors.is_empty() {
            errors.push("no candidate locations (set BBC_NVRTC_PATH or CUDA_PATH)".into());
        }
        Err(GpuError::NoDevice(format!(
            "NVRTC (CUDA 12.x) not loaded: {}; see docs/MINING.md \"NVRTC\"",
            errors.join("; ")
        )))
    }

    fn bind(libs: Vec<libloading::Library>, origin: String) -> Result<Self, GpuError> {
        let lib = libs
            .last()
            .ok_or_else(|| GpuError::NoDevice("NVRTC: nothing loaded".into()))?;
        let n = Self {
            version: sym(lib, b"nvrtcVersion\0")?,
            create: sym(lib, b"nvrtcCreateProgram\0")?,
            compile: sym(lib, b"nvrtcCompileProgram\0")?,
            log_size: sym(lib, b"nvrtcGetProgramLogSize\0")?,
            log: sym(lib, b"nvrtcGetProgramLog\0")?,
            ptx_size: sym(lib, b"nvrtcGetPTXSize\0")?,
            ptx: sym(lib, b"nvrtcGetPTX\0")?,
            destroy: sym(lib, b"nvrtcDestroyProgram\0")?,
            origin,
            _libs: libs,
        };
        let (mut major, mut minor) = (0, 0);
        // SAFETY: nvrtcVersion(int*, int*) writes two ints through valid pointers.
        let rc = unsafe { (n.version)(&raw mut major, &raw mut minor) };
        if rc != 0 || major != 12 {
            return Err(GpuError::NoDevice(format!(
                "{}: NVRTC version {major}.{minor} (rc {rc}); CUDA 12.x required",
                n.origin
            )));
        }
        Ok(Self {
            origin: format!("{} v{major}.{minor}", n.origin),
            ..n
        })
    }

    /// Compile CUDA C++ `src` to PTX.
    pub(crate) fn compile(
        &self,
        src: &str,
        name: &str,
        opts: &[String],
    ) -> Result<String, GpuError> {
        let bad = |e: std::ffi::NulError| GpuError::Invalid(format!("NUL in kernel source: {e}"));
        let csrc = CString::new(src).map_err(bad)?;
        let cname = CString::new(name).map_err(bad)?;
        let copts = opts
            .iter()
            .map(|o| CString::new(o.as_str()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(bad)?;
        let ptrs: Vec<*const c_char> = copts.iter().map(|o| o.as_ptr()).collect();
        let nopts = c_int::try_from(ptrs.len()).map_err(|_| GpuError::Invalid("options".into()))?;
        let mut prog: Prog = core::ptr::null_mut();
        // SAFETY: nvrtcCreateProgram(prog*, src, name, 0 headers, NULL, NULL): `csrc` and
        // `cname` are NUL-terminated and outlive the call (NVRTC copies them).
        let rc = unsafe {
            (self.create)(
                &raw mut prog,
                csrc.as_ptr(),
                cname.as_ptr(),
                0,
                core::ptr::null(),
                core::ptr::null(),
            )
        };
        if rc != 0 || prog.is_null() {
            return Err(GpuError::Compile(format!(
                "nvrtcCreateProgram failed ({rc})"
            )));
        }
        let guard = ProgGuard { n: self, prog };
        // SAFETY: `prog` is live (destroyed only by `guard`); `ptrs` holds `nopts` valid
        // NUL-terminated strings kept alive by `copts`.
        let rc = unsafe { (self.compile)(prog, nopts, ptrs.as_ptr()) };
        if rc != 0 {
            let log = self
                .read(prog, self.log_size, self.log)
                .unwrap_or_else(|e| e.to_string());
            drop(guard);
            return Err(GpuError::Compile(format!("NVRTC error {rc}: {log}")));
        }
        let ptx = self.read(prog, self.ptx_size, self.ptx);
        drop(guard);
        ptx
    }

    /// Read a NUL-terminated NVRTC output (log or PTX) of the size `size_fn` reports.
    fn read(&self, prog: Prog, size_fn: FnSize, get_fn: FnGet) -> Result<String, GpuError> {
        let mut size = 0usize;
        // SAFETY: `prog` is live; writes one usize.
        let rc = unsafe { size_fn(prog, &raw mut size) };
        if rc != 0 || size > (256 << 20) {
            return Err(GpuError::Compile(format!(
                "NVRTC size query failed ({rc}, {size})"
            )));
        }
        let mut buf = vec![0u8; size.max(1)];
        // SAFETY: `buf` has at least `size` bytes, the size NVRTC reported for this output
        // (including its terminating NUL).
        let rc = unsafe { get_fn(prog, buf.as_mut_ptr().cast::<c_char>()) };
        if rc != 0 {
            return Err(GpuError::Compile(format!(
                "NVRTC output read failed ({rc})"
            )));
        }
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        buf.truncate(end);
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

struct ProgGuard<'a> {
    n: &'a Nvrtc,
    prog: Prog,
}

impl Drop for ProgGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: `prog` came from a successful nvrtcCreateProgram and is destroyed once.
        let _ = unsafe { (self.n.destroy)(&raw mut self.prog) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_well_formed_and_matching_works() {
        for (_, file, h) in PINNED_SHA3 {
            assert_eq!(h.len(), 64, "{file}");
            assert!(
                h.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
        }
        let mut d = [0u8; 32];
        assert!(trusted_by_hash(&d, None).is_none());
        let user = OsString::from(format!(" {} , zz", hex(&d).to_ascii_uppercase()));
        assert!(trusted_by_hash(&d, Some(&user)).is_some());
        assert!(trusted_by_hash(&d, Some(&OsString::from(""))).is_none());
        // A pinned digest round-trips through hex.
        let pin = PINNED_SHA3.first().map(|p| p.2).unwrap_or_default();
        for (i, b) in d.iter_mut().enumerate() {
            let s = pin.get(i * 2..i * 2 + 2).unwrap_or("00");
            *b = u8::from_str_radix(s, 16).unwrap_or(0);
        }
        assert!(trusted_by_hash(&d, None).is_some_and(|w| w.contains("12.9.86")));
        assert_eq!(
            hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[test]
    fn missing_explicit_nvrtc_is_a_clean_error() {
        let p = std::env::temp_dir()
            .join("bbc-no-such-dir")
            .join(crate::dll::NVRTC_FILE);
        let e = Nvrtc::load(Some(&p))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(e.contains("not found"), "{e}");
        assert!(Nvrtc::load(Some(Path::new("relative.dll"))).is_err());
    }
}
