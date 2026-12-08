//! Size-rotated log files for `bbc-node` and `bbc-miner` (std only, no dependencies).
//!
//! [`RotatingFile`] appends to `path`. Before a write would take the file past
//! `max_bytes`, it closes the file and shifts `path.(keep-1)` to `path.keep`, ...,
//! `path` to `path.1`, dropping the oldest (`path.keep`), then starts a fresh `path`.
//! At most `keep + 1` files exist, so the disk used is bounded by about
//! `(keep + 1) * max_bytes`.
//!
//! * Windows: an open file cannot be renamed, so the writer drops its own handle before
//!   shifting. If another program holds a rotated file open (a log viewer), the shift
//!   fails; the writer then keeps appending to the current file and retries after
//!   another `max_bytes / 8` bytes instead of losing lines.
//! * Write one whole line per `write` call (`write_all(line)`), not `writeln!`: a
//!   formatted write may arrive in pieces, and rotation happens between calls.
//! * If rotation keeps failing, the live file is truncated once it reaches
//!   `2 * max_bytes`, so disk use stays bounded (the lines in it are lost).
//! * Unix: files are created `0600` and missing directories `0700` (logs hold peer
//!   addresses and the payout address).
//! * A single line longer than `max_bytes` is still written whole (into a fresh file).
//! * `keep = 0`: the file is truncated instead of shifted.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Default max size of one log file: 10 MiB.
pub const DEFAULT_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Default number of rotated files kept (`path.1` .. `path.5`).
pub const DEFAULT_KEEP: u32 = 5;
/// Bounds for `keep`.
pub const MAX_KEEP: u32 = 100;
/// Smallest allowed `max_bytes` (64 KiB; tests may go lower through [`RotatingFile::open_unchecked`]).
pub const MIN_MAX_BYTES: u64 = 64 * 1024;

/// An append-only log file rotated by size.
#[derive(Debug)]
pub struct RotatingFile {
    path: PathBuf,
    max_bytes: u64,
    keep: u32,
    file: Option<File>,
    size: u64,
    /// After a failed rotation: do not retry before the file reaches this size.
    retry_at: u64,
    rotations: u64,
}

fn rotated(path: &Path, n: u32) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

/// `OpenOptions` for a log file: create, owner-only (`0600`) on Unix.
fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

fn open_append(path: &Path) -> io::Result<File> {
    options().append(true).open(path)
}

/// Create the missing parent directories, owner-only (`0700`) on Unix.
fn create_dirs(dir: &Path) -> io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

impl RotatingFile {
    /// Open (or create) `path` for appending. `max_bytes` >= [`MIN_MAX_BYTES`],
    /// `keep` <= [`MAX_KEEP`]. The parent directory is created if missing.
    pub fn open(path: impl Into<PathBuf>, max_bytes: u64, keep: u32) -> io::Result<Self> {
        if max_bytes < MIN_MAX_BYTES || keep > MAX_KEEP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log file size or kept-file count out of range",
            ));
        }
        Self::open_unchecked(path, max_bytes, keep)
    }

    /// [`Self::open`] without the range checks (tests use tiny sizes). `max_bytes` 0 is
    /// treated as 1.
    pub fn open_unchecked(path: impl Into<PathBuf>, max_bytes: u64, keep: u32) -> io::Result<Self> {
        let path = path.into();
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            create_dirs(dir)?;
        }
        let file = open_append(&path)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(RotatingFile {
            path,
            max_bytes: max_bytes.max(1),
            keep: keep.min(MAX_KEEP),
            file: Some(file),
            size,
            retry_at: 0,
            rotations: 0,
        })
    }

    /// The live file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Bytes in the live file.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Successful rotations since open.
    pub fn rotations(&self) -> u64 {
        self.rotations
    }

    fn rotate(&mut self) -> io::Result<()> {
        // Drop our handle first: Windows cannot rename an open file.
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        let shifted = self.shift();
        // Whatever happened, keep a writable file.
        let reopen = if shifted.is_ok() {
            self.truncate_live()
        } else {
            open_append(&self.path)
        };
        let f = reopen?;
        self.size = f.metadata().map(|m| m.len()).unwrap_or(0);
        self.file = Some(f);
        shifted
    }

    /// Empty the live file and reopen it for appending.
    fn truncate_live(&self) -> io::Result<File> {
        drop(options().write(true).truncate(true).open(&self.path)?);
        open_append(&self.path)
    }

    fn shift(&self) -> io::Result<()> {
        if self.keep == 0 {
            return Ok(()); // the caller truncates
        }
        let oldest = rotated(&self.path, self.keep);
        match std::fs::remove_file(&oldest) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut n = self.keep;
        while n > 1 {
            let from = rotated(&self.path, n.saturating_sub(1));
            if from.exists() {
                std::fs::rename(&from, rotated(&self.path, n))?;
            }
            n = n.saturating_sub(1);
        }
        std::fs::rename(&self.path, rotated(&self.path, 1))
    }

    fn maybe_rotate(&mut self, incoming: u64) {
        let would = self.size.saturating_add(incoming);
        if self.size == 0 || would <= self.max_bytes || self.size < self.retry_at {
            return;
        }
        match self.rotate() {
            Ok(()) => {
                self.rotations = self.rotations.saturating_add(1);
                self.retry_at = 0;
            }
            Err(_) => {
                self.retry_at = self.size.saturating_add((self.max_bytes / 8).max(1));
                // Rotation is stuck (a locked or unremovable rotated file): never let the
                // live file grow past twice its limit; start it over instead.
                if self.size >= self.max_bytes.saturating_mul(2) {
                    self.file = None;
                    if let Ok(f) = self.truncate_live() {
                        self.file = Some(f);
                        self.size = 0;
                        self.retry_at = 0;
                    }
                }
            }
        }
    }
}

impl Write for RotatingFile {
    /// Writes `buf` whole (callers write one line per call, so lines are never split
    /// across files).
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        self.maybe_rotate(len);
        if self.file.is_none() {
            self.file = Some(open_append(&self.path)?);
        }
        let Some(f) = self.file.as_mut() else {
            return Err(io::Error::other("log file not open"));
        };
        f.write_all(buf)?;
        self.size = self.size.saturating_add(len);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bbc-logfile-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn rotates_by_size_and_keeps_n_files() {
        let d = tmp("rot");
        let p = d.join("node.log");
        let mut f = RotatingFile::open_unchecked(&p, 100, 3).unwrap();
        for i in 0..100u32 {
            f.write_all(format!("line {i:05} xxxxxxxxxxxxxxxx\n").as_bytes())
                .unwrap(); // 27 bytes
        }
        f.flush().unwrap();
        assert_eq!(
            files(&d),
            ["node.log", "node.log.1", "node.log.2", "node.log.3"]
        );
        for name in files(&d) {
            let len = std::fs::metadata(d.join(&name)).unwrap().len();
            assert!(len <= 100, "{name} {len}");
            // Whole lines only.
            let s = std::fs::read_to_string(d.join(&name)).unwrap();
            assert!(s.lines().all(|l| l.len() == 27), "{s}");
        }
        // Newest content is in node.log, the next newest in .1.
        let live = std::fs::read_to_string(&p).unwrap();
        assert!(live.contains("line 00099"));
        let one = std::fs::read_to_string(d.join("node.log.1")).unwrap();
        let last_one: u32 = one.lines().last().unwrap()[5..10].parse().unwrap();
        let first_live: u32 = live.lines().next().unwrap()[5..10].parse().unwrap();
        assert_eq!(last_one + 1, first_live);
        assert!(f.rotations() > 3);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn appends_to_an_existing_file_and_counts_its_size() {
        let d = tmp("append");
        let p = d.join("m.jsonl");
        std::fs::write(&p, b"0123456789\n").unwrap();
        let mut f = RotatingFile::open_unchecked(&p, 20, 2).unwrap();
        assert_eq!(f.size(), 11);
        f.write_all(b"abcdefghij\n").unwrap(); // 22 > 20: rotate first
        assert_eq!(std::fs::read(&p).unwrap(), b"abcdefghij\n");
        assert_eq!(std::fs::read(d.join("m.jsonl.1")).unwrap(), b"0123456789\n");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn keep_zero_truncates_and_oversized_lines_are_written_whole() {
        let d = tmp("zero");
        let p = d.join("a.log");
        let mut f = RotatingFile::open_unchecked(&p, 10, 0).unwrap();
        f.write_all(b"12345678\n").unwrap();
        f.write_all(b"this line is longer than ten\n").unwrap();
        assert_eq!(files(&d), ["a.log"]);
        assert_eq!(
            std::fs::read(&p).unwrap(),
            b"this line is longer than ten\n"
        );
        f.write_all(b"x\n").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"x\n");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn creates_parent_dirs_and_checks_ranges() {
        let d = tmp("dirs");
        let p = d.join("sub").join("dir").join("x.log");
        let mut f = RotatingFile::open(&p, MIN_MAX_BYTES, 1).unwrap();
        f.write_all(b"hi\n").unwrap();
        assert!(p.exists());
        assert!(RotatingFile::open(&p, MIN_MAX_BYTES - 1, 1).is_err());
        assert!(RotatingFile::open(&p, MIN_MAX_BYTES, MAX_KEEP + 1).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failed_rotation_keeps_logging() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("fail");
        let p = d.join("n.log");
        let mut f = RotatingFile::open_unchecked(&p, 10, 2).unwrap();
        f.write_all(b"123456789\n").unwrap();
        // Read-only dir: rename fails, the writer keeps appending.
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o500)).unwrap();
        // Root ignores directory permissions: probe instead of assuming.
        let root = std::fs::write(d.join("probe"), b"").is_ok();
        f.write_all(b"abcdefghi\n").unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        if !root {
            assert_eq!(std::fs::read(&p).unwrap(), b"123456789\nabcdefghi\n");
            assert_eq!(f.rotations(), 0);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
