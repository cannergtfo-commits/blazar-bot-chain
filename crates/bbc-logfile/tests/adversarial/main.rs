//! Launch-prep review of bbc-logfile at d18aa85 (security/launch-prep-audit).
//! Tests named `finding_*` assert the CURRENT behaviour of a finding and print numbers
//! (--nocapture); flip the assertion when the finding is fixed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use bbc_logfile::RotatingFile;
use std::io::Write;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bbc-lp-adv-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn total(d: &std::path::Path) -> u64 {
    std::fs::read_dir(d)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

/// Healthy rotation: disk use stays within (keep + 1) * max (+ one oversize line).
#[test]
fn healthy_rotation_is_bounded() {
    let d = tmp("healthy");
    let p = d.join("n.log");
    let (max, keep) = (1000u64, 3u32);
    let mut f = RotatingFile::open_unchecked(&p, max, keep).unwrap();
    for _ in 0..2000 {
        f.write_all(&[b'x'; 99]).unwrap();
        f.write_all(b"\n").unwrap();
    }
    f.write_all(&vec![b'y'; 5000]).unwrap(); // one line longer than max
    let t = total(&d);
    println!("healthy: total {t} bytes, rotations {}", f.rotations());
    assert!(t <= (u64::from(keep) + 1) * max + 5000);
    std::fs::remove_dir_all(&d).unwrap();
}

/// LP-03 (fixed): if the oldest rotated name cannot be removed (here `n.log.2` is a non-empty
/// directory; on Windows an antivirus or viewer handle does the same), every rotation
/// fails and the live file grows without bound (the retry only waits max/8 bytes).
#[test]
fn finding_lp03_permanent_rotation_failure_stays_bounded() {
    let d = tmp("stuck");
    let p = d.join("n.log");
    let (max, keep) = (1000u64, 2u32);
    std::fs::create_dir_all(d.join("n.log.2")).unwrap();
    std::fs::write(d.join("n.log.2").join("blocker"), b"x").unwrap();
    let mut f = RotatingFile::open_unchecked(&p, max, keep).unwrap();
    let mut written = 0u64;
    for _ in 0..5000 {
        f.write_all(&[b'x'; 99]).unwrap();
        f.write_all(b"\n").unwrap();
        written += 100;
    }
    let live = std::fs::metadata(&p).unwrap().len();
    println!(
        "stuck rotation: wrote {written} B, live file {live} B (max {max}), rotations {}",
        f.rotations()
    );
    // Fixed (LP-03): never rotated (the shift keeps failing), but the live file is
    // truncated at 2*max so it stays bounded.
    assert_eq!(f.rotations(), 0);
    assert!(live <= 2 * max + max / 8 + 100, "live file {live} B");
    assert!(total(&d) < 4 * max + 1000, "dir total {}", total(&d));
    std::fs::remove_dir_all(&d).unwrap();
}

/// LP-04 (fixed): the log file and its rotations are created 0600, new directories 0700.
#[cfg(target_os = "linux")]
#[test]
fn finding_lp04_log_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let umask = std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("Umask:"))
        .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
        .unwrap();
    let d = tmp("mode");
    let p = d.join("sub").join("n.log");
    let mut f = RotatingFile::open_unchecked(&p, 100, 1).unwrap();
    f.write_all(&[b'x'; 99]).unwrap();
    f.write_all(b"second line forces a rotation\n").unwrap();
    let live = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
    let old = std::fs::metadata(d.join("sub").join("n.log.1"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let dir = std::fs::metadata(d.join("sub"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    println!("umask {umask:03o}: live {live:03o}, rotated {old:03o}, dir {dir:03o}");
    // Fixed (LP-04): owner-only, whatever the umask.
    assert_eq!(live, 0o600 & !umask);
    assert_eq!(old, 0o600 & !umask);
    assert_eq!(dir, 0o700 & !umask);
    std::fs::remove_dir_all(&d).unwrap();
}

/// LP-05 (INFO): a symlinked log path is followed on open (append), and rotation moves
/// the symlink itself aside and starts a regular file; nothing outside is truncated.
#[cfg(unix)]
#[test]
fn finding_lp05_symlinked_log_is_followed_not_clobbered() {
    let d = tmp("symlink");
    let target = d.join("victim.txt");
    std::fs::write(&target, b"precious\n").unwrap();
    let p = d.join("n.log");
    std::os::unix::fs::symlink(&target, &p).unwrap();
    let mut f = RotatingFile::open_unchecked(&p, 100, 2).unwrap();
    f.write_all(b"first line appended through the link\n")
        .unwrap();
    assert!(std::fs::read(&target).unwrap().starts_with(b"precious\n"));
    f.write_all(&[b'z'; 120]).unwrap(); // forces rotation
    let live_is_link = std::fs::symlink_metadata(&p)
        .unwrap()
        .file_type()
        .is_symlink();
    let one_is_link = std::fs::symlink_metadata(d.join("n.log.1"))
        .unwrap()
        .file_type()
        .is_symlink();
    println!("after rotation: live is symlink {live_is_link}, n.log.1 is symlink {one_is_link}");
    assert!(!live_is_link && one_is_link);
    assert!(std::fs::read(&target).unwrap().starts_with(b"precious\n"));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Ranges: open() refuses out-of-range values; a zero-size or huge keep cannot panic.
#[test]
fn open_ranges_do_not_panic() {
    let d = tmp("ranges");
    let p = d.join("a.log");
    assert!(RotatingFile::open(&p, 0, 0).is_err());
    assert!(RotatingFile::open(&p, u64::MAX, 0).is_ok());
    let mut f = RotatingFile::open_unchecked(&p, 0, u32::MAX).unwrap();
    for _ in 0..50 {
        f.write_all(b"line\n").unwrap();
    }
    // A path whose parent is a file: error, not panic.
    assert!(RotatingFile::open(d.join("a.log").join("x"), 1 << 20, 1).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

/// LP-04 recheck: the 0600 mode is applied at creation only. A log file that already exists
/// (for example from the pre-0.1.0-beta.1 builds, or created by hand) keeps its old mode,
/// and rotation re-creates the live file 0600 but leaves an existing `.1`'s mode alone.
/// INFO: harmless for new installs; operators upgrading in place should `chmod 600`.
#[cfg(target_os = "linux")]
#[test]
fn finding_lp04_existing_file_mode_is_kept() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp("premode");
    let p = d.join("n.log");
    std::fs::write(&p, b"old\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut f = RotatingFile::open_unchecked(&p, 100, 2).unwrap();
    f.write_all(b"new line\n").unwrap();
    let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
    println!("pre-existing 0644 file after open+write: {mode:03o}");
    assert_eq!(
        mode, 0o644,
        "LP-04 residual fixed? existing files are now tightened"
    );
    // After a rotation the live file is recreated by this code: owner-only.
    f.write_all(&[b'z'; 120]).unwrap();
    let live = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
    let one = std::fs::metadata(d.join("n.log.1"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    println!("after rotation: live {live:03o}, rotated (the old 0644 file) {one:03o}");
    assert_eq!(live & 0o077, 0);
    assert_eq!(one, 0o644);
    std::fs::remove_dir_all(&d).unwrap();
}

/// LP-03 recheck: the stuck-rotation bound also holds with many oversize lines, and logging
/// continues (the newest line is always present).
#[test]
fn lp03_stuck_rotation_keeps_newest_lines_and_bound() {
    let d = tmp("stuck2");
    let p = d.join("n.log");
    std::fs::create_dir_all(d.join("n.log.1")).unwrap();
    std::fs::write(d.join("n.log.1").join("blocker"), b"x").unwrap();
    let mut f = RotatingFile::open_unchecked(&p, 1000, 1).unwrap();
    let mut peak = 0u64;
    for i in 0..20_000u32 {
        f.write_all(format!("line {i:08} {}\n", "y".repeat(180)).as_bytes())
            .unwrap();
        peak = peak.max(std::fs::metadata(&p).unwrap().len());
    }
    let last = std::fs::read_to_string(&p).unwrap();
    println!("stuck rotation, 20k lines: peak live {peak} B (max 1000)");
    assert!(peak <= 2 * 1000 + 1000 / 8 + 300, "peak {peak}");
    assert!(last.contains("line 00019999"));
    std::fs::remove_dir_all(&d).unwrap();
}
