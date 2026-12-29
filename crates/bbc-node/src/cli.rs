//! `bbc-node` command line. Strict: an unknown option, a missing value, a repeated option
//! or a stray argument is an error (exit 2), never a silently started default node.

/// Usage text (`bbc-node --help`).
pub const USAGE: &str = "\
bbc-node: Blazar Bot Chain full node

USAGE:
  bbc-node [--config PATH] [--network mainnet|testnet|regtest]
  bbc-node --print-genesis [--config PATH] [--network NAME]
  bbc-node --export-snapshot DIR [--config PATH] [--network NAME]
  bbc-node --import-snapshot DIR --snapshot-height H --snapshot-tip HEX --snapshot-sha256 HEX
           [--config PATH] [--network NAME]
  bbc-node --help | --version

OPTIONS:
  --config PATH     node settings file (TOML; see docs/NODE.md). Without it the node
                    runs with built-in defaults: regtest, in memory, loopback only.
  --network NAME    override `network` from the config file.
  --archive         keep every block body from genesis (seed / backup default).
  --prune           drop old block bodies; keep headers, snapshots and --keep-blocks.
  --keep-blocks N   pruned retention window (implies --prune when N > 0).
  --print-genesis   print the network's genesis block id (JSON) and exit; starts nothing.
  --export-snapshot DIR
                    write a verifiable chain/state bundle to DIR and print its pin
                    (height, tip, sha256). Needs data_dir.
  --import-snapshot DIR
                    install a bundle into an empty data_dir. Requires the pin flags
                    below; a missing or mismatched pin is refused.
  --snapshot-height H     tip height of the bundle (import pin).
  --snapshot-tip HEX      tip block id of the bundle (import pin).
  --snapshot-sha256 HEX   SHA-256 of the bundle payload (import pin).
  -h, --help        print this help and exit.
  -V, --version     print the version and exit.

Prints one JSON status line on stdout at start-up; logs go to stderr, or to
`[log] file` (rotated by size) when set. Mainnet starts only in a build that pins
its genesis (docs/BETA-MAINNET-CHECKLIST.md).";

/// What the command line asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Print [`USAGE`].
    Help,
    /// Print the version.
    Version,
    /// Run the node (or only print the genesis id).
    Run {
        /// `--config`.
        config: Option<String>,
        /// `--network`.
        network: Option<String>,
        /// `--print-genesis`.
        print_genesis: bool,
        /// `--archive`.
        archive: bool,
        /// `--prune`.
        prune: bool,
        /// `--keep-blocks`.
        keep_blocks: Option<u64>,
    },
    /// Export a snapshot bundle.
    ExportSnapshot {
        /// `--config`.
        config: Option<String>,
        /// `--network`.
        network: Option<String>,
        /// Output directory.
        dir: String,
    },
    /// Import a snapshot bundle.
    ImportSnapshot {
        /// `--config`.
        config: Option<String>,
        /// `--network`.
        network: Option<String>,
        /// Bundle directory.
        dir: String,
        /// Pinned height.
        height: u64,
        /// Pinned tip id (hex).
        tip: String,
        /// Pinned SHA-256 (hex).
        sha256: String,
    },
}

fn take_val<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, String> {
    it.next()
        .filter(|v| !v.starts_with("--") && !v.is_empty())
        .cloned()
        .ok_or_else(|| format!("{flag} needs a value"))
}

/// Parse the arguments after the program name.
pub fn parse(args: &[String]) -> Result<Command, String> {
    let mut config = None;
    let mut network = None;
    let mut print_genesis = false;
    let mut archive = false;
    let mut prune = false;
    let mut keep_blocks = None;
    let mut export_snapshot = None;
    let mut import_snapshot = None;
    let mut snapshot_height = None;
    let mut snapshot_tip = None;
    let mut snapshot_sha256 = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" | "help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--print-genesis" => {
                if print_genesis {
                    return Err("--print-genesis given twice".into());
                }
                print_genesis = true;
            }
            "--archive" => {
                if archive {
                    return Err("--archive given twice".into());
                }
                archive = true;
            }
            "--prune" => {
                if prune {
                    return Err("--prune given twice".into());
                }
                prune = true;
            }
            "--keep-blocks" => {
                let v = take_val(&mut it, "--keep-blocks")?;
                if keep_blocks.is_some() {
                    return Err("--keep-blocks given twice".into());
                }
                let n: u64 = if v.eq_ignore_ascii_case("archive") {
                    0
                } else {
                    v.parse()
                        .map_err(|_| format!("--keep-blocks: not a number {v:?}"))?
                };
                keep_blocks = Some(n);
            }
            "--export-snapshot" => {
                if export_snapshot.is_some() {
                    return Err("--export-snapshot given twice".into());
                }
                export_snapshot = Some(take_val(&mut it, "--export-snapshot")?);
            }
            "--import-snapshot" => {
                if import_snapshot.is_some() {
                    return Err("--import-snapshot given twice".into());
                }
                import_snapshot = Some(take_val(&mut it, "--import-snapshot")?);
            }
            "--snapshot-height" => {
                let v = take_val(&mut it, "--snapshot-height")?;
                if snapshot_height.is_some() {
                    return Err("--snapshot-height given twice".into());
                }
                snapshot_height = Some(
                    v.parse()
                        .map_err(|_| format!("--snapshot-height: not a number {v:?}"))?,
                );
            }
            "--snapshot-tip" => {
                if snapshot_tip.is_some() {
                    return Err("--snapshot-tip given twice".into());
                }
                snapshot_tip = Some(take_val(&mut it, "--snapshot-tip")?);
            }
            "--snapshot-sha256" => {
                if snapshot_sha256.is_some() {
                    return Err("--snapshot-sha256 given twice".into());
                }
                snapshot_sha256 = Some(take_val(&mut it, "--snapshot-sha256")?);
            }
            "--config" | "--network" => {
                let v = take_val(&mut it, a)?;
                let slot = if a == "--config" {
                    &mut config
                } else {
                    &mut network
                };
                if slot.replace(v).is_some() {
                    return Err(format!("{a} given twice"));
                }
            }
            other if other.starts_with('-') => {
                let shown: String = other.chars().take(64).collect();
                return Err(format!("unknown option {shown:?}"));
            }
            other => {
                let shown: String = other.chars().take(64).collect();
                return Err(format!("unexpected argument {shown:?}"));
            }
        }
    }
    if archive && prune {
        return Err("--archive and --prune cannot be combined".into());
    }
    if export_snapshot.is_some() && import_snapshot.is_some() {
        return Err("--export-snapshot and --import-snapshot cannot be combined".into());
    }
    if let Some(dir) = export_snapshot {
        if print_genesis || archive || prune || keep_blocks.is_some() {
            return Err("--export-snapshot cannot be combined with run flags".into());
        }
        return Ok(Command::ExportSnapshot {
            config,
            network,
            dir,
        });
    }
    if let Some(dir) = import_snapshot {
        if print_genesis || archive || prune || keep_blocks.is_some() {
            return Err("--import-snapshot cannot be combined with run flags".into());
        }
        let height = snapshot_height.ok_or("--import-snapshot needs --snapshot-height")?;
        let tip = snapshot_tip.ok_or("--import-snapshot needs --snapshot-tip")?;
        let sha256 = snapshot_sha256.ok_or("--import-snapshot needs --snapshot-sha256")?;
        return Ok(Command::ImportSnapshot {
            config,
            network,
            dir,
            height,
            tip,
            sha256,
        });
    }
    if snapshot_height.is_some() || snapshot_tip.is_some() || snapshot_sha256.is_some() {
        return Err("snapshot pin flags need --import-snapshot".into());
    }
    Ok(Command::Run {
        config,
        network,
        print_genesis,
        archive,
        prune,
        keep_blocks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Command, String> {
        parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn strict_parsing() {
        assert_eq!(
            p(&[]),
            Ok(Command::Run {
                config: None,
                network: None,
                print_genesis: false,
                archive: false,
                prune: false,
                keep_blocks: None,
            })
        );
        assert_eq!(
            p(&["--config", "n.toml", "--network", "testnet"]),
            Ok(Command::Run {
                config: Some("n.toml".into()),
                network: Some("testnet".into()),
                print_genesis: false,
                archive: false,
                prune: false,
                keep_blocks: None,
            })
        );
        assert_eq!(
            p(&["--prune", "--keep-blocks", "10000"]),
            Ok(Command::Run {
                config: None,
                network: None,
                print_genesis: false,
                archive: false,
                prune: true,
                keep_blocks: Some(10_000),
            })
        );
        assert_eq!(p(&["--help"]), Ok(Command::Help));
        assert_eq!(p(&["-h"]), Ok(Command::Help));
        assert_eq!(p(&["--config", "x", "--version"]), Ok(Command::Version));
        assert_eq!(p(&["-V"]), Ok(Command::Version));
        assert!(matches!(
            p(&["--print-genesis", "--network", "testnet"]),
            Ok(Command::Run {
                print_genesis: true,
                archive: false,
                prune: false,
                keep_blocks: None,
                ..
            })
        ));
        assert_eq!(
            p(&["--export-snapshot", "/tmp/snap"]),
            Ok(Command::ExportSnapshot {
                config: None,
                network: None,
                dir: "/tmp/snap".into(),
            })
        );
        assert!(p(&["--import-snapshot", "/tmp/snap"]).is_err());
        assert!(matches!(
            p(&[
                "--import-snapshot",
                "/tmp/snap",
                "--snapshot-height",
                "10",
                "--snapshot-tip",
                "aa",
                "--snapshot-sha256",
                "bb"
            ]),
            Ok(Command::ImportSnapshot { height: 10, .. })
        ));
        for bad in [
            &["--conifg", "n.toml"][..],
            &["--config"],
            &["--config", "--network"],
            &["--config", ""],
            &["--network", "testnet", "--network", "regtest"],
            &["--config=n.toml"],
            &["n.toml"],
            &["-c", "n.toml"],
            &["--print-genesis", "--print-genesis"],
            &["--helpme"],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
        assert!(p(&["--bogus"]).unwrap_err().contains("unknown option"));
    }
}
