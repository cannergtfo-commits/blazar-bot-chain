//! User settings: validation, defaults and persistence (`settings.json` in the data dir).

use bbc_crypto::{Address, Network};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Default node URL (a local node with `rpc_allow_writes = true`).
pub const DEFAULT_NODE_URL: &str = "http://127.0.0.1:8645/rpc";
/// Most CPU threads the UI accepts (0 = automatic).
pub const MAX_THREADS: usize = 256;
/// Highest GPU device index the UI accepts.
pub const MAX_DEVICE: usize = 63;

/// Everything the user can choose. Persisted as JSON; unknown fields are ignored and
/// missing ones default, so an old file keeps working.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `testnet` or `regtest` (`mainnet` is refused until a mainnet genesis exists).
    pub network: String,
    /// Payout address (bech32m), `None` until the user creates or pastes one.
    pub address: Option<String>,
    /// Node JSON-RPC URL (loopback only).
    pub node_url: String,
    /// `cpu`, `cuda` or `opencl`.
    pub backend: String,
    /// CPU threads (0 = all cores).
    pub threads: usize,
    /// GPU device index.
    pub device: usize,
    /// GPU usage percent (10..=100). 100 is full speed.
    #[serde(default = "default_gpu_usage")]
    pub gpu_usage: u8,
}

fn default_gpu_usage() -> u8 {
    bbc_miner::usage::GPU_USAGE_DEFAULT
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            network: "testnet".into(),
            address: None,
            node_url: DEFAULT_NODE_URL.into(),
            backend: "cpu".into(),
            threads: 0,
            device: 0,
            gpu_usage: default_gpu_usage(),
        }
    }
}

/// The wallet network for a setting string.
pub fn parse_network(s: &str) -> Result<Network, String> {
    match s {
        "testnet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        "mainnet" if bbc_types::params::mainnet_launched() => Ok(Network::Mainnet),
        "mainnet" => Err(
            "Mainnet is not launched yet (there is no mainnet genesis). Use testnet or regtest."
                .into(),
        ),
        _ => Err("unknown network (use testnet or regtest)".into()),
    }
}

/// Parse a pasted address for `network`. Explains the common mistakes.
pub fn parse_address(addr: &str, network: Network) -> Result<Address, String> {
    let a = addr.trim();
    if a.is_empty() || a.len() > 128 || !a.is_ascii() {
        return Err("that is not a BBC address".into());
    }
    if let Ok(parsed) = Address::decode(a, network) {
        return Ok(parsed);
    }
    if Address::decode(a, Network::Mainnet).is_ok() && !bbc_types::params::mainnet_launched() {
        return Err(
            "That is a mainnet (bbc1...) address, but BBC mainnet is not launched. Use a \
             testnet (tbbc1...) or regtest (rbbc1...) address."
                .into(),
        );
    }
    let others = [Network::Mainnet, Network::Testnet, Network::Regtest];
    if others
        .iter()
        .any(|o| *o != network && Address::decode(a, *o).is_ok())
    {
        return Err("that address belongs to a different network than the one selected".into());
    }
    Err(
        "that is not a valid BBC address (mainnet addresses start with bbc1, testnet with tbbc1, regtest with rbbc1)"
            .into(),
    )
}

/// Check the node URL syntax and that it is loopback (the miner refuses anything else).
/// Resolves the host name, so call it off the async threads.
pub fn check_node_url(url: &str) -> Result<(), String> {
    bbc_miner::rpc::parse_url(url)
        .map(|_| ())
        .map_err(|e| bbc_miner::rpc::sanitize(&e.to_string()))
}

/// Extract the host of an `http://` URL without resolving it. `None` if the shape is
/// not a simple http URL (userinfo, backslash, missing host, …).
fn node_url_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("http://")?;
    if rest.starts_with('@') || rest.is_empty() {
        return None;
    }
    if rest.starts_with('[') {
        let end = rest.find(']')?;
        return Some(&rest[..=end]);
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let hostport = &rest[..end];
    if hostport.is_empty()
        || hostport.contains('@')
        || hostport.contains('\\')
        || hostport.contains(' ')
    {
        return None;
    }
    let host = match hostport.rsplit_once(':') {
        Some((h, port))
            if !port.is_empty() && port.bytes().all(|b| b == b'+' || b.is_ascii_digit()) =>
        {
            h
        }
        _ => hostport,
    };
    if host.is_empty() {
        return None;
    }
    Some(host)
}

/// `true` if `url` names an IP literal or `localhost` / `localhost.` (no DNS).
pub fn node_host_is_local_literal(url: &str) -> bool {
    let Some(host) = node_url_host(url) else {
        return false;
    };
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" {
        return true;
    }
    if h.starts_with('[') && h.ends_with(']') {
        return true;
    }
    // IPv4 / inet_aton spellings: digits, dots, and an optional `x` (0x7f.0.0.1).
    !h.is_empty()
        && h.bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b'x')
}

impl Settings {
    /// Offline validation of every field except the node URL's reachability/DNS (see
    /// [`check_node_url`]). The address, when set, must decode for the selected network.
    pub fn validate(&self) -> Result<(), String> {
        let net = parse_network(&self.network)?;
        if let Some(a) = &self.address {
            parse_address(a, net)?;
        }
        match self.backend.as_str() {
            "cpu" | "cuda" | "opencl" => {}
            _ => return Err("backend must be cpu, cuda or opencl".into()),
        }
        if self.backend != "cpu" && net == Network::Regtest {
            return Err("regtest uses a test proof-of-work: mine it with the CPU".into());
        }
        if self.threads > MAX_THREADS {
            return Err(format!("threads must be 0..={MAX_THREADS}"));
        }
        if self.device > MAX_DEVICE {
            return Err(format!("device must be 0..={MAX_DEVICE}"));
        }
        if !(bbc_miner::usage::GPU_USAGE_MIN..=bbc_miner::usage::GPU_USAGE_MAX)
            .contains(&self.gpu_usage)
        {
            return Err(format!(
                "GPU usage must be {}..={}%",
                bbc_miner::usage::GPU_USAGE_MIN,
                bbc_miner::usage::GPU_USAGE_MAX
            ));
        }
        if self.node_url.len() > 2048 || !self.node_url.starts_with("http://") {
            return Err("node URL must start with http:// (a node on this PC)".into());
        }
        // Cheap syntactic gate (no DNS): host must be an IP literal or localhost.
        // start() / poll() still run parse_url, which requires every resolved address
        // to be loopback.
        if !node_host_is_local_literal(&self.node_url) {
            return Err(
                "node URL must be a loopback address (127.0.0.1, ::1) or localhost, not a host name"
                    .into(),
            );
        }
        Ok(())
    }

    /// `bbc-miner mine` arguments for these settings (the address must be set).
    pub fn miner_args(&self) -> Result<Vec<String>, String> {
        let address = self
            .address
            .clone()
            .ok_or("choose or create a payout address first")?;
        let mut a: Vec<String> = vec![
            "mine".into(),
            "--address".into(),
            address,
            "--rpc".into(),
            self.node_url.clone(),
            "--json".into(),
            "--poll-ms".into(),
            "1000".into(),
        ];
        if self.backend == "cpu" {
            if self.threads > 0 {
                a.push("--threads".into());
                a.push(self.threads.to_string());
            }
        } else {
            a.push("--backend".into());
            a.push(self.backend.clone());
            a.push("--device".into());
            a.push(self.device.to_string());
            a.push("--gpu-usage".into());
            a.push(self.gpu_usage.to_string());
        }
        Ok(a)
    }
}

/// Per-user data directory: `%APPDATA%\bbc-miner` (Windows), `~/Library/Application
/// Support/bbc-miner` (macOS), `$XDG_DATA_HOME/bbc-miner` or `~/.local/share/bbc-miner`.
pub fn default_data_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        env("APPDATA").map(|p| p.join("bbc-miner"))
    } else if cfg!(target_os = "macos") {
        env("HOME").map(|p| p.join("Library/Application Support/bbc-miner"))
    } else {
        env("XDG_DATA_HOME")
            .or_else(|| env("HOME").map(|p| p.join(".local/share")))
            .map(|p| p.join("bbc-miner"))
    }
}

/// Create `dir` (and parents if needed). On Unix, only a directory *this call created*
/// is chmodded to 0700; a pre-existing directory keeps its mode.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.exists() {
        return if dir.is_dir() {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "path exists and is not a directory",
            ))
        };
    }
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::create_dir(dir) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

/// On Windows, warn when `dir` is outside `%APPDATA%` / `%USERPROFILE%` (those
/// inherit a user-only ACL; a folder such as `D:\mining` may be readable by
/// other accounts). `None` on other platforms and when the path is under the profile.
pub fn data_dir_warning(dir: &Path) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let under = |root: &Path| dir.starts_with(root);
    let in_profile =
        env("APPDATA").is_some_and(|p| under(&p)) || env("USERPROFILE").is_some_and(|p| under(&p));
    if in_profile {
        None
    } else {
        Some(
            "This data folder is outside your user profile (%APPDATA% / %USERPROFILE%).              On Windows, other accounts on this PC may be able to read the wallet files.              Prefer the default folder, or tighten the ACL, for example:              icacls <dir> /inheritance:r /grant:r %USERNAME%:(OI)(CI)F"
                .into(),
        )
    }
}

/// Write `bytes` to a new file at `path` (O_EXCL, 0600 on Unix). Does not follow a
/// pre-existing symlink (create_new fails).
pub(crate) fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Atomically replace `dir/name` via a randomly named 0600 temp file and rename.
pub(crate) fn atomic_write_private(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut rnd = [0u8; 16];
    getrandom::fill(&mut rnd).map_err(std::io::Error::other)?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".{name}.{hex}.tmp"));
    let dest = dir.join(name);
    let r = write_private_file(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, &dest));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

fn settings_path(dir: &Path) -> PathBuf {
    dir.join("settings.json")
}

/// Load settings, falling back to defaults when the file is missing or invalid. A file
/// that fails validation is ignored rather than trusted (the user re-chooses).
pub fn load(dir: &Path) -> Settings {
    let Ok(raw) = std::fs::read(settings_path(dir)) else {
        return Settings::default();
    };
    if raw.len() > 64 * 1024 {
        return Settings::default();
    }
    match serde_json::from_slice::<Settings>(&raw) {
        Ok(s) if s.validate().is_ok() => s,
        _ => Settings::default(),
    }
}

/// Save settings atomically (random 0600 temp file + rename).
pub fn save(dir: &Path, s: &Settings) -> std::io::Result<()> {
    ensure_private_dir(dir)?;
    let body = serde_json::to_vec_pretty(s).map_err(std::io::Error::other)?;
    atomic_write_private(dir, "settings.json", &body)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn addr(n: Network) -> String {
        Address([7; 32]).encode(n)
    }

    #[test]
    fn mainnet_is_refused_everywhere() {
        if bbc_types::params::mainnet_launched() {
            // Launch build: mainnet is a normal network with bbc1 addresses.
            let s = Settings {
                network: "mainnet".into(),
                address: Some(addr(Network::Mainnet)),
                ..Settings::default()
            };
            assert!(s.validate().is_ok());
            assert!(parse_address(&addr(Network::Testnet), Network::Mainnet).is_err());
            return;
        }
        let mut s = Settings {
            network: "mainnet".into(),
            ..Settings::default()
        };
        assert!(s.validate().unwrap_err().contains("not launched"));
        s.network = "testnet".into();
        s.address = Some(addr(Network::Mainnet));
        assert!(s.validate().unwrap_err().contains("mainnet"));
    }

    #[test]
    fn address_must_match_network() {
        let t = addr(Network::Testnet);
        let r = addr(Network::Regtest);
        assert!(t.starts_with("tbbc1") && r.starts_with("rbbc1"));
        assert!(parse_address(&t, Network::Testnet).is_ok());
        assert!(parse_address(&format!("  {t}\n"), Network::Testnet).is_ok());
        assert!(
            parse_address(&r, Network::Testnet)
                .unwrap_err()
                .contains("different network")
        );
        for bad in ["", "tbbc1", "hello", "tbbc1qqqq", "\u{1F600}"] {
            assert!(parse_address(bad, Network::Testnet).is_err(), "{bad}");
        }
        let long = "a".repeat(500);
        assert!(parse_address(&long, Network::Testnet).is_err());
    }

    #[test]
    fn validate_catches_bad_fields() {
        let ok = Settings::default();
        assert!(ok.validate().is_ok());
        let mut s = ok.clone();
        s.backend = "metal".into();
        assert!(s.validate().is_err());
        let mut s = ok.clone();
        s.threads = 100_000;
        assert!(s.validate().is_err());
        let mut s = ok.clone();
        s.gpu_usage = 0;
        assert!(s.validate().is_err());
        let mut s = ok.clone();
        s.node_url = "https://127.0.0.1".into();
        assert!(s.validate().is_err());
        let mut s = ok;
        s.network = "regtest".into();
        s.backend = "cuda".into();
        assert!(s.validate().unwrap_err().contains("CPU"));
        // MU-g: host names other than localhost are refused without DNS.
        let s = Settings {
            node_url: "http://evil.example/rpc".into(),
            ..Settings::default()
        };
        assert!(s.validate().is_err());
        let s = Settings {
            node_url: "http://127.0.0.1.nip.io/rpc".into(),
            ..Settings::default()
        };
        assert!(s.validate().is_err());
        let s = Settings {
            node_url: "http://localhost:8645/rpc".into(),
            ..Settings::default()
        };
        assert!(s.validate().is_ok());
        let s = Settings {
            node_url: "http://127.0.0.1:8645/rpc".into(),
            ..Settings::default()
        };
        assert!(s.validate().is_ok());
        // IP literals (including non-loopback) pass the syntactic check; parse_url
        // still refuses them at start / poll.
        let s = Settings {
            node_url: "http://8.8.8.8/rpc".into(),
            ..Settings::default()
        };
        assert!(s.validate().is_ok());
        assert!(check_node_url(&s.node_url).is_err());
    }

    #[test]
    fn miner_args_cpu_and_gpu() {
        let mut s = Settings {
            address: Some(addr(Network::Testnet)),
            threads: 3,
            ..Settings::default()
        };
        let a = s.miner_args().unwrap();
        assert_eq!(a[0], "mine");
        assert!(a.windows(2).any(|w| w == ["--threads", "3"]));
        assert!(!a.iter().any(|x| x == "--backend"));
        assert!(a.iter().any(|x| x == "--json"));
        s.backend = "cuda".into();
        s.device = 1;
        let a = s.miner_args().unwrap();
        assert!(a.windows(2).any(|w| w == ["--backend", "cuda"]));
        assert!(a.windows(2).any(|w| w == ["--device", "1"]));
        assert!(a.windows(2).any(|w| w == ["--gpu-usage", "100"]));
        assert!(!a.iter().any(|x| x == "--threads"));
        s.gpu_usage = 9;
        assert!(s.validate().is_err());
        s.gpu_usage = 65;
        assert!(s.validate().is_ok());
        let a = s.miner_args().unwrap();
        assert!(a.windows(2).any(|w| w == ["--gpu-usage", "65"]));
        s.address = None;
        assert!(s.miner_args().is_err());
    }

    #[test]
    fn node_url_must_be_loopback() {
        assert!(check_node_url("http://127.0.0.1:8645/rpc").is_ok());
        assert!(check_node_url("http://localhost:8645/rpc").is_ok());
        assert!(check_node_url("http://192.0.2.1:8645/rpc").is_err());
        assert!(check_node_url("http://user:pw@127.0.0.1/rpc").is_err());
        assert!(check_node_url("https://127.0.0.1/rpc").is_err());
    }

    #[test]
    fn save_load_round_trip_and_garbage_falls_back() {
        let d = std::env::temp_dir().join(format!("bbc-ui-set-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(load(&d), Settings::default());
        let s = Settings {
            address: Some(addr(Network::Testnet)),
            threads: 2,
            ..Settings::default()
        };
        save(&d, &s).unwrap();
        assert_eq!(load(&d), s);
        std::fs::write(d.join("settings.json"), b"{not json").unwrap();
        assert_eq!(load(&d), Settings::default());
        std::fs::write(d.join("settings.json"), br#"{"network":"mainnet"}"#).unwrap();
        if bbc_types::params::mainnet_launched() {
            assert_eq!(load(&d).network, "mainnet");
        } else {
            assert_eq!(load(&d), Settings::default());
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
