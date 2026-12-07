//! Local multi-process regtest network: real `bbc-node` processes on loopback, each with
//! its own data directory, config file and log. Partitions are made by restarting nodes
//! with disjoint `connect` lists (no seeds, so addrman is empty and nothing leaks).

use crate::client::Client;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct NodeOpts {
    pub writes: bool,
    pub max_reorg_depth: u64,
    /// `[rpc_limits]` general budget; `None` keeps the node defaults (20/s, burst 100).
    pub rpc_limits: Option<(u32, u32)>,
    /// Listener for RPC (default 127.0.0.1).
    pub rpc_ip: String,
    pub recovery_full_pow: bool,
    /// Proxied-listener mode: `rpc_trust_loopback = false` on `rpc_bind` plus an operator
    /// listener (`rpc_operator_bind`, see [`NodeProc::operator_addr`]).
    pub proxied: bool,
    /// Release-pinned minimum chain work (hex). Set in `reorg_cap` so the guard is on.
    pub min_chain_work: Option<String>,
}

impl Default for NodeOpts {
    fn default() -> Self {
        NodeOpts {
            writes: true,
            max_reorg_depth: 1000,
            rpc_limits: Some((10_000, 10_000)),
            rpc_ip: "127.0.0.1".into(),
            recovery_full_pow: false,
            proxied: false,
            min_chain_work: None,
        }
    }
}

pub struct NodeProc {
    pub name: String,
    pub dir: PathBuf,
    pub p2p: SocketAddr,
    pub rpc_addr: SocketAddr,
    /// Loopback MCP listener (`mcp_bind`, read tools only).
    pub mcp_addr: SocketAddr,
    /// Operator RPC listener (proxied-listener mode only).
    pub operator_addr: Option<SocketAddr>,
    pub opts: NodeOpts,
    pub seed_hex: String,
    pub child: Option<Child>,
    pub node_id: String,
    pub starts: u32,
}

impl NodeProc {
    pub fn rpc(&self) -> Client {
        Client::new(&format!("http://{}", self.rpc_addr))
    }
    pub fn log_path(&self) -> PathBuf {
        self.dir.join(format!("node-{}.log", self.starts))
    }
    pub fn all_logs(&self) -> String {
        let mut s = String::new();
        for i in 1..=self.starts {
            if let Ok(t) = std::fs::read_to_string(self.dir.join(format!("node-{i}.log"))) {
                s.push_str(&t);
            }
        }
        s
    }
    pub fn running(&mut self) -> bool {
        match &mut self.child {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }
}

pub struct Network {
    pub bin: PathBuf,
    pub root: PathBuf,
    pub genesis_ts: u64,
    pub nodes: Vec<NodeProc>,
}

pub fn free_udp() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(0)
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex32() -> String {
    let mut b = [0u8; 32];
    // /dev/urandom: the node identity seed for a throwaway regtest node.
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    }
    hex::encode(b)
}

impl Network {
    pub fn new(bin: &Path, root: &Path, genesis_ts: u64) -> Network {
        let _ = std::fs::create_dir_all(root);
        Network {
            bin: bin.to_path_buf(),
            root: root.to_path_buf(),
            genesis_ts,
            nodes: Vec::new(),
        }
    }

    /// Register a node (not started).
    pub fn add(&mut self, name: &str, opts: NodeOpts) -> usize {
        let dir = self.root.join(name);
        let _ = crate::wallet::private_dir(&dir);
        let ip: std::net::IpAddr = opts.rpc_ip.parse().unwrap_or([127, 0, 0, 1].into());
        let rpc_port = TcpListener::bind((ip, 0))
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .unwrap_or(0);
        self.nodes.push(NodeProc {
            name: name.into(),
            p2p: format!("127.0.0.1:{}", free_udp())
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0))),
            rpc_addr: SocketAddr::new(ip, rpc_port),
            mcp_addr: SocketAddr::from((
                [127, 0, 0, 1],
                TcpListener::bind("127.0.0.1:0")
                    .and_then(|l| l.local_addr())
                    .map(|a| a.port())
                    .unwrap_or(0),
            )),
            operator_addr: opts.proxied.then(|| {
                SocketAddr::from((
                    [127, 0, 0, 1],
                    TcpListener::bind("127.0.0.1:0")
                        .and_then(|l| l.local_addr())
                        .map(|a| a.port())
                        .unwrap_or(0),
                ))
            }),
            dir,
            opts,
            seed_hex: random_hex32(),
            child: None,
            node_id: String::new(),
            starts: 0,
        });
        self.nodes.len() - 1
    }

    fn config(&self, i: usize, connect: &[usize]) -> String {
        let n = &self.nodes[i];
        let peers: Vec<String> = connect
            .iter()
            .map(|&j| format!("\"{}\"", self.nodes[j].p2p))
            .collect();
        let mut s = format!(
            "network = \"regtest\"\ndata_dir = \"{}\"\np2p_bind = \"{}\"\nrpc_bind = \"{}\"\n\
             rpc_allow_writes = {}\nrpc_peer_list = true\nconnect = [{}]\nseeds = []\n\
             genesis_timestamp = {}\nnode_key_seed = \"{}\"\nrecovery_full_pow = {}\n\
             mcp_bind = \"{}\"\n\n\
             [limits]\nmax_reorg_depth = {}\nstate_snapshot_interval = 16\nstate_snapshots_kept = 2\n\
             peer_msgs_per_sec = 5000.0\npeer_bytes_per_sec = 200000000.0\npeer_txs_per_sec = 5000.0\n",
            n.dir.join("data").display(),
            n.p2p,
            n.rpc_addr,
            n.opts.writes,
            peers.join(", "),
            self.genesis_ts,
            n.seed_hex,
            n.opts.recovery_full_pow,
            n.mcp_addr,
            n.opts.max_reorg_depth,
        );
        if let Some(w) = &n.opts.min_chain_work {
            let insert = format!("min_chain_work = \"{w}\"\n");
            let Some(i) = s.find("[limits]") else {
                panic!("config template lost [limits]");
            };
            s.insert_str(i, &insert);
        }
        if let Some(op) = n.operator_addr {
            let insert = format!("rpc_trust_loopback = false\nrpc_operator_bind = \"{op}\"\n");
            let Some(i) = s.find("[limits]") else {
                panic!("config template lost [limits]");
            };
            s.insert_str(i, &insert);
        }
        if let Some((burst, per_sec)) = n.opts.rpc_limits {
            s.push_str(&format!(
                "\n[rpc_limits]\nburst = {burst}\nper_sec = {per_sec}\n"
            ));
        }
        s.push_str("\n[log]\nfilter = \"info\"\nformat = \"json\"\n");
        s
    }

    /// Start node `i` dialling `connect`; waits for the status line and /health.
    pub fn start(&mut self, i: usize, connect: &[usize]) -> Result<(), String> {
        let cfg = self.config(i, connect);
        let n = &mut self.nodes[i];
        if n.running() {
            return Err(format!("{} already running", n.name));
        }
        let cfg_path = n.dir.join("node.toml");
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&cfg_path)
                .map_err(|e| format!("write config: {e}"))?;
            f.write_all(cfg.as_bytes()).map_err(|e| e.to_string())?;
        }
        n.starts += 1;
        let log = std::fs::File::create(n.log_path()).map_err(|e| e.to_string())?;
        let mut child = Command::new(&self.bin)
            .arg("--config")
            .arg(&cfg_path)
            .env_remove("BBC_LOG")
            .env_remove("BBC_LOG_FORMAT")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(log))
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.bin.display()))?;
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut r = BufReader::new(stdout);
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            let _ = tx.send(line);
            // drain the rest so the pipe never blocks the node
            let mut sink = String::new();
            while r.read_line(&mut sink).map(|k| k > 0).unwrap_or(false) {
                sink.clear();
            }
        });
        let line = rx
            .recv_timeout(Duration::from_secs(60))
            .map_err(|_| format!("{}: no status line", n.name))?;
        let v: serde_json::Value = serde_json::from_str(line.trim()).map_err(|e| {
            let log = std::fs::read_to_string(n.log_path()).unwrap_or_default();
            let tail: String = log
                .lines()
                .rev()
                .take(20)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            format!("{}: status line: {e}: {line:?}; log: {tail}", n.name)
        })?;
        n.node_id = v["node_id"].as_str().unwrap_or("").to_string();
        n.child = Some(child);
        let c = n.rpc();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !c.health() {
            if Instant::now() > deadline {
                return Err(format!("{}: rpc not healthy", n.name));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    /// Graceful stop (SIGTERM, then SIGKILL after 10 s).
    pub fn stop(&mut self, i: usize) {
        let n = &mut self.nodes[i];
        if let Some(mut c) = n.child.take() {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(c.id().to_string())
                .status();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(Some(_)) = c.try_wait() {
                    break;
                }
                if Instant::now() > deadline {
                    let _ = c.kill();
                    let _ = c.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    /// kill -9.
    pub fn kill9(&mut self, i: usize) {
        if let Some(mut c) = self.nodes[i].child.take() {
            let _ = c.kill(); // SIGKILL
            let _ = c.wait();
        }
    }

    pub fn stop_all(&mut self) {
        for i in 0..self.nodes.len() {
            self.stop(i);
        }
    }

    pub fn rpc(&self, i: usize) -> Client {
        self.nodes[i].rpc()
    }

    /// Wait until node `i` reports at least `want` connected peers.
    pub fn wait_peers(&self, i: usize, want: usize, secs: u64) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let p = self.rpc(i).peers().unwrap_or_default();
            if p.len() >= want {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "{}: {} peers, wanted {want}",
                    self.nodes[i].name,
                    p.len()
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Wait until every node in `set` has the same tip; returns it.
    pub fn wait_sync(&self, set: &[usize], secs: u64) -> Result<(u64, String), String> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let tips: Vec<Result<(u64, String), String>> =
                set.iter().map(|&i| self.rpc(i).tip()).collect();
            if let Some(Ok(first)) = tips.first()
                && tips.iter().all(|t| t.as_ref().ok() == Some(first))
            {
                return Ok(first.clone());
            }
            if Instant::now() > deadline {
                let desc: Vec<String> = set
                    .iter()
                    .zip(&tips)
                    .map(|(&i, t)| format!("{}={:?}", self.nodes[i].name, t.as_ref().map(|x| x.0)))
                    .collect();
                return Err(format!("no sync after {secs}s: {}", desc.join(" ")));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Ban lines in all logs so far.
    pub fn ban_lines(&self) -> Vec<String> {
        let mut v = Vec::new();
        for n in &self.nodes {
            for l in n.all_logs().lines() {
                if l.contains("\"peer banned\"")
                    || l.contains("banned peer")
                    || l.contains("\"ban\"")
                {
                    v.push(format!("{}: {}", n.name, crate::http::trunc(l)));
                }
            }
        }
        v
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        for i in 0..self.nodes.len() {
            self.kill9(i);
        }
    }
}
