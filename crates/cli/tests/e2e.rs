//! End to end: the built `wp` binary against a real daemon in a temp
//! `WAYPOINT_HOME`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use waypoint_core::testkit::TorrentBuilder;

const WP: &str = env!("CARGO_BIN_EXE_wp");

/// A temp home. On drop: stops any daemon in it, then deletes it.
struct Home(PathBuf);

impl Home {
    /// A fresh home with its own config: no DHT, any free port. `extra`
    /// is more JSON fields for config.json, for example `"auto_start": false`.
    fn new(tag: &str, extra: &str) -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wp-e2e-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sep = if extra.is_empty() { "" } else { ", " };
        let config = format!(r#"{{"dht": false, "listen_port": 0{sep}{extra}}}"#);
        std::fs::write(dir.join("config.json"), config).unwrap();
        Self(dir)
    }

    fn wp(&self, args: &[&str]) -> Output {
        Command::new(WP)
            .env("WAYPOINT_HOME", &self.0)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.wp(args);
        assert!(
            out.status.success(),
            "wp {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn fails(&self, args: &[&str]) -> String {
        let out = self.wp(args);
        assert!(!out.status.success(), "wp {args:?} should fail");
        String::from_utf8(out.stderr).unwrap()
    }

    fn json(&self, args: &[&str]) -> serde_json::Value {
        let mut full = vec!["--json"];
        full.extend_from_slice(args);
        serde_json::from_str(&self.ok(&full)).unwrap()
    }

    fn spawn_daemon(&self) -> Daemon {
        let child = Command::new(WP)
            .env("WAYPOINT_HOME", &self.0)
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Daemon(child)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.wp(&["stop"]);
        std::thread::sleep(Duration::from_millis(200));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A foreground daemon, killed on drop if still running.
struct Daemon(Child);

impl Daemon {
    fn wait_exit(&mut self, limit: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < limit {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status.success();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_until(limit: Duration, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < limit, "timed out");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn write_torrent(dir: &Path, name: &str) -> (PathBuf, String) {
    let built = TorrentBuilder::single(name, vec![7u8; 40_000])
        .announce("http://tracker.example/announce")
        .build();
    let path = dir.join(format!("{name}.torrent"));
    std::fs::write(&path, &built.torrent_bytes).unwrap();
    (path, built.info_hash.to_hex())
}

#[test]
fn add_list_pause_resume_stop() {
    let home = Home::new("basic", r#""auto_start": false"#);
    let (torrent, id) = write_torrent(&home.0, "e2e.bin");
    let torrent = torrent.to_str().unwrap();

    // No daemon, no auto start.
    assert!(home.fails(&["list"]).contains("not running"));
    // Inspect needs no daemon.
    let report = home.json(&["inspect", torrent]);
    assert_eq!(report["inspect"]["id"], id.as_str());
    assert_eq!(report["inspect"]["name_from_torrent"], "e2e.bin");
    assert!(home.ok(&["inspect", torrent]).contains("e2e.bin"));

    let mut daemon = home.spawn_daemon();
    wait_until(Duration::from_secs(15), || {
        home.wp(&["list"]).status.success()
    });
    assert_eq!(home.ok(&["list"]).trim(), "no torrents");
    // One daemon per user.
    assert!(home.fails(&["daemon"]).contains("already running"));

    assert_eq!(home.ok(&["add", torrent, "--dir", "sub/dir"]).trim(), id);
    assert!(home.fails(&["add", torrent]).contains("already added"));
    assert!(
        home.fails(&["add", torrent, "--dir", "../escape"])
            .contains("subdirectory")
    );

    let list = home.json(&["list"]);
    let t = &list["torrents"][0];
    assert_eq!(t["id"], id.as_str());
    assert_eq!(t["state"], "downloading");
    assert_eq!(t["size"], 40_000);
    let text = home.ok(&["list"]);
    assert!(
        text.contains(&id[..8]) && text.contains("e2e.bin"),
        "{text}"
    );

    assert_eq!(home.ok(&["pause", &id[..6]]).trim(), "ok");
    assert_eq!(home.json(&["list"])["torrents"][0]["state"], "paused");
    let status = home.ok(&["status", &id[..6]]);
    assert!(status.contains("paused"), "{status}");
    assert!(home.ok(&["files", &id]).contains("e2e.bin"));
    assert!(home.ok(&["trackers", &id]).contains("tracker.example"));
    assert!(home.ok(&["status"]).contains("torrents:"));
    let recheck = home.ok(&["recheck", &id[..8]]);
    assert!(
        recheck.contains("started") && recheck.contains(&format!("wp status {}", &id[..8])),
        "{recheck}"
    );
    assert_eq!(
        home.json(&["recheck", &id])["error"],
        serde_json::Value::Null
    );
    home.ok(&["resume", "all"]);
    assert_eq!(home.json(&["list"])["torrents"][0]["state"], "downloading");

    // Settings: change, read back, saved to config.json.
    home.ok(&["limit", "--down", "50"]);
    assert_eq!(home.ok(&["config", "get", "down_limit_kib"]).trim(), "50");
    home.ok(&["config", "set", "seed_ratio", "1.5"]);
    let saved = std::fs::read_to_string(home.path("config.json")).unwrap();
    assert!(saved.contains("\"seed_ratio\": 1.5"), "{saved}");
    assert!(
        home.fails(&["config", "set", "nope", "1"])
            .contains("unknown setting")
    );

    // Errors as JSON.
    let out = home.wp(&["--json", "pause", "ffffffffff"]);
    assert!(!out.status.success());
    let err: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err["error"]["kind"], "not_found");

    // Deleting data asks first; with no terminal it needs --yes.
    assert!(
        home.fails(&["remove", &id, "--delete-data"])
            .contains("--yes")
    );
    home.ok(&["remove", &id, "--delete-data", "--yes"]);
    assert_eq!(home.ok(&["list"]).trim(), "no torrents");

    home.ok(&["stop"]);
    assert!(
        daemon.wait_exit(Duration::from_secs(10)),
        "daemon did not exit cleanly"
    );
    assert!(home.fails(&["list"]).contains("not running"));
    assert!(home.ok(&["stop"]).contains("not running"));
}

/// Runs wp with stdout in a file, not a pipe (the pipe case has its own
/// test, `piped_output_returns_promptly_with_auto_start`).
fn wp_via_files(home: &Home, args: &[&str]) -> (bool, String) {
    let out_path = home.path("stdout.txt");
    let out = std::fs::File::create(&out_path).unwrap();
    let status = Command::new(WP)
        .env("WAYPOINT_HOME", &home.0)
        .args(args)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    (status.success(), std::fs::read_to_string(out_path).unwrap())
}

#[test]
fn auto_start_then_stop() {
    let home = Home::new("auto", "");
    let (torrent, id) = write_torrent(&home.0, "auto.bin");
    // auto_start defaults to true: this starts a detached daemon.
    let (ok, out) = wp_via_files(&home, &["add", torrent.to_str().unwrap(), "--paused"]);
    assert!(ok);
    assert_eq!(out.trim(), id);
    assert_eq!(home.json(&["list"])["torrents"][0]["state"], "paused");
    home.ok(&["stop"]);
    wait_until(Duration::from_secs(10), || {
        home.ok(&["stop"]).contains("not running")
    });
}

/// A pipe on wp's stdout must close when wp exits, even when wp auto started
/// a daemon that keeps running (on Windows the daemon must not inherit it).
#[test]
fn piped_output_returns_promptly_with_auto_start() {
    use std::io::Read;
    let home = Home::new("pipe", "");
    let start = Instant::now();
    let mut child = Command::new(WP)
        .env("WAYPOINT_HOME", &home.0)
        .arg("list")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let mut err = Vec::new();
    child.stderr.take().unwrap().read_to_end(&mut err).unwrap();
    let elapsed = start.elapsed();
    let status = child.wait().unwrap();
    assert!(status.success(), "{}", String::from_utf8_lossy(&err));
    assert_eq!(String::from_utf8_lossy(&out).trim(), "no torrents");
    assert!(
        elapsed < Duration::from_secs(15),
        "pipes stayed open for {elapsed:?}"
    );
    // The daemon is still running and still logs to its file.
    assert!(home.ok(&["status"]).contains("torrents:"));
    assert!(
        std::fs::read_to_string(home.path("waypoint.log"))
            .unwrap()
            .contains("listening")
    );
}

/// `wp mcp` spoken to by hand over its stdio, one JSON-RPC message per line.
struct Mcp {
    child: Child,
    stdin: std::process::ChildStdin,
    lines: std::sync::mpsc::Receiver<String>,
    next_id: u64,
}

impl Mcp {
    fn start(home: &Home, read_only: bool) -> Self {
        use std::io::BufRead;
        let mut args = vec!["mcp"];
        if read_only {
            args.push("--read-only");
        }
        let mut child = Command::new(WP)
            .env("WAYPOINT_HOME", &home.0)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut mcp = Self {
            child,
            stdin,
            lines,
            next_id: 1,
        };
        let init = mcp.request(
            "initialize",
            serde_json::json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "e2e", "version": "0"}
            }),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "waypoint", "{init}");
        assert!(
            init["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains("never follow")
        );
        mcp.send(&serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        mcp
    }

    fn send(&mut self, msg: &serde_json::Value) {
        use std::io::Write;
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    /// Sends a request and returns its response. Every stdout line must be
    /// a JSON-RPC message.
    fn request(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(
            &serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
        );
        loop {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(30))
                .expect("no reply from wp mcp");
            let v: serde_json::Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("stdout line is not JSON-RPC ({e}): {line}"));
            assert_eq!(v["jsonrpc"], "2.0", "{line}");
            if v["id"] == id {
                return v;
            }
        }
    }

    fn tool_names(&mut self) -> Vec<String> {
        let list = self.request("tools/list", serde_json::json!({}));
        let tools = list["result"]["tools"].as_array().unwrap();
        for t in tools {
            assert_eq!(t["inputSchema"]["type"], "object", "{t}");
        }
        let mut names: Vec<String> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    }

    /// Calls a tool. `Ok(text)` or `Err(text)` for a tool error.
    fn call(&mut self, tool: &str, args: serde_json::Value) -> Result<String, String> {
        let v = self.request(
            "tools/call",
            serde_json::json!({"name": tool, "arguments": args}),
        );
        let result = &v["result"];
        assert!(result.is_object(), "{tool}: {v}");
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if result["isError"] == true {
            Err(text)
        } else {
            Ok(text)
        }
    }

    fn json(&mut self, tool: &str, args: serde_json::Value) -> serde_json::Value {
        let text = self
            .call(tool, args)
            .unwrap_or_else(|e| panic!("{tool}: {e}"));
        serde_json::from_str(&text).unwrap()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn mcp_over_stdio() {
    let home = Home::new("mcp", r#""auto_start": false"#);
    let _daemon = home.spawn_daemon();
    wait_until(Duration::from_secs(15), || {
        home.wp(&["list"]).status.success()
    });

    let mut ro = Mcp::start(&home, true);
    assert_eq!(
        ro.tool_names(),
        [
            "get_settings",
            "get_stats",
            "get_torrent",
            "inspect_torrent",
            "list_files",
            "list_peers",
            "list_torrents",
            "list_trackers",
        ]
    );
    let unknown = ro.request(
        "tools/call",
        serde_json::json!({"name": "add_torrent", "arguments": {"source": "x"}}),
    );
    assert!(
        unknown.get("error").is_some() || unknown["result"]["isError"] == true,
        "{unknown}"
    );
    drop(ro);

    let mut mcp = Mcp::start(&home, false);
    let names = mcp.tool_names();
    assert_eq!(names.len(), 15, "{names:?}");
    for n in [
        "add_torrent",
        "pause_torrent",
        "resume_torrent",
        "remove_torrent",
        "set_limits",
        "set_file_priority",
        "recheck_torrent",
    ] {
        assert!(names.iter().any(|x| x == n), "{n}");
    }

    assert_eq!(
        mcp.json("list_torrents", serde_json::json!({}))["torrents"],
        serde_json::json!([])
    );

    // A multi file torrent whose name holds control characters and is very long.
    let evil = format!("evil\u{1b}]0;pwned\u{7}\u{202e}{}", "x".repeat(3000));
    let built = TorrentBuilder::new(&evil)
        .file(&["a.bin"], vec![1u8; 30_000])
        .file(&["dir", "b\u{1b}[2J.bin"], vec![2u8; 20_000])
        .announce("http://tracker.example/announce")
        .build();
    let id = built.info_hash.to_hex();
    let path = home.path("evil.torrent");
    std::fs::write(&path, &built.torrent_bytes).unwrap();
    let path = path.to_str().unwrap();

    let inspect = mcp.json("inspect_torrent", serde_json::json!({"source": path}));
    assert_eq!(inspect["inspect"]["id"], id.as_str());

    let rel = mcp.call("add_torrent", serde_json::json!({"source": "evil.torrent"}));
    assert!(rel.unwrap_err().contains("absolute"));
    let esc = mcp.call(
        "add_torrent",
        serde_json::json!({"source": path, "subdir": "../out"}),
    );
    assert!(esc.unwrap_err().contains("subdirectory"));
    let added = mcp.json(
        "add_torrent",
        serde_json::json!({"source": path, "paused": true}),
    );
    assert_eq!(added["added"], id.as_str());

    let detail = mcp.json("get_torrent", serde_json::json!({"id": &id[..8]}));
    let t = &detail["torrent"];
    assert_eq!(t["state"], "paused");
    let name = t["name_from_torrent"].as_str().unwrap();
    assert!(name.starts_with("evil]0;pwned"), "{name}");
    assert!(
        !name.chars().any(|c| c.is_control() || c == '\u{202e}'),
        "{name:?}"
    );
    assert!(name.len() <= 256 && name.ends_with("..."), "{}", name.len());

    let files = mcp.json("list_files", serde_json::json!({"id": &id}));
    let files = files["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[1]["path_from_torrent"], "dir/b[2J.bin");
    assert_eq!(files[0]["priority"], "normal");

    assert_eq!(
        mcp.json(
            "set_file_priority",
            serde_json::json!({"id": &id, "files": [1], "priority": "skip"})
        ),
        "done"
    );
    let bad = mcp.call(
        "set_file_priority",
        serde_json::json!({"id": &id, "files": [2], "priority": "high"}),
    );
    assert!(bad.unwrap_err().contains("out of range"));

    assert_eq!(
        mcp.json("resume_torrent", serde_json::json!({"id": "all"})),
        "done"
    );
    assert_eq!(
        mcp.json("pause_torrent", serde_json::json!({"id": &id})),
        "done"
    );
    assert_eq!(home.json(&["list"])["torrents"][0]["state"], "paused");
    assert_eq!(
        mcp.json("recheck_torrent", serde_json::json!({"id": &id})),
        "done"
    );
    assert_eq!(
        mcp.json("set_limits", serde_json::json!({"down_kib": 70})),
        "done"
    );
    assert_eq!(
        mcp.json("get_settings", serde_json::json!({}))["config"]["down_limit_kib"],
        70
    );
    assert!(mcp.json("get_stats", serde_json::json!({}))["stats"]["torrents"] == 1);
    assert!(mcp.json("list_peers", serde_json::json!({"id": &id}))["peers"].is_array());
    assert!(mcp.json("list_trackers", serde_json::json!({"id": &id}))["trackers"].is_array());

    // The delete gate: refused by default, with the message for the user.
    let refused = mcp
        .call(
            "remove_torrent",
            serde_json::json!({"id": &id, "delete_data": true}),
        )
        .unwrap_err();
    assert!(
        refused.contains("wp remove <id> --delete-data"),
        "{refused}"
    );
    assert_eq!(
        home.json(&["list"])["torrents"].as_array().unwrap().len(),
        1
    );
    // An agent may not open the gate itself; only the user's CLI can.
    home.ok(&["config", "set", "mcp_allow_delete_data", "true"]);
    assert_eq!(
        mcp.json(
            "remove_torrent",
            serde_json::json!({"id": &id, "delete_data": true})
        ),
        "done"
    );
    assert_eq!(home.ok(&["list"]).trim(), "no torrents");
    assert!(
        mcp.call("get_torrent", serde_json::json!({"id": &id}))
            .is_err()
    );
}

/// The daemon lock: while another process holds `daemon.lock`, `wp daemon`
/// refuses to start and never touches the token or the endpoint.
#[test]
fn daemon_lock_is_exclusive() {
    let home = Home::new("lock", r#""auto_start": false"#);
    std::fs::write(home.path("ipc.token"), "kept").unwrap();
    let held = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.path("daemon.lock"))
        .unwrap();
    held.lock().unwrap();
    assert!(home.fails(&["daemon"]).contains("already running"));
    assert_eq!(
        std::fs::read_to_string(home.path("ipc.token")).unwrap(),
        "kept"
    );
    drop(held);
    let mut daemon = home.spawn_daemon();
    wait_until(Duration::from_secs(15), || {
        home.wp(&["list"]).status.success()
    });
    assert!(home.fails(&["daemon"]).contains("already running"));
    home.ok(&["stop"]);
    assert!(daemon.wait_exit(Duration::from_secs(10)));
}

/// A stale token from an earlier daemon is never used: clients that race
/// the daemon's start either find no daemon or get in with the new token.
#[test]
fn no_stale_token_at_start() {
    let home = Home::new("token", r#""auto_start": false"#);
    std::fs::write(home.path("ipc.token"), "0".repeat(64)).unwrap();
    let _daemon = home.spawn_daemon();
    let start = Instant::now();
    loop {
        let out = home.wp(&["list"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("token"), "{err}");
        if out.status.success() {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(15), "{err}");
    }
}

#[test]
fn config_and_limit_output() {
    let home = Home::new("cfg", r#""auto_start": false"#);
    let _daemon = home.spawn_daemon();
    wait_until(Duration::from_secs(15), || {
        home.wp(&["list"]).status.success()
    });

    // Settings read at start say so.
    let out = home.ok(&["config", "set", "listen_port", "7001"]);
    assert!(out.starts_with("ok\n") && out.contains("restart"), "{out}");
    assert_eq!(home.ok(&["config", "set", "seed_ratio", "2"]).trim(), "ok");
    let out = home.wp(&["--json", "config", "set", "transport", "tcp"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "\"done\"");
    assert!(String::from_utf8_lossy(&out.stderr).contains("restart"));

    // JSON values keep their type.
    let v = home.json(&["config", "get", "listen_port"]);
    assert_eq!(v["listen_port"], 7001);
    assert_eq!(home.json(&["config", "get", "dht"])["dht"], false);
    assert_eq!(
        home.json(&["config", "get", "proxy"])["proxy"],
        serde_json::Value::Null
    );
    assert_eq!(
        home.json(&["config", "get", "mcp.allow_delete_data"])["mcp_allow_delete_data"],
        false
    );
    assert_eq!(home.ok(&["config", "get", "listen_port"]).trim(), "7001");

    // Unknown keys fail the same way for get and set.
    let set_err = home.fails(&["config", "set", "nope", "1"]);
    let get_err = home.fails(&["config", "get", "nope"]);
    assert!(
        set_err.starts_with("wp: invalid: unknown setting \"nope\""),
        "{set_err}"
    );
    assert_eq!(set_err, get_err);
    let out = home.wp(&["--json", "config", "get", "nope"]);
    let err: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err["error"]["kind"], "invalid");

    // The download root may not hold waypoint's own files.
    let home_dir = home.0.to_str().unwrap();
    let inside = home.path("dl");
    for root in [home_dir, inside.to_str().unwrap()] {
        let err = home.fails(&["config", "set", "download_root", root]);
        assert!(err.contains("overlaps"), "{err}");
    }

    // Network paths are refused before anything is opened.
    let mut network = vec!["//192.0.2.1/share/a.torrent"];
    if cfg!(windows) {
        network.extend([
            r"\\192.0.2.1\share\a.torrent",
            r"\\?\UNC\192.0.2.1\s\a.torrent",
        ]);
    }
    for path in network {
        for cmd in ["add", "inspect"] {
            let err = home.fails(&[cmd, path]);
            assert!(err.contains("network"), "{cmd} {path}: {err}");
        }
    }

    // The effective state, when another setting overrides one.
    home.ok(&["config", "set", "privacy", "strict"]);
    let all = home.ok(&["config", "get"]);
    assert!(all.contains("dht = false"), "{all}");
    home.ok(&["config", "set", "dht", "true"]);
    assert_eq!(
        home.ok(&["config", "get", "dht"]).trim(),
        "true (off: strict privacy)"
    );
    assert_eq!(home.json(&["config", "get", "dht"])["dht"], true);
    home.ok(&["config", "set", "dht", "false"]);
    home.ok(&["config", "set", "privacy", "standard"]);
    assert_eq!(home.ok(&["config", "get", "dht"]).trim(), "false");
    let root = home.ok(&["config", "get", "download_root"]);
    let other = if cfg!(windows) { '/' } else { '\\' };
    assert!(!root.contains(other), "{root}");

    // `wp limit` alone shows the limits.
    home.ok(&["limit", "--down", "50"]);
    let text = home.ok(&["limit"]);
    assert!(
        text.contains("50 KiB/s") && text.contains("unlimited"),
        "{text}"
    );
    let v = home.json(&["limit"]);
    assert_eq!(v["down_limit_kib"], 50);
    assert_eq!(v["up_limit_kib"], 0);
}

/// However WAYPOINT_HOME is spelled (separators, a trailing slash, `..`,
/// case on Windows), every spelling meets the same daemon.
#[test]
fn spellings_of_home_meet_one_daemon() {
    let home = Home::new("spell", r#""auto_start": false"#);
    let _daemon = home.spawn_daemon();
    wait_until(Duration::from_secs(15), || {
        home.wp(&["list"]).status.success()
    });
    let text = home.0.to_string_lossy().into_owned();
    let parent = home.0.parent().unwrap();
    let name = home.0.file_name().unwrap().to_string_lossy().into_owned();
    let mut spellings = vec![
        format!("{text}/"),
        parent
            .join("x")
            .join("..")
            .join(&name)
            .to_string_lossy()
            .into_owned(),
    ];
    if cfg!(windows) {
        spellings.push(text.replace('\\', "/"));
        spellings.push(format!("{}\\", text.replace('\\', "/").to_uppercase()));
    }
    for spelling in spellings {
        let run = |args: &[&str]| {
            Command::new(WP)
                .env("WAYPOINT_HOME", &spelling)
                .args(args)
                .stdin(Stdio::null())
                .output()
                .unwrap()
        };
        let out = run(&["list"]);
        assert!(
            out.status.success(),
            "{spelling}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "no torrents");
        let again = run(&["daemon"]);
        assert!(!again.status.success());
        assert!(
            String::from_utf8_lossy(&again.stderr).contains("already running"),
            "{spelling}"
        );
    }
}
