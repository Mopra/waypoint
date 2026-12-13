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
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!("wp-e2e-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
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
    let home = Home::new("basic");
    std::fs::write(home.path("config.json"), br#"{"auto_start": false}"#).unwrap();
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

/// Runs wp with stdout and stderr in files, not pipes. On Windows a daemon
/// started by wp inherits wp's inheritable handles (stable std cannot turn
/// that off), so a pipe would stay open until the daemon exits.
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
    let home = Home::new("auto");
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
