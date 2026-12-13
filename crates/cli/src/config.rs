//! Config file and data directory paths (PLAN 3.5), from environment
//! variables only.
//!
//! `WAYPOINT_HOME`, when set, overrides everything: data and config both
//! live there and the default download root is `$WAYPOINT_HOME/downloads`.
//! Tests and portable installs use it.

use std::path::{Path, PathBuf};

use waypoint_core::app::model::Settings;

use crate::ipc::Endpoint;

/// Overrides the data and config directory.
pub const HOME_ENV: &str = "WAYPOINT_HOME";
/// Largest config.json read.
const CONFIG_FILE_MAX: u64 = 1024 * 1024;

/// Where waypoint keeps its files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    /// Torrent copies, resume data, DHT state, IPC token, log.
    pub data_dir: PathBuf,
    /// `config.json`.
    pub config_dir: PathBuf,
    /// Used when the config has no download root.
    pub default_download_root: PathBuf,
}

impl Paths {
    /// Paths for this user, from the environment.
    pub fn from_env() -> Result<Self, String> {
        paths_from(|k| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .ok_or_else(|| {
            format!("cannot find a home directory: set {HOME_ENV} to a directory for waypoint")
        })
        .map(Self::normalised)
    }

    /// The same directories in one spelling, however the environment wrote
    /// them (slashes, a trailing slash, `..`, case, symlinks): the endpoint
    /// name, lock and token all derive from `data_dir`, so two spellings of
    /// one home must meet the same daemon.
    fn normalised(self) -> Self {
        let data_dir = normalise_dir(&self.data_dir);
        let config_dir = normalise_dir(&self.config_dir);
        let default_download_root = match self.default_download_root.file_name() {
            Some(name) if self.default_download_root.parent() == Some(&self.data_dir) => {
                data_dir.join(name)
            }
            _ => clean_path(&self.default_download_root),
        };
        Self {
            data_dir,
            config_dir,
            default_download_root,
        }
    }

    /// `config.json`.
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.json")
    }

    /// `ipc.token`.
    pub fn token_file(&self) -> PathBuf {
        self.data_dir.join("ipc.token")
    }

    /// `daemon.lock`, held exclusively by the running daemon.
    pub fn lock_file(&self) -> PathBuf {
        self.data_dir.join("daemon.lock")
    }

    /// `waypoint.log`, where a detached daemon writes.
    pub fn log_file(&self) -> PathBuf {
        self.data_dir.join("waypoint.log")
    }

    /// The daemon's socket or pipe. One per data directory, so two
    /// `WAYPOINT_HOME`s never meet.
    pub fn endpoint(&self) -> Endpoint {
        endpoint_for(&self.data_dir)
    }
}

#[cfg(windows)]
fn endpoint_for(data_dir: &Path) -> Endpoint {
    let key = data_dir.to_string_lossy().to_lowercase();
    Endpoint(format!(r"\\.\pipe\waypoint-{:016x}", fnv1a(key.as_bytes())))
}

#[cfg(unix)]
fn endpoint_for(data_dir: &Path) -> Endpoint {
    Endpoint(
        data_dir
            .join("run")
            .join("wp.sock")
            .to_string_lossy()
            .into_owned(),
    )
}

/// FNV-1a, 64 bit: a stable short name for a directory.
#[cfg_attr(unix, allow(dead_code))]
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// The directory rules, over an environment lookup. Pure, for tests.
fn paths_from(env: impl Fn(&str) -> Option<PathBuf>) -> Option<Paths> {
    if let Some(home) = env(HOME_ENV) {
        return Some(Paths {
            data_dir: home.clone(),
            config_dir: home.clone(),
            default_download_root: home.join("downloads"),
        });
    }
    if cfg!(windows) {
        let data = env("LOCALAPPDATA")?.join("waypoint");
        let profile = env("USERPROFILE")?;
        return Some(Paths {
            data_dir: data.clone(),
            config_dir: data,
            default_download_root: profile.join("Downloads").join("waypoint"),
        });
    }
    let home = env("HOME")?;
    let downloads = home.join("Downloads").join("waypoint");
    if cfg!(target_os = "macos") {
        let dir = home
            .join("Library")
            .join("Application Support")
            .join("waypoint");
        return Some(Paths {
            data_dir: dir.clone(),
            config_dir: dir,
            default_download_root: downloads,
        });
    }
    let data = env("XDG_DATA_HOME")
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".local").join("share"))
        .join("waypoint");
    let config = env("XDG_CONFIG_HOME")
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"))
        .join("waypoint");
    Some(Paths {
        data_dir: data,
        config_dir: config,
        default_download_root: downloads,
    })
}

/// Creates `dir` if needed and returns its resolved path. On Windows the
/// `\\?\` prefix `canonicalize` adds to drive paths is removed again. Falls
/// back to the cleaned spelling when the directory cannot be created.
pub fn normalise_dir(dir: &Path) -> PathBuf {
    let _ = std::fs::create_dir_all(dir);
    match std::fs::canonicalize(dir) {
        Ok(real) => strip_verbatim(real),
        Err(_) => clean_path(dir),
    }
}

/// `\\?\C:\x` to `C:\x`; anything else unchanged.
fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => p,
    }
}

/// One spelling: platform separators, no `.`, `..` folded, no trailing slash.
pub fn clean_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Reads `config.json` (missing file: defaults) and fills in the download root.
pub fn load_settings(paths: &Paths) -> Result<Settings, String> {
    let file = paths.config_file();
    let mut settings = match std::fs::metadata(&file) {
        Ok(meta) if meta.len() > CONFIG_FILE_MAX => {
            return Err(format!("{} is larger than 1 MiB", file.display()));
        }
        Ok(_) => {
            let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            serde_json::from_slice::<Settings>(&bytes)
                .map_err(|e| format!("{}: {e}", file.display()))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settings::default(),
        Err(e) => return Err(format!("{}: {e}", file.display())),
    };
    if settings.download_root.as_os_str().is_empty() {
        settings.download_root = paths.default_download_root.clone();
    }
    settings.download_root = clean_path(&settings.download_root);
    if !settings.download_root.is_absolute() {
        return Err(format!(
            "download_root in {} must be an absolute path",
            file.display()
        ));
    }
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<PathBuf> {
        let map: HashMap<String, PathBuf> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), PathBuf::from(v)))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn home_override_wins() {
        let p = paths_from(env(&[(HOME_ENV, "/x/wp"), ("HOME", "/home/u")])).unwrap();
        assert_eq!(p.data_dir, PathBuf::from("/x/wp"));
        assert_eq!(p.config_dir, PathBuf::from("/x/wp"));
        assert_eq!(
            p.default_download_root,
            PathBuf::from("/x/wp").join("downloads")
        );
        assert_eq!(p.config_file(), PathBuf::from("/x/wp").join("config.json"));
    }

    #[test]
    fn spellings_of_one_home_meet() {
        let base = std::env::temp_dir().join(format!("wp-spell-{}", std::process::id()));
        let plain = base.join("home");
        let text = plain.to_string_lossy().into_owned();
        let mut spellings = vec![
            plain.clone(),
            PathBuf::from(format!("{text}/")),
            base.join(".").join("x").join("..").join("home"),
        ];
        if cfg!(windows) {
            spellings.push(PathBuf::from(text.replace('\\', "/")));
            spellings.push(PathBuf::from(format!("{}\\", text.to_uppercase())));
        }
        let first = paths_from(env(&[(HOME_ENV, &text)])).unwrap().normalised();
        assert!(!first.data_dir.to_string_lossy().starts_with(r"\\?\"));
        assert!(first.data_dir.is_dir());
        for s in spellings {
            let p = paths_from(env(&[(HOME_ENV, s.to_str().unwrap())]))
                .unwrap()
                .normalised();
            assert_eq!(p.endpoint(), first.endpoint(), "{s:?}");
            assert_eq!(p.lock_file(), first.lock_file(), "{s:?}");
            assert_eq!(p.token_file(), first.token_file(), "{s:?}");
            assert_eq!(p.default_download_root, first.data_dir.join("downloads"));
        }
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn clean_path_folds() {
        let p = clean_path(Path::new("/a/./b/../c/"));
        assert_eq!(p, PathBuf::from("/a").join("c"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_dirs() {
        let p = paths_from(env(&[
            ("LOCALAPPDATA", r"C:\U\AppData\Local"),
            ("USERPROFILE", r"C:\U"),
        ]))
        .unwrap();
        assert_eq!(p.data_dir, PathBuf::from(r"C:\U\AppData\Local\waypoint"));
        assert_eq!(
            p.default_download_root,
            PathBuf::from(r"C:\U\Downloads\waypoint")
        );
        assert!(paths_from(env(&[])).is_none());
        assert!(p.endpoint().0.starts_with(r"\\.\pipe\waypoint-"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn linux_dirs() {
        let p = paths_from(env(&[("HOME", "/home/u"), ("XDG_CONFIG_HOME", "/cfg")])).unwrap();
        assert_eq!(p.data_dir, PathBuf::from("/home/u/.local/share/waypoint"));
        assert_eq!(p.config_dir, PathBuf::from("/cfg/waypoint"));
    }

    #[test]
    fn endpoints_differ_per_data_dir() {
        let a = paths_from(env(&[(HOME_ENV, "/a")])).unwrap();
        let b = paths_from(env(&[(HOME_ENV, "/b")])).unwrap();
        assert_ne!(a.endpoint(), b.endpoint());
    }

    #[test]
    fn load_settings_defaults_and_file() {
        let dir = std::env::temp_dir().join(format!("wp-cfg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = paths_from(env(&[(HOME_ENV, dir.to_str().unwrap())])).unwrap();
        let s = load_settings(&paths).unwrap();
        assert_eq!(s.download_root, dir.join("downloads"));
        std::fs::write(
            paths.config_file(),
            br#"{"auto_start": false, "listen_port": 7000}"#,
        )
        .unwrap();
        let s = load_settings(&paths).unwrap();
        assert!(!s.auto_start);
        assert_eq!(s.listen_port, 7000);
        std::fs::write(paths.config_file(), b"{ not json").unwrap();
        assert!(load_settings(&paths).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
