//! Storage: hostile paths, disk round trips, verification, symlink escape.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use waypoint_core::id::InfoHash;
use waypoint_core::pieces::Bitfield;
use waypoint_core::storage::disk::{Storage, StorageParams, verify_all};
use waypoint_core::storage::{FilePriority, Layout, parts_file_name, sanitise_path};
use waypoint_core::testkit::{Rng, TorrentBuilder};

/// A unique directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "waypoint-storage-{tag}-{}-{nanos}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Info hash used by every test storage.
const IH: InfoHash = InfoHash([0x5a; 20]);

/// Storage params with `dir` as the torrent directory and its parent (the
/// system temp dir) as the download root.
fn params(dir: &Path, priorities: &[FilePriority]) -> StorageParams {
    let mut p = StorageParams::new(dir.parent().unwrap(), dir, IH);
    p.priorities = priorities.to_vec();
    p
}

fn strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| (*p).to_owned()).collect()
}

/// Every hostile path is either rejected or turned into a plain relative path
/// whose components are safe on Windows, macOS and Linux alike.
#[test]
fn hostile_path_table() {
    let long = "z".repeat(1000);
    let table: &[&[&str]] = &[
        &["../x"],
        &["..", "x"],
        &["a", "..", "..", "b"],
        &["a/../../b"],
        &["C:\\x"],
        &["C:x"],
        &["C:"],
        &["/etc/passwd"],
        &["", "etc", "passwd"],
        &["\\\\server\\share"],
        &["CON"],
        &["con.txt"],
        &["aux", "prn.log"],
        &["COM1"],
        &["lpt9.x"],
        &["a:b"],
        &["file.txt:stream"],
        &["x."],
        &["x "],
        &["a\0b"],
        &["bell\x07"],
        &[long.as_str()],
        &["."],
        &[],
        &["..."],
    ];
    let reserved = |c: &str| {
        let stem = c.split('.').next().unwrap().trim_end().to_ascii_uppercase();
        matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.len() == 4
                && stem.as_bytes()[3].is_ascii_digit())
    };
    for parts in table {
        let Ok(p) = sanitise_path(&strings(parts)) else {
            continue;
        };
        assert!(p.is_relative(), "{parts:?} -> {p:?}");
        assert!(!p.has_root(), "{parts:?} -> {p:?}");
        for comp in p.components() {
            let std::path::Component::Normal(c) = comp else {
                panic!("{parts:?} -> {p:?} has {comp:?}");
            };
            let c = c.to_str().unwrap();
            assert!(!c.contains(['/', '\\', ':', '\0']), "{parts:?} -> {c:?}");
            assert!(!c.chars().any(char::is_control), "{parts:?} -> {c:?}");
            assert!(!c.ends_with(['.', ' ']), "{parts:?} -> {c:?}");
            assert!(!reserved(c), "{parts:?} -> {c:?}");
            assert!(c.len() <= 255, "{parts:?}");
        }
    }
    // The ones that must be refused outright.
    for parts in [
        &["../x"][..],
        &["a", "..", "..", "b"],
        &["C:\\x"],
        &["C:x"],
        &["a:b"],
        &["/etc/passwd"],
        &["\\\\server\\share"],
        &["a\0b"],
    ] {
        assert!(sanitise_path(&strings(parts)).is_err(), "{parts:?}");
    }
}

/// A hostile layout never creates anything outside the root.
#[test]
fn hostile_paths_stay_inside_root() {
    let tmp = TempDir::new("hostile");
    let root = tmp.path().join("t");
    let files = vec![
        (strings(&["", "abs"]), 3),
        (strings(&["con.txt"]), 3),
        (strings(&["ab:c"]), 3),
        (strings(&["dir.", "x "]), 3),
    ];
    let layout = Layout::new(&files, 4).unwrap();
    let storage = Storage::open(params(&root, &[]), layout).unwrap();
    storage.write_piece(0, b"abcd").unwrap();
    // Only `t` exists in the temp dir.
    let entries: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().collect();
    assert_eq!(entries.len(), 1);
    let canon_root = root.canonicalize().unwrap();
    for (rel, _) in storage.layout().files() {
        assert!(
            canon_root
                .join(rel)
                .canonicalize()
                .unwrap()
                .starts_with(&canon_root)
        );
    }
    assert!(root.join("_con.txt").is_file());
    assert!(root.join("ab_c").is_file());
    assert!(root.join("dir").join("x").is_file());

    for bad in [&["..", "x"][..], &["a", "..", "..", "b"], &["/etc/passwd"]] {
        assert!(Layout::new(&[(strings(bad), 1)], 4).is_err());
    }
}

#[test]
fn write_then_read_back_across_files() {
    let tmp = TempDir::new("rw");
    let mut rng = Rng::new(77);
    let sizes = [5u64, 0, 23, 0, 1, 40];
    let files: Vec<(Vec<String>, u64)> = sizes
        .iter()
        .enumerate()
        .map(|(i, &l)| (vec!["d".to_owned(), format!("f{i}")], l))
        .collect();
    let total: u64 = sizes.iter().sum();
    let data = rng.bytes(total as usize);
    let pl = 16u32;
    let layout = Layout::new(&files, pl).unwrap();
    let storage = Storage::open(params(tmp.path(), &[]), layout).unwrap();

    // Files exist up front at full size, zero length ones too.
    for (i, &l) in sizes.iter().enumerate() {
        let meta = std::fs::metadata(tmp.path().join("d").join(format!("f{i}"))).unwrap();
        assert_eq!(meta.len(), l);
    }

    for (i, chunk) in data.chunks(pl as usize).enumerate() {
        storage.write_piece(i as u32, chunk).unwrap();
    }
    for (i, chunk) in data.chunks(pl as usize).enumerate() {
        assert_eq!(
            storage.read(i as u32, 0, chunk.len() as u32).unwrap(),
            chunk
        );
    }
    // Arbitrary sub ranges.
    for _ in 0..200 {
        let p = rng.below(u64::from(storage.layout().piece_count())) as u32;
        let size = storage.layout().piece_size(p);
        let begin = rng.below(u64::from(size)) as u32;
        let len = rng.below(u64::from(size - begin) + 1) as u32;
        let start = p as usize * pl as usize + begin as usize;
        assert_eq!(
            storage.read(p, begin, len).unwrap(),
            &data[start..start + len as usize]
        );
    }
    // Concatenated files equal the data.
    let mut disk = Vec::new();
    for i in 0..sizes.len() {
        disk.extend(std::fs::read(tmp.path().join("d").join(format!("f{i}"))).unwrap());
    }
    assert_eq!(disk, data);

    // Wrong sizes and ranges are errors, not panics.
    assert!(storage.write_piece(0, &[1, 2, 3]).is_err());
    assert!(storage.write_piece(99, &[]).is_err());
    assert!(storage.read(0, 10, 7).is_err());
    assert!(storage.read(99, 0, 1).is_err());

    let stats = storage.file_stats().unwrap();
    assert_eq!(stats.iter().map(|s| s.0).collect::<Vec<_>>(), sizes);
    assert!(stats.iter().all(|s| s.1 > 0));

    // Reopening keeps the data.
    // Reopen as the engine does, passing the files this torrent owns.
    let mut p = params(tmp.path(), &[]);
    p.owned_files = storage.owned_files().unwrap();
    drop(storage);
    let layout = Layout::new(&files, pl).unwrap();
    let storage = Storage::open(p, layout).unwrap();
    assert_eq!(storage.read(1, 0, 16).unwrap(), &data[16..32]);

    storage.delete_files().unwrap();
    assert!(!tmp.path().exists());
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .unwrap()
}

#[test]
fn verify_intact_and_damaged() {
    let tmp = TempDir::new("verify");
    let mut rng = Rng::new(3);
    let built = TorrentBuilder::new("v")
        .piece_length(32)
        .file(&["a.bin"], rng.bytes(70))
        .file(&["empty"], Vec::new())
        .file(&["sub", "b.bin"], rng.bytes(101))
        .build();
    let files: Vec<(Vec<String>, u64)> = built
        .files
        .iter()
        .map(|(p, d)| (p.clone(), d.len() as u64))
        .collect();
    let layout = Layout::new(&files, built.piece_length).unwrap();
    let count = layout.piece_count();
    assert_eq!(count as usize, built.pieces.len());
    let storage = Arc::new(Storage::open(params(tmp.path(), &[]), layout).unwrap());
    let hashes = Arc::new(built.pieces.clone());
    let rt = runtime();

    // Fresh files are all zero: nothing verifies.
    let bf = rt
        .block_on(verify_all(storage.clone(), hashes.clone(), None))
        .unwrap();
    assert_eq!(bf.count(), 0);

    for (i, chunk) in built.data.chunks(built.piece_length as usize).enumerate() {
        storage.write_piece(i as u32, chunk).unwrap();
    }
    let bf = rt
        .block_on(verify_all(storage.clone(), hashes.clone(), None))
        .unwrap();
    assert!(bf.is_complete());
    assert_eq!(bf.len(), count);

    // Flip one byte at stream offset 100: piece 3 (96..128), inside sub/b.bin.
    let path = tmp.path().join("sub").join("b.bin");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[100 - 70] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
    let bf = rt
        .block_on(verify_all(storage.clone(), hashes.clone(), None))
        .unwrap();
    let missing: Vec<u32> = (0..count).filter(|&i| !bf.has(i)).collect();
    assert_eq!(missing, vec![3]);
    assert!(!storage.verify_piece(3, &hashes[3]).unwrap());
    assert!(storage.verify_piece(2, &hashes[2]).unwrap());

    // `only` hashes just the listed pieces.
    let mut only = Bitfield::new(count);
    only.set(1);
    only.set(3);
    let bf = rt
        .block_on(verify_all(storage.clone(), hashes.clone(), Some(only)))
        .unwrap();
    assert_eq!(bf.iter_set().collect::<Vec<_>>(), vec![1]);

    // Mismatched inputs are errors.
    assert!(
        rt.block_on(verify_all(storage.clone(), Arc::new(vec![]), None))
            .is_err()
    );
    assert!(
        rt.block_on(verify_all(storage.clone(), hashes, Some(Bitfield::new(1))))
            .is_err()
    );
}

#[test]
fn verify_single_file_torrent() {
    let tmp = TempDir::new("single");
    let built = TorrentBuilder::single("one.iso", Rng::new(5).bytes(1000))
        .piece_length(64)
        .build();
    let files: Vec<(Vec<String>, u64)> = built
        .files
        .iter()
        .map(|(p, d)| (p.clone(), d.len() as u64))
        .collect();
    let layout = Layout::new(&files, built.piece_length).unwrap();
    let storage = Arc::new(Storage::open(params(tmp.path(), &[]), layout).unwrap());
    std::fs::write(tmp.path().join("one.iso"), &built.data).unwrap();
    let bf = runtime()
        .block_on(verify_all(storage, Arc::new(built.pieces.clone()), None))
        .unwrap();
    assert!(bf.is_complete());
}

#[cfg(unix)]
#[test]
fn symlink_out_of_root_is_refused() {
    let tmp = TempDir::new("symlink");
    let outside = tmp.path().join("outside");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&root).unwrap();

    // A directory symlink leading out.
    std::os::unix::fs::symlink(&outside, root.join("evil")).unwrap();
    let layout = Layout::new(&[(strings(&["evil", "x"]), 4)], 4).unwrap();
    let err = Storage::open(params(&root, &[]), layout).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!outside.join("x").exists());

    // A file symlink leading out.
    std::fs::write(outside.join("target"), b"keep").unwrap();
    std::os::unix::fs::symlink(outside.join("target"), root.join("f")).unwrap();
    let layout = Layout::new(&[(strings(&["f"]), 4)], 4).unwrap();
    assert!(Storage::open(params(&root, &[]), layout).is_err());
    assert_eq!(std::fs::read(outside.join("target")).unwrap(), b"keep");
}

/// a[0..50] b[50..150] c[150..180] with 32 byte pieces: piece 1 straddles a/b,
/// pieces 2 and 3 lie only in b, piece 4 straddles b/c.
#[test]
fn skipped_middle_file() {
    use waypoint_core::storage::{FilePriority::*, ResumeData, piece_priorities};

    let tmp = TempDir::new("skip");
    let mut rng = Rng::new(11);
    let built = TorrentBuilder::new("s")
        .piece_length(32)
        .file(&["a.bin"], rng.bytes(50))
        .file(&["mid", "b.bin"], rng.bytes(100))
        .file(&["c.bin"], rng.bytes(30))
        .build();
    let files: Vec<(Vec<String>, u64)> = built
        .files
        .iter()
        .map(|(p, d)| (p.clone(), d.len() as u64))
        .collect();
    let prios = [Normal, Skip, Normal];
    let hashes = Arc::new(built.pieces.clone());
    let piece = |i: usize| &built.data[i * 32..((i + 1) * 32).min(built.data.len())];
    let rt = runtime();

    let layout = Layout::new(&files, 32).unwrap();
    let wanted = piece_priorities(&layout, &prios);
    assert_eq!(
        wanted,
        vec![
            Some(Normal),
            Some(Normal),
            None,
            None,
            Some(Normal),
            Some(Normal)
        ]
    );
    let storage = Arc::new(Storage::open(params(tmp.path(), &prios), layout).unwrap());
    assert!(tmp.path().join("a.bin").is_file());
    assert!(tmp.path().join("c.bin").is_file());
    assert!(!tmp.path().join("mid").exists());

    for (i, w) in wanted.iter().enumerate() {
        let r = storage.write_piece(i as u32, piece(i));
        assert_eq!(r.is_ok(), w.is_some(), "piece {i}");
    }
    assert!(!tmp.path().join("mid").exists());
    assert!(tmp.path().join(parts_file_name(&IH)).is_file());

    let bf = rt
        .block_on(verify_all(storage.clone(), hashes.clone(), None))
        .unwrap();
    assert_eq!(bf.iter_set().collect::<Vec<_>>(), vec![0, 1, 4, 5]);
    // Boundary pieces read back whole, also in parts.
    assert_eq!(storage.read(1, 0, 32).unwrap(), piece(1));
    assert_eq!(storage.read(4, 0, 32).unwrap(), piece(4));
    assert_eq!(storage.read(4, 10, 15).unwrap(), &piece(4)[10..25]);
    assert_eq!(
        storage.read(2, 0, 32).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(storage.file_stats().unwrap()[1], (0, 0));

    // The parts file survives a reopen.
    // Reopen as the engine does, passing the files this torrent owns.
    let mut p = params(tmp.path(), &prios);
    p.owned_files = storage.owned_files().unwrap();
    drop(storage);
    let layout = Layout::new(&files, 32).unwrap();
    let storage = Arc::new(Storage::open(p, layout).unwrap());
    let bf = rt
        .block_on(verify_all(storage.clone(), hashes.clone(), None))
        .unwrap();
    assert_eq!(bf.iter_set().collect::<Vec<_>>(), vec![0, 1, 4, 5]);

    // Unskip: the file is created and the held bytes move into it.
    storage.set_priorities(&[Normal, High, Normal]).unwrap();
    assert_eq!(storage.priorities().unwrap(), vec![Normal, High, Normal]);
    let b_path = tmp.path().join("mid").join("b.bin");
    let b = std::fs::read(&b_path).unwrap();
    assert_eq!(b.len(), 100);
    assert_eq!(&b[..14], &built.data[50..64]); // from piece 1
    assert_eq!(&b[78..], &built.data[128..150]); // from piece 4
    storage.write_piece(2, piece(2)).unwrap();
    storage.write_piece(3, piece(3)).unwrap();
    assert_eq!(std::fs::read(&b_path).unwrap(), &built.data[50..150]);
    let bf = rt
        .block_on(verify_all(storage.clone(), hashes.clone(), None))
        .unwrap();
    assert!(bf.is_complete());

    // Skipping again keeps the data, and a reopen with Skip still uses the file.
    storage.set_priorities(&prios).unwrap();
    assert!(b_path.is_file());
    // Reopen as the engine does, passing the files this torrent owns.
    let mut p = params(tmp.path(), &prios);
    p.owned_files = storage.owned_files().unwrap();
    drop(storage);
    let layout = Layout::new(&files, 32).unwrap();
    let storage = Arc::new(Storage::open(p, layout).unwrap());
    let bf = rt
        .block_on(verify_all(storage.clone(), hashes, None))
        .unwrap();
    assert!(bf.is_complete());

    // Resume data carries the priorities.
    let resume = ResumeData {
        info_hash: built.info_hash,
        bitfield: bf.as_bytes().to_vec(),
        piece_count: bf.len(),
        files: storage.file_stats().unwrap(),
        uploaded: 1,
        downloaded: 2,
        paused: false,
        subdir: None,
        file_priorities: prios.to_vec(),
        save_path: Some(storage.root().to_string_lossy().into_owned()),
        owned_files: storage.owned_files().unwrap(),
    };
    assert_eq!(ResumeData::decode(&resume.encode()).unwrap(), resume);

    storage.delete_files().unwrap();
    assert!(!tmp.path().exists());
}

#[test]
fn priorities_must_match_file_count() {
    use waypoint_core::storage::FilePriority::*;
    let tmp = TempDir::new("prio-count");
    let layout = Layout::new(&[(strings(&["a"]), 4), (strings(&["b"]), 4)], 4).unwrap();
    assert!(Storage::open(params(tmp.path(), &[Normal]), layout.clone()).is_err());
    let storage = Storage::open(params(tmp.path(), &[Normal, Skip]), layout).unwrap();
    assert!(storage.set_priorities(&[Normal]).is_err());
    // A piece wholly in a skipped file is refused.
    assert!(storage.write_piece(1, b"abcd").is_err());
    assert!(!storage.verify_piece(1, &[0; 20]).unwrap());
}

/// One file cannot be deleted: every other file and the parts file still go,
/// the error names only the stuck path, and a retry finishes the job.
#[test]
fn delete_files_tries_everything() {
    use waypoint_core::storage::FilePriority::*;

    let tmp = TempDir::new("delete");
    // a[0..6] locked/b[6..12] mid[12..18] c[18..24], 4 byte pieces. `mid` is
    // skipped; piece 4 straddles mid and c, so the parts file is used.
    let files = vec![
        (strings(&["a.bin"]), 6),
        (strings(&["locked", "b.bin"]), 6),
        (strings(&["mid.bin"]), 6),
        (strings(&["c.bin"]), 6),
    ];
    let layout = Layout::new(&files, 4).unwrap();
    let storage =
        Storage::open(params(tmp.path(), &[Normal, Normal, Skip, Normal]), layout).unwrap();
    let data = Rng::new(1).bytes(24);
    for p in [0u32, 1, 2, 4, 5] {
        storage
            .write_piece(p, &data[p as usize * 4..p as usize * 4 + 4])
            .unwrap();
    }
    let parts = tmp.path().join(parts_file_name(&IH));
    let stuck = tmp.path().join("locked").join("b.bin");
    assert!(parts.is_file());

    // Make `b.bin` impossible to delete.
    #[cfg(windows)]
    let guard = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_WRITE: u32 = 2;
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&stuck)
            .unwrap()
    };
    #[cfg(unix)]
    let locked_dir = {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp.path().join("locked");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Root ignores directory permissions; nothing to test then.
        if std::fs::write(dir.join("probe"), b"x").is_ok() {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        dir
    };

    let err = storage.delete_files().unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("b.bin"), "{msg}");
    assert!(msg.contains("1 path"), "{msg}");
    assert!(!msg.contains("a.bin") && !msg.contains("c.bin"), "{msg}");
    assert!(!tmp.path().join("a.bin").exists());
    assert!(!tmp.path().join("c.bin").exists());
    assert!(!parts.exists());
    assert!(stuck.exists());

    #[cfg(windows)]
    drop(guard);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    storage.delete_files().unwrap();
    assert!(!stuck.exists());
    assert!(!tmp.path().exists());
}

/// A file that existed before the torrent is never shrunk or deleted, and
/// its bytes are hash checked like any other data.
#[test]
fn foreign_files_are_never_shrunk_or_deleted() {
    let tmp = TempDir::new("foreign");
    let victim = tmp.path().join("victim.txt");
    let short = tmp.path().join("short.txt");
    std::fs::write(&victim, vec![7u8; 100]).unwrap();
    std::fs::write(&short, b"abc").unwrap();
    let files = vec![
        (strings(&["victim.txt"]), 10),
        (strings(&["short.txt"]), 6),
        (strings(&["new.bin"]), 4),
    ];
    let layout = Layout::new(&files, 4).unwrap();
    let storage = Storage::open(params(tmp.path(), &[]), layout).unwrap();
    // Not shrunk; the short one only grown.
    assert_eq!(std::fs::read(&victim).unwrap(), vec![7u8; 100]);
    assert_eq!(std::fs::read(&short).unwrap(), b"abc\0\0\0");
    assert_eq!(storage.owned_files().unwrap(), vec![2]);
    // Its bytes are hash checked: piece 0 is victim[0..4] = 7 7 7 7.
    let sha = |d: &[u8]| -> [u8; 20] {
        use sha1::Digest;
        sha1::Sha1::digest(d).into()
    };
    assert!(storage.verify_piece(0, &sha(&[7; 4])).unwrap());
    assert!(!storage.verify_piece(1, &sha(&[0; 4])).unwrap());

    storage.delete_files().unwrap();
    assert_eq!(std::fs::read(&victim).unwrap(), vec![7u8; 100]);
    assert!(short.exists());
    assert!(!tmp.path().join("new.bin").exists());

    // Listed as owned by an earlier session: sized exactly and deletable.
    let layout = Layout::new(&files, 4).unwrap();
    let mut p = params(tmp.path(), &[]);
    p.owned_files = vec![0];
    let storage = Storage::open(p, layout).unwrap();
    assert_eq!(std::fs::metadata(&victim).unwrap().len(), 10);
    assert_eq!(storage.owned_files().unwrap(), vec![0, 2]);
    storage.delete_files().unwrap();
    assert!(!victim.exists());

    let mut p = params(tmp.path(), &[]);
    p.owned_files = vec![3];
    assert!(Storage::open(p, Layout::new(&files, 4).unwrap()).is_err());
}

/// a[0..6] b[6..12], b skipped: piece 1 straddles them and goes to the parts file.
fn parts_setup(tmp: &TempDir) -> (Vec<(Vec<String>, u64)>, Vec<u8>) {
    let files = vec![(strings(&["a"]), 6), (strings(&["b"]), 6)];
    let data = Rng::new(4).bytes(12);
    let layout = Layout::new(&files, 4).unwrap();
    let prios = [FilePriority::Normal, FilePriority::Skip];
    let storage = Storage::open(params(tmp.path(), &prios), layout).unwrap();
    storage.write_piece(0, &data[..4]).unwrap();
    storage.write_piece(1, &data[4..8]).unwrap();
    (files, data)
}

#[test]
fn foreign_or_damaged_parts_file_is_refused_untouched() {
    use FilePriority::*;
    let tmp = TempDir::new("parts");
    let (files, data) = parts_setup(&tmp);
    let parts = tmp.path().join(parts_file_name(&IH));
    let good = std::fs::read(&parts).unwrap();
    let open = || {
        Storage::open(
            params(tmp.path(), &[Normal, Skip]),
            Layout::new(&files, 4).unwrap(),
        )
    };

    // A torn last record of our own file is trimmed; the data before it survives.
    let mut torn = good.clone();
    torn.extend_from_slice(&[0, 0, 0]);
    std::fs::write(&parts, &torn).unwrap();
    let storage = open().unwrap();
    assert_eq!(storage.read(1, 0, 4).unwrap(), &data[4..8]);
    drop(storage);
    assert_eq!(std::fs::read(&parts).unwrap(), good);

    let mut bad_record = good.clone();
    bad_record.extend_from_slice(&[0, 0, 0, 9, 0, 0, 0, 4, 1, 2, 3, 4]);
    let mut other_hash = good.clone();
    other_hash[8] ^= 1;
    let mut bad_magic = good.clone();
    bad_magic[0] = b'X';
    for bytes in [bad_record, other_hash, bad_magic, b"hello".to_vec()] {
        std::fs::write(&parts, &bytes).unwrap();
        let err = open().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        assert_eq!(std::fs::read(&parts).unwrap(), bytes);
    }

    // Another torrent in the same directory uses its own parts file.
    std::fs::write(&parts, &good).unwrap();
    let other = InfoHash([0x11; 20]);
    assert_ne!(parts_file_name(&other), parts_file_name(&IH));
    let mut p = params(tmp.path(), &[Normal, Skip]);
    p.info_hash = other;
    let s2 = Storage::open(p, Layout::new(&files, 4).unwrap()).unwrap();
    assert_eq!(
        s2.read(1, 0, 4).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(std::fs::read(&parts).unwrap(), good);
}

#[test]
fn torrent_root_must_stay_inside_download_root() {
    let tmp = TempDir::new("confine");
    let dl = tmp.path().join("dl");
    let layout = || Layout::new(&[(strings(&["x"]), 1)], 4).unwrap();
    for torrent_root in [
        tmp.path().join("elsewhere"),
        PathBuf::from("../escape"),
        dl.join("..").join("escape"),
    ] {
        let p = StorageParams::new(&dl, &torrent_root, IH);
        let err = Storage::open(p, layout()).unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{torrent_root:?}"
        );
    }
    assert!(!tmp.path().join("escape").exists());
    assert!(!tmp.path().join("elsewhere").exists());

    // Relative and absolute forms inside the root both work.
    let s = Storage::open(StorageParams::new(&dl, "sub/t", IH), layout()).unwrap();
    assert!(dl.join("sub").join("t").join("x").is_file());
    s.delete_files().unwrap();
    assert!(!dl.join("sub").join("t").exists());
    // A torrent stored directly in the download root never removes the root.
    let s = Storage::open(StorageParams::new(&dl, &dl, IH), layout()).unwrap();
    s.delete_files().unwrap();
    assert!(dl.is_dir());
}

#[cfg(unix)]
#[test]
fn symlinked_torrent_root_is_refused() {
    let tmp = TempDir::new("rootlink");
    let dl = tmp.path().join("dl");
    let secret = tmp.path().join("secret");
    std::fs::create_dir_all(&dl).unwrap();
    std::fs::create_dir_all(&secret).unwrap();
    std::os::unix::fs::symlink(&secret, dl.join("foo")).unwrap();
    let layout = Layout::new(&[(strings(&["x"]), 1)], 4).unwrap();
    let err = Storage::open(StorageParams::new(&dl, dl.join("foo"), IH), layout).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!secret.join("x").exists());
}
