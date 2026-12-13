//! Storage: hostile paths, disk round trips, verification, symlink escape.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use waypoint_core::pieces::Bitfield;
use waypoint_core::storage::disk::{Storage, verify_all};
use waypoint_core::storage::{Layout, sanitise_path};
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
    let storage = Storage::open(&root, layout).unwrap();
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
    let storage = Storage::open(tmp.path(), layout).unwrap();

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
    drop(storage);
    let layout = Layout::new(&files, pl).unwrap();
    let storage = Storage::open(tmp.path(), layout).unwrap();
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
    let storage = Arc::new(Storage::open(tmp.path(), layout).unwrap());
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
    let storage = Arc::new(Storage::open(tmp.path(), layout).unwrap());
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
    let err = Storage::open(&root, layout).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!outside.join("x").exists());

    // A file symlink leading out.
    std::fs::write(outside.join("target"), b"keep").unwrap();
    std::os::unix::fs::symlink(outside.join("target"), root.join("f")).unwrap();
    let layout = Layout::new(&[(strings(&["f"]), 4)], 4).unwrap();
    assert!(Storage::open(&root, layout).is_err());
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
    let storage = Arc::new(Storage::open_with_priorities(tmp.path(), layout, &prios).unwrap());
    assert!(tmp.path().join("a.bin").is_file());
    assert!(tmp.path().join("c.bin").is_file());
    assert!(!tmp.path().join("mid").exists());

    for (i, w) in wanted.iter().enumerate() {
        let r = storage.write_piece(i as u32, piece(i));
        assert_eq!(r.is_ok(), w.is_some(), "piece {i}");
    }
    assert!(!tmp.path().join("mid").exists());
    assert!(tmp.path().join(".waypoint.parts").is_file());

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
    drop(storage);
    let layout = Layout::new(&files, 32).unwrap();
    let storage = Arc::new(Storage::open_with_priorities(tmp.path(), layout, &prios).unwrap());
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
    drop(storage);
    let layout = Layout::new(&files, 32).unwrap();
    let storage = Arc::new(Storage::open_with_priorities(tmp.path(), layout, &prios).unwrap());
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
    assert!(Storage::open_with_priorities(tmp.path(), layout.clone(), &[Normal]).is_err());
    let storage = Storage::open_with_priorities(tmp.path(), layout, &[Normal, Skip]).unwrap();
    assert!(storage.set_priorities(&[Normal]).is_err());
    // A piece wholly in a skipped file is refused.
    assert!(storage.write_piece(1, b"abcd").is_err());
    assert!(!storage.verify_piece(1, &[0; 20]).unwrap());
}
