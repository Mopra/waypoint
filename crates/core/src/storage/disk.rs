//! Edge: positional file IO under the download root, hash jobs.
//!
//! Sync `std::fs` code. Async callers run it in `spawn_blocking`;
//! [`verify_all`] does that itself.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use sha1::{Digest, Sha1};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::Layout;
use crate::pieces::Bitfield;

/// Open file handles kept at once.
const HANDLE_CACHE_MAX: usize = 64;

/// The files of one torrent on disk. Send + Sync: all IO is positional.
#[derive(Debug)]
pub struct Storage {
    /// Canonical torrent directory.
    root: PathBuf,
    layout: Layout,
    /// Absolute path of each file, checked to be inside `root` at open.
    paths: Vec<PathBuf>,
    handles: Mutex<HashMap<usize, Arc<File>>>,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned())
}

fn escape(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} resolves outside the download root", path.display()),
    )
}

/// Creates (or enters) each directory of `rel` under `root` one step at a
/// time, checking after every step that the canonical path is still inside
/// `root`. A symlink that leads out is refused before anything is created
/// behind it. Returns the canonical parent directory.
fn safe_parent(root: &Path, rel: &Path) -> io::Result<PathBuf> {
    let mut cur = root.to_path_buf();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            let next = cur.join(comp);
            match fs::create_dir(&next) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            let canon = next.canonicalize()?;
            if !canon.starts_with(root) {
                return Err(escape(&next));
            }
            if !canon.is_dir() {
                return Err(invalid("expected a directory, found a file"));
            }
            cur = canon;
        }
    }
    Ok(cur)
}

impl Storage {
    /// Creates `root` and every file of `layout` under it, sized with
    /// `set_len` (zero length files too). Refuses any file whose resolved
    /// location is outside `root`, so a symlink cannot lead out.
    pub fn open(root: &Path, layout: Layout) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        let root = root.canonicalize()?;
        let mut paths = Vec::with_capacity(layout.files().len());
        for (rel, len) in layout.files() {
            let parent = safe_parent(&root, rel)?;
            let name = rel.file_name().ok_or_else(|| invalid("file has no name"))?;
            let path = parent.join(name);
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    // An existing entry must resolve inside the root and be a file.
                    let canon = path.canonicalize()?;
                    if !canon.starts_with(&root) || meta.file_type().is_symlink() {
                        return Err(escape(&path));
                    }
                    if !canon.is_file() {
                        return Err(invalid("expected a file, found a directory"));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)?;
            if file.metadata()?.len() != *len {
                file.set_len(*len)?;
            }
            paths.push(path);
        }
        Ok(Self {
            root,
            layout,
            paths,
            handles: Mutex::new(HashMap::new()),
        })
    }

    /// The layout this storage was opened with.
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Canonical torrent directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn handle(&self, index: usize) -> io::Result<Arc<File>> {
        let mut cache = self
            .handles
            .lock()
            .map_err(|_| io::Error::other("handle cache poisoned"))?;
        if let Some(f) = cache.get(&index) {
            return Ok(Arc::clone(f));
        }
        let path = self
            .paths
            .get(index)
            .ok_or_else(|| invalid("file index out of range"))?;
        let file = Arc::new(OpenOptions::new().read(true).write(true).open(path)?);
        if cache.len() >= HANDLE_CACHE_MAX {
            // Evict one arbitrary handle; open callers keep their own Arc.
            if let Some(k) = cache.keys().next().copied() {
                cache.remove(&k);
            }
        }
        cache.insert(index, Arc::clone(&file));
        Ok(file)
    }

    /// Writes a whole verified piece. `data` must be exactly the piece size.
    pub fn write_piece(&self, index: u32, data: &[u8]) -> io::Result<()> {
        let size = self.layout.piece_size(index);
        if size == 0 || data.len() != size as usize {
            return Err(invalid("piece index or size wrong"));
        }
        let mut done = 0usize;
        for span in self.layout.spans(index, 0, size) {
            let end = done + span.len as usize;
            let chunk = data
                .get(done..end)
                .ok_or_else(|| invalid("span past data"))?;
            write_all_at(&*self.handle(span.file_index)?, chunk, span.file_offset)?;
            done = end;
        }
        if done != data.len() {
            return Err(invalid("spans do not cover the piece"));
        }
        Ok(())
    }

    /// Reads `len` bytes at `begin` inside piece `index`. The range must lie inside the piece.
    pub fn read(&self, index: u32, begin: u32, len: u32) -> io::Result<Vec<u8>> {
        let size = self.layout.piece_size(index);
        if u64::from(begin) + u64::from(len) > u64::from(size) {
            return Err(invalid("read past the end of the piece"));
        }
        let mut buf = vec![0u8; len as usize];
        let mut done = 0usize;
        for span in self.layout.spans(index, begin, len) {
            let end = done + span.len as usize;
            let chunk = buf
                .get_mut(done..end)
                .ok_or_else(|| invalid("span past buffer"))?;
            read_exact_at(&*self.handle(span.file_index)?, chunk, span.file_offset)?;
            done = end;
        }
        if done != buf.len() {
            return Err(invalid("spans do not cover the range"));
        }
        Ok(buf)
    }

    /// Reads piece `index` and compares its SHA-1 with `hash`.
    pub fn verify_piece(&self, index: u32, hash: &[u8; 20]) -> io::Result<bool> {
        let size = self.layout.piece_size(index);
        if size == 0 {
            return Err(invalid("piece index out of range"));
        }
        let data = self.read(index, 0, size)?;
        let got: [u8; 20] = Sha1::digest(&data).into();
        Ok(&got == hash)
    }

    /// Length and modification time (seconds since the Unix epoch) of each file.
    pub fn file_stats(&self) -> io::Result<Vec<(u64, i64)>> {
        self.paths
            .iter()
            .map(|p| {
                let meta = fs::metadata(p)?;
                let mtime = match meta.modified()?.duration_since(UNIX_EPOCH) {
                    Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                    Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
                };
                Ok((meta.len(), mtime))
            })
            .collect()
    }

    /// Deletes every file of the torrent, then any directories left empty
    /// under the root, then the root itself if it is empty. Missing files are fine.
    pub fn delete_files(&self) -> io::Result<()> {
        // Windows cannot delete open files.
        self.handles
            .lock()
            .map_err(|_| io::Error::other("handle cache poisoned"))?
            .clear();
        let mut dirs = Vec::new();
        for p in &self.paths {
            match fs::remove_file(p) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let mut d = p.parent();
            while let Some(dir) = d {
                if dir == self.root || !dir.starts_with(&self.root) {
                    break;
                }
                dirs.push(dir.to_path_buf());
                d = dir.parent();
            }
        }
        // Deepest first; a directory that is not empty stays.
        dirs.sort();
        dirs.dedup();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for d in dirs {
            let _ = fs::remove_dir(d);
        }
        let _ = fs::remove_dir(&self.root);
        Ok(())
    }
}

/// Hashes pieces on blocking threads, at most `available_parallelism` at a
/// time, and returns the bitfield of pieces that match `hashes`.
///
/// With `only = Some(bf)`, only the pieces set in `bf` are hashed; every other
/// piece is left unset in the result, so callers merge it with what they knew.
/// `hashes` must hold one hash per piece and `only` must have `piece_count` bits.
pub async fn verify_all(
    storage: Arc<Storage>,
    hashes: Arc<Vec<[u8; 20]>>,
    only: Option<Bitfield>,
) -> io::Result<Bitfield> {
    let count = storage.layout().piece_count();
    if hashes.len() != count as usize {
        return Err(invalid("hash count does not match piece count"));
    }
    if only.as_ref().is_some_and(|bf| bf.len() != count) {
        return Err(invalid("bitfield length does not match piece count"));
    }
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
    let permits = Arc::new(Semaphore::new(workers));
    let mut jobs = JoinSet::new();
    let mut result = Bitfield::new(count);

    let mut record = |done: Result<(u32, io::Result<bool>), tokio::task::JoinError>| {
        let (index, ok) = done.map_err(io::Error::other)?;
        if ok? {
            result.set(index);
        }
        Ok::<(), io::Error>(())
    };

    let wanted: Vec<u32> = match &only {
        Some(bf) => bf.iter_set().collect(),
        None => (0..count).collect(),
    };
    for index in wanted {
        let permit = Arc::clone(&permits)
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let storage = Arc::clone(&storage);
        let hashes = Arc::clone(&hashes);
        jobs.spawn_blocking(move || {
            let _permit = permit;
            let ok = match hashes.get(index as usize) {
                Some(hash) => storage.verify_piece(index, hash),
                None => Err(invalid("piece index out of range")),
            };
            (index, ok)
        });
        while let Some(done) = jobs.try_join_next() {
            record(done)?;
        }
    }
    while let Some(done) = jobs.join_next().await {
        record(done)?;
    }
    Ok(result)
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(unix)]
fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.write_at(buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(windows)]
fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_write(buf, offset)
}

/// Reads until `buf` is full. A short file is an `UnexpectedEof` error.
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match read_at(file, buf, offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = std::mem::take(&mut buf).get_mut(n..).unwrap_or_default();
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Writes all of `buf`.
fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match write_at(file, buf, offset) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                buf = buf.get(n..).unwrap_or_default();
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
