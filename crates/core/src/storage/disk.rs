//! Edge: positional file IO under the download root, hash jobs.
//!
//! Sync `std::fs` code. Async callers run it in `spawn_blocking`;
//! [`verify_all`] does that itself.
//!
//! # File selection and the parts file
//!
//! Files with [`FilePriority::Skip`] are not created. A boundary piece (one
//! that holds bytes of several files) can mix wanted and skipped files; its
//! bytes for the wanted files go to those files, and the whole piece is also
//! kept in `<root>/.waypoint.parts` so it can still be hashed and served.
//!
//! Parts file format: the 8 byte magic `WPPARTS1`, then records of
//! `piece: u32 BE`, `len: u32 BE`, `len` bytes of piece data. `len` is always
//! the piece size. There is at most one record per piece (a rewrite
//! overwrites in place) and only boundary pieces are ever recorded, so the
//! file holds at most one piece per file boundary. On open the records are
//! scanned; the first bad or truncated record ends the scan and the file is
//! cut there (that data is simply downloaded again).
//!
//! A file "on disk" is one that was wanted at open, already existed at open,
//! or was switched to wanted later. Reads and writes for a file on disk always
//! go to the file, even if it is skipped again later (data is never deleted by
//! a priority change). Bytes for files not on disk come from the parts file.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::UNIX_EPOCH;

use sha1::{Digest, Sha1};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::{FilePriority, Layout, PARTS_FILE_NAME, Span};
use crate::pieces::Bitfield;

/// Open file handles kept at once.
const HANDLE_CACHE_MAX: usize = 64;
/// First bytes of the parts file.
const PARTS_MAGIC: &[u8; 8] = b"WPPARTS1";
/// Size of a parts record header.
const PARTS_HEADER: u64 = 8;

/// The files of one torrent on disk. Send + Sync: all IO is positional.
#[derive(Debug)]
pub struct Storage {
    /// Canonical torrent directory.
    root: PathBuf,
    layout: Layout,
    selection: RwLock<Selection>,
    handles: Mutex<HashMap<usize, Arc<File>>>,
    parts: Mutex<Parts>,
}

/// Which files are wanted and which exist. Lock order: selection, handles, parts.
#[derive(Debug)]
struct Selection {
    priorities: Vec<FilePriority>,
    on_disk: Vec<bool>,
    /// Checked absolute path of each file on disk; `root.join(rel)` otherwise (never opened).
    paths: Vec<PathBuf>,
}

/// The side file for boundary pieces of skipped files.
#[derive(Debug)]
struct Parts {
    path: PathBuf,
    file: Option<File>,
    /// Piece index to the offset of its data in the file.
    index: BTreeMap<u32, u64>,
    end: u64,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned())
}

fn not_stored() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "piece data not stored")
}

fn poisoned() -> io::Error {
    io::Error::other("storage lock poisoned")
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

/// Checks that an existing entry at `path` is a regular file inside `root`,
/// not a symlink. `Ok(false)` when nothing is there.
fn check_existing(root: &Path, path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let canon = path.canonicalize()?;
            if !canon.starts_with(root) || meta.file_type().is_symlink() {
                return Err(escape(path));
            }
            if !canon.is_file() {
                return Err(invalid("expected a file, found a directory"));
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Creates file `rel` under `root` (directories too) sized to `len`, after the
/// inside-root checks. Returns its checked absolute path.
fn create_file(root: &Path, rel: &Path, len: u64) -> io::Result<PathBuf> {
    let parent = safe_parent(root, rel)?;
    let name = rel.file_name().ok_or_else(|| invalid("file has no name"))?;
    let path = parent.join(name);
    check_existing(root, &path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    if file.metadata()?.len() != len {
        file.set_len(len)?;
    }
    Ok(path)
}

impl Parts {
    /// Opens and scans an existing parts file, or prepares an empty one (not created yet).
    fn load(root: &Path, layout: &Layout) -> io::Result<Self> {
        let path = root.join(PARTS_FILE_NAME);
        let mut parts = Self {
            path,
            file: None,
            index: BTreeMap::new(),
            end: 0,
        };
        if !check_existing(root, &parts.path)? {
            return Ok(parts);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&parts.path)?;
        let size = file.metadata()?.len();
        let mut magic = [0u8; 8];
        if size < PARTS_HEADER
            || read_exact_at(&file, &mut magic, 0).is_err()
            || &magic != PARTS_MAGIC
        {
            file.set_len(0)?;
            write_all_at(&file, PARTS_MAGIC, 0)?;
            parts.end = PARTS_HEADER;
            parts.file = Some(file);
            return Ok(parts);
        }
        let mut pos = PARTS_HEADER;
        // At most one record per piece; the loop is bounded by the file size anyway.
        while pos + PARTS_HEADER <= size {
            let mut head = [0u8; 8];
            read_exact_at(&file, &mut head, pos)?;
            let [a, b, c, d, e, f, g, h] = head;
            let piece = u32::from_be_bytes([a, b, c, d]);
            let len = u32::from_be_bytes([e, f, g, h]);
            let data_at = pos + PARTS_HEADER;
            let ok = len != 0
                && len == layout.piece_size(piece)
                && data_at + u64::from(len) <= size
                && layout.is_boundary_piece(piece)
                && !parts.index.contains_key(&piece);
            if !ok {
                break;
            }
            parts.index.insert(piece, data_at);
            pos = data_at + u64::from(len);
        }
        if pos != size {
            file.set_len(pos)?;
        }
        parts.end = pos;
        parts.file = Some(file);
        Ok(parts)
    }

    /// Stores the whole piece, overwriting an earlier copy in place.
    fn put(&mut self, root: &Path, piece: u32, data: &[u8]) -> io::Result<()> {
        if self.file.is_none() {
            check_existing(root, &self.path)?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&self.path)?;
            write_all_at(&file, PARTS_MAGIC, 0)?;
            self.end = PARTS_HEADER;
            self.index.clear();
            self.file = Some(file);
        }
        let file = self.file.as_ref().ok_or_else(not_stored)?;
        if let Some(&at) = self.index.get(&piece) {
            return write_all_at(file, data, at);
        }
        let len = u32::try_from(data.len()).map_err(|_| invalid("piece too large"))?;
        let mut head = [0u8; 8];
        head[..4].copy_from_slice(&piece.to_be_bytes());
        head[4..].copy_from_slice(&len.to_be_bytes());
        let at = self.end;
        write_all_at(file, &data_with_head(&head, data), at)?;
        self.index.insert(piece, at + PARTS_HEADER);
        self.end = at + PARTS_HEADER + u64::from(len);
        Ok(())
    }

    /// Reads `buf.len()` bytes at `offset` inside the stored copy of `piece`.
    fn read(&self, piece: u32, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match (self.file.as_ref(), self.index.get(&piece)) {
            (Some(file), Some(&at)) => read_exact_at(file, buf, at + offset),
            _ => Err(not_stored()),
        }
    }

    fn remove(&mut self) -> io::Result<()> {
        self.file = None;
        self.index.clear();
        self.end = 0;
        match fs::remove_file(&self.path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// One buffer with the record header in front, so the record is one write.
fn data_with_head(head: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(head.len() + data.len());
    v.extend_from_slice(head);
    v.extend_from_slice(data);
    v
}

impl Storage {
    /// Opens with every file wanted (`Normal`). See [`Storage::open_with_priorities`].
    pub fn open(root: &Path, layout: Layout) -> io::Result<Self> {
        let all = vec![FilePriority::Normal; layout.files().len()];
        Self::open_with_priorities(root, layout, &all)
    }

    /// Creates `root` and every wanted file under it, sized with `set_len`
    /// (zero length files too). Skipped files are not created, unless they
    /// already exist, in which case they are kept and used. Refuses any file
    /// whose resolved location is outside `root`, so a symlink cannot lead out.
    /// `priorities` must have one entry per file.
    pub fn open_with_priorities(
        root: &Path,
        layout: Layout,
        priorities: &[FilePriority],
    ) -> io::Result<Self> {
        let count = layout.files().len();
        if priorities.len() != count {
            return Err(invalid("one priority per file needed"));
        }
        fs::create_dir_all(root)?;
        let root = root.canonicalize()?;
        let mut on_disk = Vec::with_capacity(count);
        let mut paths = Vec::with_capacity(count);
        for ((rel, len), prio) in layout.files().iter().zip(priorities) {
            let plain = root.join(rel);
            if prio.is_wanted() || fs::symlink_metadata(&plain).is_ok() {
                paths.push(create_file(&root, rel, *len)?);
                on_disk.push(true);
            } else {
                paths.push(plain);
                on_disk.push(false);
            }
        }
        let parts = Parts::load(&root, &layout)?;
        Ok(Self {
            root,
            layout,
            selection: RwLock::new(Selection {
                priorities: priorities.to_vec(),
                on_disk,
                paths,
            }),
            handles: Mutex::new(HashMap::new()),
            parts: Mutex::new(parts),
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

    /// Current per file priorities.
    pub fn priorities(&self) -> io::Result<Vec<FilePriority>> {
        Ok(self
            .selection
            .read()
            .map_err(|_| poisoned())?
            .priorities
            .clone())
    }

    /// Changes file priorities. A file switching to wanted that is not on
    /// disk yet is created (with `set_len`) and the bytes held for it in the
    /// parts file are copied in. Switching to `Skip` deletes nothing.
    pub fn set_priorities(&self, priorities: &[FilePriority]) -> io::Result<()> {
        let mut sel = self.selection.write().map_err(|_| poisoned())?;
        if priorities.len() != sel.priorities.len() {
            return Err(invalid("one priority per file needed"));
        }
        for (i, prio) in priorities.iter().enumerate() {
            if !prio.is_wanted() || sel.on_disk.get(i).copied().unwrap_or(true) {
                continue;
            }
            let (rel, len) = self
                .layout
                .files()
                .get(i)
                .ok_or_else(|| invalid("file index out of range"))?;
            let path = create_file(&self.root, rel, *len)?;
            if let Some(slot) = sel.paths.get_mut(i) {
                *slot = path;
            }
            if let Some(flag) = sel.on_disk.get_mut(i) {
                *flag = true;
            }
            self.copy_held_bytes(&sel, i)?;
        }
        sel.priorities = priorities.to_vec();
        Ok(())
    }

    /// Copies the bytes of file `file` held in the parts file into the file.
    fn copy_held_bytes(&self, sel: &Selection, file: usize) -> io::Result<()> {
        let Some((first, last)) = self.layout.file_pieces(file) else {
            return Ok(());
        };
        let parts = self.parts()?;
        let pieces: Vec<u32> = parts.index.range(first..=last).map(|(p, _)| *p).collect();
        for piece in pieces {
            let mut in_piece = 0u64;
            for span in self.layout.spans(piece, 0, self.layout.piece_size(piece)) {
                if span.file_index == file {
                    let mut buf = vec![0u8; span.len as usize];
                    parts.read(piece, in_piece, &mut buf)?;
                    write_all_at(&*self.handle(sel, file)?, &buf, span.file_offset)?;
                }
                in_piece += u64::from(span.len);
            }
        }
        Ok(())
    }

    fn parts(&self) -> io::Result<MutexGuard<'_, Parts>> {
        self.parts.lock().map_err(|_| poisoned())
    }

    fn handle(&self, sel: &Selection, index: usize) -> io::Result<Arc<File>> {
        let mut cache = self.handles.lock().map_err(|_| poisoned())?;
        if let Some(f) = cache.get(&index) {
            return Ok(Arc::clone(f));
        }
        if !sel.on_disk.get(index).copied().unwrap_or(false) {
            return Err(not_stored());
        }
        let path = sel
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

    fn spans_split(&self, sel: &Selection, piece: u32, begin: u32, len: u32) -> Vec<(Span, bool)> {
        self.layout
            .spans(piece, begin, len)
            .into_iter()
            .map(|s| {
                let on_disk = sel.on_disk.get(s.file_index).copied().unwrap_or(false);
                (s, on_disk)
            })
            .collect()
    }

    /// Writes a whole verified piece. `data` must be exactly the piece size.
    /// Bytes for files on disk go to those files; if the piece also covers
    /// files not on disk, the whole piece is kept in the parts file. A piece
    /// that lies only in files not on disk is refused (`InvalidInput`).
    pub fn write_piece(&self, index: u32, data: &[u8]) -> io::Result<()> {
        let size = self.layout.piece_size(index);
        if size == 0 || data.len() != size as usize {
            return Err(invalid("piece index or size wrong"));
        }
        let sel = self.selection.read().map_err(|_| poisoned())?;
        let spans = self.spans_split(&sel, index, 0, size);
        if !spans.iter().any(|(_, on_disk)| *on_disk) {
            return Err(invalid("piece lies entirely in skipped files"));
        }
        let mut done = 0usize;
        let mut held = false;
        for (span, on_disk) in spans {
            let end = done + span.len as usize;
            if on_disk {
                let chunk = data
                    .get(done..end)
                    .ok_or_else(|| invalid("span past data"))?;
                write_all_at(
                    &*self.handle(&sel, span.file_index)?,
                    chunk,
                    span.file_offset,
                )?;
            } else {
                held = true;
            }
            done = end;
        }
        if done != data.len() {
            return Err(invalid("spans do not cover the piece"));
        }
        if held {
            self.parts()?.put(&self.root, index, data)?;
        }
        Ok(())
    }

    /// Reads `len` bytes at `begin` inside piece `index`. The range must lie
    /// inside the piece. Bytes of files not on disk come from the parts file;
    /// if they were never stored the error kind is `NotFound`.
    pub fn read(&self, index: u32, begin: u32, len: u32) -> io::Result<Vec<u8>> {
        let size = self.layout.piece_size(index);
        if u64::from(begin) + u64::from(len) > u64::from(size) {
            return Err(invalid("read past the end of the piece"));
        }
        let sel = self.selection.read().map_err(|_| poisoned())?;
        let mut buf = vec![0u8; len as usize];
        let mut done = 0usize;
        for (span, on_disk) in self.spans_split(&sel, index, begin, len) {
            let end = done + span.len as usize;
            let chunk = buf
                .get_mut(done..end)
                .ok_or_else(|| invalid("span past buffer"))?;
            if on_disk {
                read_exact_at(
                    &*self.handle(&sel, span.file_index)?,
                    chunk,
                    span.file_offset,
                )?;
            } else {
                let in_piece = u64::from(begin) + done as u64;
                self.parts()?.read(index, in_piece, chunk)?;
            }
            done = end;
        }
        if done != buf.len() {
            return Err(invalid("spans do not cover the range"));
        }
        Ok(buf)
    }

    /// Reads piece `index` and compares its SHA-1 with `hash`. Data that is
    /// not stored (a skipped piece, a missing file) counts as not matching.
    pub fn verify_piece(&self, index: u32, hash: &[u8; 20]) -> io::Result<bool> {
        let size = self.layout.piece_size(index);
        if size == 0 {
            return Err(invalid("piece index out of range"));
        }
        let data = match self.read(index, 0, size) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let got: [u8; 20] = Sha1::digest(&data).into();
        Ok(&got == hash)
    }

    /// Length and modification time (seconds since the Unix epoch) of each
    /// file. A file not on disk reports `(0, 0)`.
    pub fn file_stats(&self) -> io::Result<Vec<(u64, i64)>> {
        let sel = self.selection.read().map_err(|_| poisoned())?;
        sel.paths
            .iter()
            .zip(&sel.on_disk)
            .map(|(p, on_disk)| {
                if !on_disk {
                    return Ok((0, 0));
                }
                let meta = fs::metadata(p)?;
                let mtime = match meta.modified()?.duration_since(UNIX_EPOCH) {
                    Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                    Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
                };
                Ok((meta.len(), mtime))
            })
            .collect()
    }

    /// Deletes every file of the torrent and the parts file, then any
    /// directories left empty under the root, then the root itself if it is
    /// empty. Missing files are fine.
    pub fn delete_files(&self) -> io::Result<()> {
        let mut sel = self.selection.write().map_err(|_| poisoned())?;
        // Windows cannot delete open files.
        self.handles.lock().map_err(|_| poisoned())?.clear();
        self.parts()?.remove()?;
        let mut dirs = Vec::new();
        let sel = &mut *sel;
        for (p, on_disk) in sel.paths.iter().zip(sel.on_disk.iter_mut()) {
            // Only paths that passed the inside-root checks are touched.
            if !*on_disk {
                continue;
            }
            *on_disk = false;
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
