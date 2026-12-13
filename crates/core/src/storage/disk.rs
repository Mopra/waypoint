//! Edge: positional file IO under the download root, hash jobs.
//!
//! Sync `std::fs` code. Async callers run it in `spawn_blocking`;
//! [`verify_all`] does that itself.
//!
//! # Confinement
//!
//! Nothing is created or opened outside the configured download root. The
//! torrent directory is created one step at a time from the canonical
//! download root, and every step is canonicalized and checked to still be
//! inside it, so a pre-existing symlink (`download_root/foo -> ~/.ssh`) is
//! refused. Files are then checked the same way against the canonical
//! torrent directory, and an existing symlink at a file's own path is refused.
//!
//! # Ownership
//!
//! A file this torrent created is "owned". A file that already existed and
//! is not listed as owned by an earlier session (see
//! [`StorageParams::owned_files`]) is foreign: it is never shrunk or truncated
//! (only grown with `set_len` when shorter), its contents are treated as data
//! to hash check, and [`Storage::delete_files`] never deletes it.
//!
//! # File selection and the parts file
//!
//! Files with [`FilePriority::Skip`] are not created. A boundary piece (one
//! that holds bytes of several files) can mix wanted and skipped files; its
//! bytes for the wanted files go to those files, and the whole piece is also
//! kept in `<torrent dir>/.waypoint.<info hash hex>.parts` so it can still be
//! hashed and served.
//!
//! Parts file format: the 8 byte magic `WPPARTS1` and the 20 byte info hash,
//! then records of `piece: u32 BE`, `len: u32 BE`, `len` bytes of piece data.
//! `len` is always the piece size. There is at most one record per piece (a
//! rewrite overwrites in place) and only boundary pieces are ever recorded, so
//! the file holds at most one piece per file boundary. On open, a parts file
//! whose magic or info hash does not match, or that holds an invalid record,
//! is refused and never modified. Only a record cut short at the very end (a
//! torn write of our own file) is trimmed off.
//!
//! A file "on disk" is one that was wanted at open, already existed at open,
//! or was switched to wanted later. Reads and writes for a file on disk always
//! go to the file, even if it is skipped again later (data is never deleted by
//! a priority change). Bytes for files not on disk come from the parts file.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::UNIX_EPOCH;

use sha1::{Digest, Sha1};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::{FilePriority, Layout, Span, parts_file_name};
use crate::id::InfoHash;
use crate::pieces::Bitfield;

/// Open file handles kept at once.
const HANDLE_CACHE_MAX: usize = 64;
/// First bytes of the parts file.
const PARTS_MAGIC: &[u8; 8] = b"WPPARTS1";
/// Size of the parts file header: magic plus info hash.
const PARTS_FILE_HEADER: u64 = 28;
/// Size of a parts record header.
const PARTS_RECORD_HEADER: u64 = 8;

/// Everything [`Storage::open`] needs besides the layout.
#[derive(Debug, Clone)]
pub struct StorageParams {
    /// The configured download root. Nothing is created or opened outside it.
    pub download_root: PathBuf,
    /// The torrent's directory: equal to or inside `download_root`, either
    /// absolute or relative to `download_root`. For a single file torrent this
    /// is usually the download root itself.
    pub torrent_root: PathBuf,
    /// Names the parts file.
    pub info_hash: InfoHash,
    /// One per file. Empty means every file is `Normal`.
    pub priorities: Vec<FilePriority>,
    /// Files this torrent created in an earlier session
    /// ([`super::ResumeData::owned_files`]). Empty for a new torrent.
    pub owned_files: Vec<u32>,
}

impl StorageParams {
    /// All files `Normal`, nothing owned from earlier.
    pub fn new(
        download_root: impl Into<PathBuf>,
        torrent_root: impl Into<PathBuf>,
        info_hash: InfoHash,
    ) -> Self {
        Self {
            download_root: download_root.into(),
            torrent_root: torrent_root.into(),
            info_hash,
            priorities: Vec::new(),
            owned_files: Vec::new(),
        }
    }
}

/// The files of one torrent on disk. Send + Sync: all IO is positional.
#[derive(Debug)]
pub struct Storage {
    /// Canonical torrent directory.
    root: PathBuf,
    /// Canonical download root.
    download_root: PathBuf,
    layout: Layout,
    selection: RwLock<Selection>,
    handles: Mutex<HashMap<usize, Arc<File>>>,
    parts: Mutex<Parts>,
}

/// Which files are wanted, exist and are ours. Lock order: selection, handles, parts.
#[derive(Debug)]
struct Selection {
    priorities: Vec<FilePriority>,
    on_disk: Vec<bool>,
    owned: Vec<bool>,
    /// Checked absolute path of each file on disk; `root.join(rel)` otherwise (never opened).
    paths: Vec<PathBuf>,
}

/// The side file for boundary pieces of skipped files.
#[derive(Debug)]
struct Parts {
    path: PathBuf,
    info_hash: InfoHash,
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

fn foreign_parts(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {why}; refusing to use or change it", path.display()),
    )
}

/// Creates (or enters) each directory of `rel` under `start` one step at a
/// time. After every step the canonical path must still be inside
/// `boundary`, so a symlink that leads out is refused before anything is
/// created behind it. Only plain components are accepted. Returns the
/// canonical final directory.
fn walk_dirs(boundary: &Path, start: &Path, rel: &Path) -> io::Result<PathBuf> {
    let mut cur = start.to_path_buf();
    for comp in rel.components() {
        let comp = match comp {
            Component::Normal(c) => c,
            Component::CurDir => continue,
            _ => return Err(escape(rel)),
        };
        let next = cur.join(comp);
        match fs::create_dir(&next) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let canon = next.canonicalize()?;
        if !canon.starts_with(boundary) {
            return Err(escape(&next));
        }
        if !canon.is_dir() {
            return Err(invalid("expected a directory, found a file"));
        }
        cur = canon;
    }
    Ok(cur)
}

/// Checks that an existing entry at `path` is a regular file inside `root`,
/// not a symlink. `Ok(false)` when nothing is there.
fn check_existing(root: &Path, path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(escape(path));
            }
            let canon = path.canonicalize()?;
            if !canon.starts_with(root) {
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

/// Creates or opens file `rel` under `root` (directories too) after the
/// inside-root checks. A file we create, or one already `owned`, is sized to
/// exactly `len`. A foreign file is only grown, never shrunk. Returns the
/// checked absolute path and whether the file is owned.
fn create_file(root: &Path, rel: &Path, len: u64, owned: bool) -> io::Result<(PathBuf, bool)> {
    let parent = walk_dirs(root, root, rel.parent().unwrap_or(Path::new("")))?;
    let name = rel.file_name().ok_or_else(|| invalid("file has no name"))?;
    let path = parent.join(name);
    let existed = check_existing(root, &path)?;
    let file = if existed {
        OpenOptions::new().read(true).write(true).open(&path)?
    } else {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?
    };
    let owned = owned || !existed;
    let current = file.metadata()?.len();
    if (owned && current != len) || current < len {
        file.set_len(len)?;
    }
    Ok((path, owned))
}

impl Parts {
    /// Opens and checks an existing parts file, or prepares an empty one (not created yet).
    fn load(root: &Path, layout: &Layout, info_hash: InfoHash) -> io::Result<Self> {
        let path = root.join(parts_file_name(&info_hash));
        let mut parts = Self {
            path,
            info_hash,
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
        let mut header = [0u8; PARTS_FILE_HEADER as usize];
        if size < PARTS_FILE_HEADER {
            return Err(foreign_parts(&parts.path, "too short for a parts file"));
        }
        read_exact_at(&file, &mut header, 0)?;
        if header.get(..8) != Some(&PARTS_MAGIC[..])
            || header.get(8..) != Some(&info_hash.as_bytes()[..])
        {
            return Err(foreign_parts(&parts.path, "not this torrent's parts file"));
        }
        let mut pos = PARTS_FILE_HEADER;
        while pos < size {
            if pos + PARTS_RECORD_HEADER > size {
                break; // torn record header at the end
            }
            let mut head = [0u8; 8];
            read_exact_at(&file, &mut head, pos)?;
            let [a, b, c, d, e, f, g, h] = head;
            let piece = u32::from_be_bytes([a, b, c, d]);
            let len = u32::from_be_bytes([e, f, g, h]);
            let valid = len != 0
                && len == layout.piece_size(piece)
                && layout.is_boundary_piece(piece)
                && !parts.index.contains_key(&piece);
            if !valid {
                return Err(foreign_parts(&parts.path, "invalid record"));
            }
            let data_at = pos + PARTS_RECORD_HEADER;
            if data_at + u64::from(len) > size {
                break; // torn record data at the end
            }
            parts.index.insert(piece, data_at);
            pos = data_at + u64::from(len);
        }
        if pos != size {
            // Only a torn last record of our own, verified file is trimmed.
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
            // create_new: never clobber a file that appeared since open.
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&self.path)?;
            let mut header = Vec::with_capacity(PARTS_FILE_HEADER as usize);
            header.extend_from_slice(PARTS_MAGIC);
            header.extend_from_slice(self.info_hash.as_bytes());
            write_all_at(&file, &header, 0)?;
            self.end = PARTS_FILE_HEADER;
            self.index.clear();
            self.file = Some(file);
        }
        let file = self.file.as_ref().ok_or_else(not_stored)?;
        if let Some(&at) = self.index.get(&piece) {
            return write_all_at(file, data, at);
        }
        let len = u32::try_from(data.len()).map_err(|_| invalid("piece too large"))?;
        let mut record = Vec::with_capacity(8 + data.len());
        record.extend_from_slice(&piece.to_be_bytes());
        record.extend_from_slice(&len.to_be_bytes());
        record.extend_from_slice(data);
        let at = self.end;
        write_all_at(file, &record, at)?;
        self.index.insert(piece, at + PARTS_RECORD_HEADER);
        self.end = at + PARTS_RECORD_HEADER + u64::from(len);
        Ok(())
    }

    /// Reads `buf.len()` bytes at `offset` inside the stored copy of `piece`.
    fn read(&self, piece: u32, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match (self.file.as_ref(), self.index.get(&piece)) {
            (Some(file), Some(&at)) => read_exact_at(file, buf, at + offset),
            _ => Err(not_stored()),
        }
    }

    /// Deletes the parts file. Only ever ours: a foreign one fails `load`.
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

impl Storage {
    /// Creates the torrent directory and every wanted file under it. Owned
    /// files are sized with `set_len` (zero length files too); foreign files
    /// are only grown. Skipped files are not created, unless they already
    /// exist, in which case they are used. Refuses a torrent directory or file
    /// that resolves outside the download root (`PermissionDenied`), a
    /// priority list of the wrong length or an owned index out of range
    /// (`InvalidInput`), and a foreign parts file (`InvalidData`).
    pub fn open(params: StorageParams, layout: Layout) -> io::Result<Self> {
        let count = layout.files().len();
        let priorities = if params.priorities.is_empty() {
            vec![FilePriority::Normal; count]
        } else {
            params.priorities
        };
        if priorities.len() != count {
            return Err(invalid("one priority per file needed"));
        }
        let mut owned = vec![false; count];
        for &i in &params.owned_files {
            *owned
                .get_mut(i as usize)
                .ok_or_else(|| invalid("owned file index out of range"))? = true;
        }

        fs::create_dir_all(&params.download_root)?;
        let download_root = params.download_root.canonicalize()?;
        let rel = if params.torrent_root.is_absolute() {
            params
                .torrent_root
                .strip_prefix(&params.download_root)
                .or_else(|_| params.torrent_root.strip_prefix(&download_root))
                .map_err(|_| escape(&params.torrent_root))?
                .to_path_buf()
        } else {
            params.torrent_root.clone()
        };
        let root = walk_dirs(&download_root, &download_root, &rel)?;

        let mut on_disk = Vec::with_capacity(count);
        let mut paths = Vec::with_capacity(count);
        for (((rel, len), prio), own) in layout.files().iter().zip(&priorities).zip(&mut owned) {
            let plain = root.join(rel);
            if prio.is_wanted() || fs::symlink_metadata(&plain).is_ok() {
                let (path, is_owned) = create_file(&root, rel, *len, *own)?;
                *own = is_owned;
                paths.push(path);
                on_disk.push(true);
            } else {
                paths.push(plain);
                on_disk.push(false);
            }
        }
        let parts = Parts::load(&root, &layout, params.info_hash)?;
        Ok(Self {
            root,
            download_root,
            layout,
            selection: RwLock::new(Selection {
                priorities,
                on_disk,
                owned,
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

    /// Indexes of the files this torrent created, sorted. Persist them in
    /// [`super::ResumeData::owned_files`] and pass them back on the next open.
    pub fn owned_files(&self) -> io::Result<Vec<u32>> {
        let sel = self.selection.read().map_err(|_| poisoned())?;
        Ok(sel
            .owned
            .iter()
            .enumerate()
            .filter(|(_, o)| **o)
            .filter_map(|(i, _)| u32::try_from(i).ok())
            .collect())
    }

    /// Changes file priorities. A file switching to wanted that is not on
    /// disk yet is created (same rules as [`Storage::open`]) and the bytes
    /// held for it in the parts file are copied in. Switching to `Skip`
    /// deletes nothing.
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
            let was_owned = sel.owned.get(i).copied().unwrap_or(false);
            let (path, owned) = create_file(&self.root, rel, *len, was_owned)?;
            if let Some(slot) = sel.paths.get_mut(i) {
                *slot = path;
            }
            if let Some(flag) = sel.on_disk.get_mut(i) {
                *flag = true;
            }
            if let Some(flag) = sel.owned.get_mut(i) {
                *flag = owned;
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
    /// not stored (a skipped piece, a missing file, a foreign file that is too
    /// short) counts as not matching.
    pub fn verify_piece(&self, index: u32, hash: &[u8; 20]) -> io::Result<bool> {
        let size = self.layout.piece_size(index);
        if size == 0 {
            return Err(invalid("piece index out of range"));
        }
        let data = match self.read(index, 0, size) {
            Ok(d) => d,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof
                ) =>
            {
                return Ok(false);
            }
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

    /// Deletes every owned file of the torrent and the parts file, then any
    /// directories left empty inside the torrent directory, then the torrent
    /// directory itself if it is empty and is not the download root. Foreign
    /// files are never deleted. Missing files are fine.
    ///
    /// Every file is tried even when some fail. If any could not be deleted,
    /// the error (kind `Other`) names every such path with its cause; files
    /// that failed stay known to this storage, so a retry tries them again.
    pub fn delete_files(&self) -> io::Result<()> {
        let mut sel = self.selection.write().map_err(|_| poisoned())?;
        // Windows cannot delete open files.
        self.handles.lock().map_err(|_| poisoned())?.clear();
        let mut failed: Vec<(PathBuf, io::Error)> = Vec::new();
        {
            let mut parts = self.parts()?;
            if let Err(e) = parts.remove() {
                failed.push((parts.path.clone(), e));
            }
        }
        let mut dirs = Vec::new();
        let sel = &mut *sel;
        for ((p, on_disk), owned) in sel.paths.iter().zip(sel.on_disk.iter_mut()).zip(&sel.owned) {
            // Only owned paths that passed the inside-root checks are touched.
            if !*on_disk || !*owned {
                continue;
            }
            match fs::remove_file(p) {
                Ok(()) => *on_disk = false,
                Err(e) if e.kind() == io::ErrorKind::NotFound => *on_disk = false,
                Err(e) => {
                    failed.push((p.clone(), e));
                    continue;
                }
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
        if self.root != self.download_root {
            let _ = fs::remove_dir(&self.root);
        }
        if failed.is_empty() {
            return Ok(());
        }
        let list: Vec<String> = failed
            .iter()
            .map(|(p, e)| format!("{} ({e})", p.display()))
            .collect();
        Err(io::Error::other(format!(
            "could not delete {} path(s): {}",
            failed.len(),
            list.join("; ")
        )))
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
