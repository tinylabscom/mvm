//! A read-only Git object reader: HEAD, refs, loose objects and packfiles.
//!
//! Every object read is checked against its SHA-1 ID (with collision
//! detection, as Git's sha1dc), so a corrupt, colliding or
//! substituted object refuses instead of returning wrong bytes. Supported:
//! linked worktrees (`gitdir`/`commondir`), symbolic, loose and packed refs,
//! detached HEAD, annotated tags, loose objects, pack index v2 and pack v2/v3
//! with OFS and REF deltas, and shallow clones (parents are never read).
//! Refused: alternates, replace refs, reftable, SHA-256 object IDs, pack index
//! v1, and anything over the size, chain and depth bounds below. Every file is
//! opened through [`open_regular`]: no final symlink, no FIFO, bounded size.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use sha1_checked::{Digest, Sha1};

pub(super) type Id = [u8; 20];

/// Largest object read. Identity reads only commits, tags and trees.
const MAX_OBJECT: u64 = 256 << 20;
/// Git's own `pack.depth` ceiling.
const MAX_DELTA_CHAIN: usize = 4095;
/// Bytes all deltas of one object may produce together: sixteen full-size
/// objects, so a deep chain of large deltas refuses instead of copying for
/// minutes. Git does not deltify files over 512 MiB (`core.bigFileThreshold`).
const MAX_DELTA_WORK: u64 = 16 * MAX_OBJECT;
/// Git's symbolic-ref depth limit.
const MAX_SYMREF: usize = 5;
const MAX_PEEL: usize = 16;
const MAX_TREE_PATHS: usize = 1 << 22;
/// Longest tree path. A path this long cannot exist in a working tree, and it
/// bounds the nesting depth to 2048, under Git's `core.maxTreeDepth` of 4096.
const MAX_PATH: usize = 4096;
/// All tree path bytes of one walk. mvm's own tree is about 300 KB of paths;
/// this bounds the walk's memory with three orders of magnitude to spare.
const MAX_PATH_BYTES: usize = 256 << 20;
/// HEAD, refs, `packed-refs`, `commondir` and gitdir pointers.
const MAX_ADMIN_FILE: u64 = 64 << 20;
/// A pack index: 1 GiB is about 38 million objects.
const MAX_INDEX_FILE: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Commit,
    Tree,
    Blob,
    Tag,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }
}

pub(super) struct Repository {
    git_dir: PathBuf,
    common: PathBuf,
    packed_refs: String,
    packs: Vec<Pack>,
}

struct Pack {
    path: PathBuf,
    index: Vec<u8>,
    count: usize,
}

enum Entry {
    Base(Kind, u64),
    Ofs(u64, u64),
    Ref(Id, u64),
}

fn message(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Open `path` for reading only if it is a regular file of at most `max`
/// bytes. On Unix a final symlink is refused and a FIFO never blocks.
pub(super) fn open_regular(path: &Path, max: u64) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    if meta.len() > max {
        return Err(std::io::Error::other(format!("over the {max}-byte limit")));
    }
    Ok(file)
}

/// The whole of a bounded regular file, or `None` when it does not exist.
fn read_optional(path: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    let file = match open_regular(path, max) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(failed(e)),
    };
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes).map_err(failed)?;
    if bytes.len() as u64 > max {
        return Err(failed(std::io::Error::other("grew while it was read")));
    }
    Ok(Some(bytes))
}

/// One line of a Git administrative file, without its line ending.
fn line(bytes: &[u8], what: &Path) -> Result<String, String> {
    std::str::from_utf8(bytes)
        .map(|text| text.trim_end().to_owned())
        .map_err(|_| format!("{} is not UTF-8", what.display()))
}

fn parse_id(hex_id: &str) -> Result<Id, String> {
    let mut id = [0; 20];
    if hex_id.len() != 40 || hex::decode_to_slice(hex_id, &mut id).is_err() {
        return Err(format!(
            "unsupported object ID {hex_id:?}: only SHA-1 repositories are read"
        ));
    }
    Ok(id)
}

fn validate_ref(name: &str) -> Result<(), String> {
    let valid = name.starts_with("refs/")
        && name.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.bytes().any(|b| b < 0x20 || b == b'\\' || b == 0x7f)
        });
    if valid {
        Ok(())
    } else {
        Err(format!("unsupported reference name {name:?}"))
    }
}

impl Repository {
    /// Open the repository whose `.git` entry sits in `root`.
    pub(super) fn open(root: &Path) -> Result<Self, String> {
        let dot_git = root.join(".git");
        let meta = std::fs::symlink_metadata(&dot_git).map_err(message)?;
        let git_dir = if meta.is_dir() {
            dot_git
        } else if meta.is_file() {
            let pointer = read_optional(&dot_git, MAX_ADMIN_FILE)?.unwrap_or_default();
            let pointer = line(&pointer, &dot_git)?;
            let target = pointer
                .strip_prefix("gitdir:")
                .ok_or_else(|| format!("{} is not a gitdir pointer", dot_git.display()))?;
            root.join(target.trim())
        } else {
            return Err(format!(
                "{} must be a directory or a gitdir file, not a link",
                dot_git.display()
            ));
        };
        let common = match read_optional(&git_dir.join("commondir"), MAX_ADMIN_FILE)? {
            Some(bytes) => git_dir.join(line(&bytes, &git_dir.join("commondir"))?),
            None => git_dir.clone(),
        };
        for (path, what) in [
            (
                common.join("objects/info/alternates"),
                "alternate object stores",
            ),
            (common.join("reftable"), "reftable references"),
        ] {
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(format!("unsupported repository feature: {what}"));
            }
        }
        let packed_refs = match read_optional(&common.join("packed-refs"), MAX_ADMIN_FILE)? {
            Some(bytes) => String::from_utf8(bytes).map_err(|_| "packed-refs is not UTF-8")?,
            None => String::new(),
        };
        let replace = match std::fs::read_dir(common.join("refs/replace")) {
            Ok(mut entries) => entries.next().is_some(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(message(e)),
        };
        if replace || packed_refs.contains(" refs/replace/") {
            return Err("unsupported repository feature: replace references".to_owned());
        }
        let mut packs = Vec::new();
        let pack_dir = common.join("objects/pack");
        match std::fs::read_dir(&pack_dir) {
            Ok(entries) => {
                for entry in entries {
                    let path = entry.map_err(message)?.path();
                    if path.extension().is_some_and(|e| e == "idx") {
                        // `pack-<64 hex>.idx` names a SHA-256 repository's pack.
                        if path.file_stem().is_some_and(|stem| stem.len() == 69) {
                            return Err("only SHA-1 repositories are read".to_owned());
                        }
                        packs.push(Pack::open(&path)?);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(message(e)),
        }
        Ok(Self {
            git_dir,
            common,
            packed_refs,
            packs,
        })
    }

    /// HEAD's commit, through symbolic refs and annotated tags.
    pub(super) fn head(&self) -> Result<Id, String> {
        let mut name = "HEAD".to_owned();
        for _ in 0..=MAX_SYMREF {
            let value = self
                .reference(&name)?
                .ok_or_else(|| format!("reference {name} does not exist"))?;
            match value.strip_prefix("ref:") {
                Some(target) => {
                    name = target.trim().to_owned();
                    validate_ref(&name)?;
                }
                None => return self.peel(parse_id(&value)?),
            }
        }
        Err("symbolic reference chain is too deep or cyclic".to_owned())
    }

    fn reference(&self, name: &str) -> Result<Option<String>, String> {
        let per_worktree = name == "HEAD"
            || ["refs/worktree/", "refs/bisect/", "refs/rewritten/"]
                .iter()
                .any(|prefix| name.starts_with(prefix));
        let path = if per_worktree {
            &self.git_dir
        } else {
            &self.common
        }
        .join(name);
        if let Some(bytes) = read_optional(&path, MAX_ADMIN_FILE)? {
            return line(&bytes, &path).map(Some);
        }
        Ok(self.packed_refs.lines().find_map(|record| {
            let (id, refname) = record.trim_end().split_once(' ')?;
            (!record.starts_with(['#', '^']) && refname == name).then(|| id.to_owned())
        }))
    }

    fn peel(&self, mut id: Id) -> Result<Id, String> {
        for _ in 0..MAX_PEEL {
            let (kind, body) = self.read(id)?;
            match kind {
                Kind::Commit => return Ok(id),
                Kind::Tag => id = header_id(&body, b"object ")?,
                _ => return Err(format!("HEAD names a {}, not a commit", kind.name())),
            }
        }
        Err("annotated tag chain is too deep".to_owned())
    }

    pub(super) fn commit_tree(&self, commit: Id) -> Result<Id, String> {
        match self.read(commit)? {
            (Kind::Commit, body) => header_id(&body, b"tree "),
            (kind, _) => Err(format!("{} is a {}", hex::encode(commit), kind.name())),
        }
    }

    /// Every non-tree entry under `tree`, by slash-joined path: (mode, ID).
    /// Each distinct tree is read once, however often it is referenced.
    pub(super) fn entries(&self, tree: Id) -> Result<BTreeMap<Vec<u8>, (u32, Id)>, String> {
        let mut out = BTreeMap::new();
        let mut trees = HashMap::new();
        let mut pending = vec![(Vec::new(), tree)];
        let mut path_bytes = 0;
        while let Some((prefix, id)) = pending.pop() {
            let body: &Vec<u8> = match trees.entry(id) {
                std::collections::hash_map::Entry::Occupied(known) => known.into_mut(),
                std::collections::hash_map::Entry::Vacant(slot) => match self.read(id)? {
                    (Kind::Tree, body) => slot.insert(body),
                    (kind, _) => return Err(format!("{} is a {}", hex::encode(id), kind.name())),
                },
            };
            let malformed = || format!("malformed tree {}", hex::encode(id));
            let mut names = HashSet::new();
            let mut rest = body.as_slice();
            while !rest.is_empty() {
                let nul = rest.iter().position(|b| *b == 0).ok_or_else(malformed)?;
                let space = rest[..nul]
                    .iter()
                    .position(|b| *b == b' ')
                    .ok_or_else(malformed)?;
                let (mode, name) = (&rest[..space], &rest[space + 1..nul]);
                let child: Id = rest
                    .get(nul + 1..nul + 21)
                    .ok_or_else(malformed)?
                    .try_into()
                    .map_err(message)?;
                // Exactly the modes Git writes; no sign, padding or other bits.
                let mode = match mode {
                    b"40000" => 0o40000,
                    b"100644" => 0o100644,
                    b"100755" => 0o100755,
                    b"120000" => 0o120000,
                    b"160000" => 0o160000,
                    _ => {
                        return Err(format!(
                            "unsupported tree entry mode {:?}",
                            String::from_utf8_lossy(mode)
                        ));
                    }
                };
                if name.is_empty() || name.contains(&b'/') || !names.insert(name) {
                    return Err(malformed());
                }
                let path = [prefix.as_slice(), name].concat();
                path_bytes += path.len();
                if path.len() > MAX_PATH || path_bytes > MAX_PATH_BYTES {
                    return Err("tree paths are too long or too deep".to_owned());
                }
                if mode == 0o40000 {
                    pending.push(([path.as_slice(), b"/"].concat(), child));
                } else {
                    out.insert(path, (mode, child));
                }
                if out.len() + pending.len() > MAX_TREE_PATHS {
                    return Err("tree has too many entries".to_owned());
                }
                rest = &rest[nul + 21..];
            }
        }
        Ok(out)
    }

    /// The object `id`, verified against its SHA-1.
    pub(super) fn read(&self, id: Id) -> Result<(Kind, Vec<u8>), String> {
        let mut chain = Vec::new();
        let (mut pack, mut offset) = match self.find(&id)? {
            Some(location) => location,
            None => return self.loose(&id),
        };
        let (kind, mut body) = loop {
            if chain.len() > MAX_DELTA_CHAIN {
                return Err(format!("delta chain of {} is too long", hex::encode(id)));
            }
            let mut reader = self.packs[pack].reader(offset)?;
            match self.packs[pack].header(&mut reader, offset)? {
                Entry::Base(kind, size) => break (kind, inflate_entry(&mut reader, size)?),
                Entry::Ofs(base, _) => {
                    chain.push((pack, offset));
                    offset = base;
                }
                Entry::Ref(base, _) => {
                    chain.push((pack, offset));
                    match self.find(&base)? {
                        Some(location) => (pack, offset) = location,
                        None => break self.loose(&base)?,
                    }
                }
            }
        };
        let mut work = 0u64;
        for &(pack, offset) in chain.iter().rev() {
            let mut reader = self.packs[pack].reader(offset)?;
            let size = match self.packs[pack].header(&mut reader, offset)? {
                Entry::Ofs(_, size) | Entry::Ref(_, size) => size,
                Entry::Base(..) => return Err("pack entry changed while it was read".to_owned()),
            };
            body = apply_delta(&body, &inflate_entry(&mut reader, size)?)?;
            work += body.len() as u64;
            if work > MAX_DELTA_WORK {
                return Err(format!(
                    "delta chain of {} does too much work",
                    hex::encode(id)
                ));
            }
        }
        verify(kind, &body, &id)?;
        Ok((kind, body))
    }

    fn find(&self, id: &Id) -> Result<Option<(usize, u64)>, String> {
        for (number, pack) in self.packs.iter().enumerate() {
            if let Some(offset) = pack.offset(id)? {
                return Ok(Some((number, offset)));
            }
        }
        Ok(None)
    }

    fn loose(&self, id: &Id) -> Result<(Kind, Vec<u8>), String> {
        let hex_id = hex::encode(id);
        let path = self
            .common
            .join("objects")
            .join(&hex_id[..2])
            .join(&hex_id[2..]);
        let file =
            open_regular(&path, 2 * MAX_OBJECT).map_err(|e| format!("object {hex_id}: {e}"))?;
        let mut reader = BufReader::new(flate2::read::ZlibDecoder::new(file));
        let mut header = Vec::new();
        (&mut reader)
            .take(32)
            .read_until(0, &mut header)
            .map_err(|e| format!("object {hex_id}: {e}"))?;
        let malformed = || format!("malformed loose object {hex_id}");
        let header = header.strip_suffix(b"\0").ok_or_else(malformed)?;
        let (kind, size) = std::str::from_utf8(header)
            .ok()
            .and_then(|h| h.split_once(' '))
            .ok_or_else(malformed)?;
        let kind = match kind {
            "commit" => Kind::Commit,
            "tree" => Kind::Tree,
            "blob" => Kind::Blob,
            "tag" => Kind::Tag,
            _ => return Err(malformed()),
        };
        let size = size.parse::<u64>().map_err(|_| malformed())?;
        let body = inflate(&mut reader, size).map_err(|e| format!("object {hex_id}: {e}"))?;
        verify(kind, &body, id)?;
        Ok((kind, body))
    }
}

fn header_id(body: &[u8], key: &[u8]) -> Result<Id, String> {
    body.strip_prefix(key)
        .and_then(|rest| rest.get(..41))
        .filter(|field| field[40] == b'\n')
        .and_then(|field| std::str::from_utf8(&field[..40]).ok())
        .ok_or_else(|| "malformed commit or tag header".to_owned())
        .and_then(parse_id)
}

/// Git's ID of an object: SHA-1 over its header and body, with collision
/// detection as Git's sha1dc does.
fn object_id(kind: Kind, body: &[u8]) -> Result<Id, String> {
    let mut hash = Sha1::new();
    hash.update(format!("{} {}\0", kind.name(), body.len()));
    hash.update(body);
    checked_sha1(hash)
}

/// The SHA-1 of what `hash` consumed, refused if it carries a collision attack.
fn checked_sha1(hash: Sha1) -> Result<Id, String> {
    let result = hash.try_finalize();
    if result.has_collision() {
        return Err("SHA-1 collision attack detected; refusing the object".to_owned());
    }
    Ok((*result.hash()).into())
}

fn verify(kind: Kind, body: &[u8], id: &Id) -> Result<(), String> {
    if object_id(kind, body)? == *id {
        Ok(())
    } else {
        Err(format!("object {} fails its SHA-1 check", hex::encode(id)))
    }
}

/// Exactly `size` inflated bytes, refused past [`MAX_OBJECT`].
fn inflate(reader: &mut impl Read, size: u64) -> Result<Vec<u8>, String> {
    if size > MAX_OBJECT {
        return Err(format!("object of {size} bytes is over the size limit"));
    }
    let mut out = Vec::new();
    reader
        .take(size + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("corrupt object data: {e}"))?;
    if out.len() as u64 == size {
        Ok(out)
    } else {
        Err("object data has the wrong length".to_owned())
    }
}

fn inflate_entry(reader: &mut BufReader<File>, size: u64) -> Result<Vec<u8>, String> {
    inflate(&mut flate2::bufread::ZlibDecoder::new(reader), size)
}

fn varint(data: &[u8], at: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *data.get(*at).ok_or("truncated delta")?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err("delta size overflows".to_owned())
}

fn apply_delta(base: &[u8], delta: &[u8]) -> Result<Vec<u8>, String> {
    let mut at = 0;
    if varint(delta, &mut at)? != base.len() as u64 {
        return Err("delta base has the wrong length".to_owned());
    }
    let size = varint(delta, &mut at)?;
    if size > MAX_OBJECT {
        return Err(format!("object of {size} bytes is over the size limit"));
    }
    let size = usize::try_from(size).map_err(message)?;
    let mut out = Vec::with_capacity(size);
    while let Some(&op) = delta.get(at) {
        at += 1;
        let piece = if op & 0x80 != 0 {
            let mut field = |bits: std::ops::Range<u8>| -> Result<usize, String> {
                let mut value = 0;
                for (byte, bit) in bits.clone().enumerate() {
                    if op & (1 << bit) != 0 {
                        value |=
                            usize::from(*delta.get(at).ok_or("truncated delta")?) << (8 * byte);
                        at += 1;
                    }
                }
                Ok(value)
            };
            let start = field(0..4)?;
            let length = match field(4..7)? {
                0 => 0x10000,
                n => n,
            };
            start
                .checked_add(length)
                .and_then(|end| base.get(start..end))
        } else if op != 0 {
            let piece = delta.get(at..at + usize::from(op));
            at += usize::from(op);
            piece
        } else {
            None
        };
        let piece = piece.ok_or("malformed delta instruction")?;
        if out.len() + piece.len() > size {
            return Err("delta result exceeds its declared length".to_owned());
        }
        out.extend_from_slice(piece);
    }
    if out.len() == size {
        Ok(out)
    } else {
        Err("delta result has the wrong length".to_owned())
    }
}

impl Pack {
    fn open(index_path: &Path) -> Result<Self, String> {
        let index = read_optional(index_path, MAX_INDEX_FILE)?
            .ok_or_else(|| format!("{} disappeared", index_path.display()))?;
        let bad = || format!("unsupported or corrupt pack index {}", index_path.display());
        if index.len() < 8 + 1024 + 40 || index[..8] != [0xff, b't', b'O', b'c', 0, 0, 0, 2] {
            return Err(bad());
        }
        let fanout = |i: usize| {
            u32::from_be_bytes(index[8 + 4 * i..12 + 4 * i].try_into().unwrap_or_default())
        };
        if (1..256).any(|i| fanout(i) < fanout(i - 1)) {
            return Err(bad());
        }
        let count = fanout(255) as usize;
        let fixed = 8 + 1024 + 28 * count + 40;
        let (body, checksum) = index.split_at(index.len() - 20);
        if index.len() < fixed
            || !(index.len() - fixed).is_multiple_of(8)
            || checked_sha1(Sha1::new_with_prefix(body))?.as_slice() != checksum
        {
            return Err(bad());
        }
        let path = index_path.with_extension("pack");
        let mut file =
            open_regular(&path, u64::MAX).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut header = [0; 12];
        file.read_exact(&mut header).map_err(|_| bad())?;
        let mut trailer = [0; 20];
        file.seek(SeekFrom::End(-20))
            .and_then(|_| file.read_exact(&mut trailer))
            .map_err(|_| bad())?;
        if &header[..4] != b"PACK"
            || !matches!(header[4..8], [0, 0, 0, 2] | [0, 0, 0, 3])
            || u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize != count
            || trailer[..] != index[index.len() - 40..index.len() - 20]
        {
            return Err(bad());
        }
        Ok(Self { path, index, count })
    }

    fn offset(&self, id: &Id) -> Result<Option<u64>, String> {
        let word = |at: usize| -> u32 {
            u32::from_be_bytes(self.index[at..at + 4].try_into().unwrap_or_default())
        };
        let first = usize::from(id[0]);
        let mut low = if first == 0 {
            0
        } else {
            word(8 + 4 * (first - 1)) as usize
        };
        let mut high = word(8 + 4 * first) as usize;
        let names = 8 + 1024;
        let slot = loop {
            if low >= high {
                return Ok(None);
            }
            let middle = low + (high - low) / 2;
            match self.index[names + 20 * middle..names + 20 * middle + 20].cmp(id) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => break middle,
            }
        };
        let small = word(names + 24 * self.count + 4 * slot);
        if small & 0x8000_0000 == 0 {
            return Ok(Some(u64::from(small)));
        }
        let at = names + 28 * self.count + 8 * (small & 0x7fff_ffff) as usize;
        self.index
            .get(at..at + 8)
            .filter(|_| at + 8 <= self.index.len() - 40)
            .map(|b| Some(u64::from_be_bytes(b.try_into().unwrap_or_default())))
            .ok_or_else(|| format!("corrupt pack index for {}", self.path.display()))
    }

    fn reader(&self, offset: u64) -> Result<BufReader<File>, String> {
        let mut file = open_regular(&self.path, u64::MAX)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        file.seek(SeekFrom::Start(offset)).map_err(message)?;
        Ok(BufReader::new(file))
    }

    fn header(&self, reader: &mut impl Read, offset: u64) -> Result<Entry, String> {
        let corrupt = || format!("corrupt pack entry in {}", self.path.display());
        let mut next = || -> Result<u8, String> {
            let mut byte = [0];
            reader.read_exact(&mut byte).map_err(|_| corrupt())?;
            Ok(byte[0])
        };
        let mut byte = next()?;
        let kind = (byte >> 4) & 7;
        let mut size = u64::from(byte & 15);
        let mut shift = 4;
        while byte & 0x80 != 0 {
            byte = next()?;
            if shift > 57 {
                return Err(corrupt());
            }
            size |= u64::from(byte & 0x7f) << shift;
            shift += 7;
        }
        Ok(match kind {
            1 => Entry::Base(Kind::Commit, size),
            2 => Entry::Base(Kind::Tree, size),
            3 => Entry::Base(Kind::Blob, size),
            4 => Entry::Base(Kind::Tag, size),
            6 => {
                byte = next()?;
                let mut distance = u64::from(byte & 0x7f);
                while byte & 0x80 != 0 {
                    byte = next()?;
                    distance = distance
                        .checked_add(1)
                        .and_then(|d| d.checked_mul(128))
                        .ok_or_else(corrupt)?
                        | u64::from(byte & 0x7f);
                }
                // A base always precedes its delta, so OFS chains cannot loop.
                if distance == 0 || distance > offset {
                    return Err(corrupt());
                }
                Entry::Ofs(offset - distance, size)
            }
            7 => {
                let mut base = [0; 20];
                for byte in &mut base {
                    *byte = next()?;
                }
                Entry::Ref(base, size)
            }
            _ => return Err(corrupt()),
        })
    }
}

#[cfg(test)]
#[path = "tests/git_objects.rs"]
mod tests;
