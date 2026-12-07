//! Chunked AES-256-GCM for snapshot artifacts.
//!
//! `crate::crypto::snapshot_crypto` provides AES-256-GCM over byte
//! slices. Snapshots can be multi-GB, so this module adds the
//! file-bound, chunked wrapper the pause/resume pipeline needs:
//!
//! - Reads plaintext from `<artifact>` in `CHUNK_SIZE`-byte chunks.
//! - Each chunk is encrypted under a fresh 96-bit nonce.
//! - Writes a small fixed header + N encrypted chunks to a sibling
//!   ciphertext file, then atomically renames over the plaintext.
//!
//! ## Wire format
//!
//! ```text
//! ┌────────────────────────────────────────────────────┐
//! │ Header (24 bytes)                                  │
//! │   magic       : 4 bytes  = b"MVSE"  (MVm Snapshot │
//! │                                       Encrypted)  │
//! │   version     : 1 byte   = SCHEMA_VERSION         │
//! │   reserved    : 3 bytes  = 0                      │
//! │   chunk_size  : 4 bytes  LE u32                   │
//! │   pt_size     : 8 bytes  LE u64 (plaintext size)  │
//! │   reserved2   : 4 bytes  = 0                      │
//! ├────────────────────────────────────────────────────┤
//! │ Chunk 1  (chunk_size + 28 bytes)                   │
//! │   nonce : 12 bytes                                │
//! │   ct+tag: chunk_size + 16 bytes                   │
//! ├────────────────────────────────────────────────────┤
//! │ Chunk 2  (chunk_size + 28 bytes)                   │
//! │   …                                                │
//! ├────────────────────────────────────────────────────┤
//! │ Final chunk (≤ chunk_size + 28 bytes)              │
//! │   nonce + ct+tag for the trailing partial chunk    │
//! └────────────────────────────────────────────────────┘
//! ```
//!
//! The plaintext file size is recorded in the header so the
//! decoder can validate after stitching the chunks. Mismatch is
//! an error — protects against silent truncation.
//!
//! ## What this module does NOT do
//!
//! - **Authenticate the header.** The header's integrity is the
//!   responsibility of [`crate::crypto::snapshot_hmac`] — which already HMACs the
//!   whole sealed bundle.
//! - **Manage the DEK.** Caller supplies a 32-byte key; key
//!   provisioning is `KeyProvider`'s job.
//! - **Decide whether to encrypt.** Caller (the pause/resume
//!   pipeline) chooses based on whether a tenant DEK is
//!   available.

use crate::private_fs::OpenOptionsModeExt as _;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use crate::crypto::aead;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// Default plaintext chunk size: 1 MiB. Each on-disk encrypted
/// chunk is `chunk_size + 28` bytes (12 nonce + 16 tag).
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;

// The AEAD sizes live in `crypto::aead`; re-export so the
// `snapshot_encryption::{NONCE_SIZE,…}` paths downstream keep working.
pub use crate::crypto::aead::{KEY_SIZE, NONCE_SIZE, TAG_SIZE};

/// File header magic; lets the resume path probe for "is this file
/// encrypted?" cheaply.
pub const MAGIC: &[u8; 4] = b"MVSE";

/// On-disk header schema version. Bumps invalidate existing
/// snapshots; the v1 → v2 migration is the only break planned today.
pub const SCHEMA_VERSION: u8 = 1;

/// Header size on disk (bytes). Fixed across schema versions
/// because newer schemas extend via Sidecar fields rather than
/// growing the header.
pub const HEADER_SIZE: usize = 24;

/// Encrypt `plaintext_path` under `key` into a ciphertext file,
/// then atomically rename over the plaintext.
///
/// Uses [`DEFAULT_CHUNK_SIZE`] chunks. On a clean run the original
/// plaintext is removed (replaced by the ciphertext); on an error
/// the original is left intact and any partial ciphertext is
/// cleaned up.
pub fn encrypt_file_in_place(path: &Path, key: &[u8]) -> Result<()> {
    encrypt_file_in_place_using_chunk_size(path, key, DEFAULT_CHUNK_SIZE)
}

/// Variant that lets tests pin a small chunk size to exercise the
/// multi-chunk path without committing megabytes of fixture data.
pub fn encrypt_file_in_place_using_chunk_size(
    path: &Path,
    key: &[u8],
    chunk_size: usize,
) -> Result<()> {
    let key = aead::Key::from_slice(key).map_err(|e| anyhow::anyhow!("snapshot encryption {e}"))?;
    if chunk_size == 0 || chunk_size > u32::MAX as usize {
        anyhow::bail!("chunk_size must be in 1..=u32::MAX, got {chunk_size}");
    }

    let tmp_path = path.with_extension("enc.tmp");
    let out = create_private_file(&tmp_path)?;
    let encrypted = encrypt_into(path, out, &tmp_path, &key, chunk_size, None);
    match encrypted {
        Ok(()) => {
            fs::rename(&tmp_path, path).with_context(|| {
                format!("atomic rename {} → {}", tmp_path.display(), path.display())
            })?;
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

/// Encrypt `src` under `key` into a new file at `dst`, returning the SHA-256
/// hex digest of the ciphertext after the output is synced. Leaves `src` alone.
///
/// Only ciphertext is written: `dst` is created (mode 0600, refused if it
/// exists) and receives the header and sealed chunks as `src` is read, so no
/// plaintext copy is made beside it. On error, any output created by this
/// call is removed on a best-effort basis.
pub fn encrypt_file(src: &Path, dst: &Path, key: &[u8]) -> Result<String> {
    let key = aead::Key::from_slice(key).map_err(|e| anyhow::anyhow!("snapshot encryption {e}"))?;
    let out = create_private_file(dst)?;
    let mut hasher = Sha256::new();
    if let Err(error) = encrypt_into(src, out, dst, &key, DEFAULT_CHUNK_SIZE, Some(&mut hasher)) {
        let _ = fs::remove_file(dst);
        return Err(error);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Create a new, owner-only file; refuses an existing path.
fn create_private_file(dst: &Path) -> Result<File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open_with_mode(0o600, dst)
        .with_context(|| format!("creating {}", dst.display()))
}

/// Write the ciphertext of `src` into `out`, the file just created at `dst`.
fn encrypt_into(
    src: &Path,
    out: File,
    dst: &Path,
    key: &aead::Key,
    chunk_size: usize,
    mut hasher: Option<&mut Sha256>,
) -> Result<()> {
    let plaintext_meta =
        fs::metadata(src).with_context(|| format!("stat plaintext {}", src.display()))?;
    let pt_size = plaintext_meta.len();

    let plaintext_file =
        File::open(src).with_context(|| format!("opening plaintext {}", src.display()))?;
    let mut reader = BufReader::new(plaintext_file);
    let mut writer = BufWriter::new(out);
    let mut write_ciphertext = |bytes: &[u8]| -> std::io::Result<()> {
        writer.write_all(bytes)?;
        if let Some(hasher) = hasher.as_deref_mut() {
            hasher.update(bytes);
        }
        Ok(())
    };

    // Header.
    let mut header = [0u8; HEADER_SIZE];
    header[0..4].copy_from_slice(MAGIC);
    header[4] = SCHEMA_VERSION;
    // bytes 5..8 reserved 0
    header[8..12].copy_from_slice(&(chunk_size as u32).to_le_bytes());
    header[12..20].copy_from_slice(&pt_size.to_le_bytes());
    // bytes 20..24 reserved 0
    write_ciphertext(&header).with_context(|| format!("writing header to {}", dst.display()))?;

    // Chunks.
    let mut buf = vec![0u8; chunk_size];
    let mut written_pt: u64 = 0;
    loop {
        let n = read_exact_up_to(&mut reader, &mut buf)?;
        if n == 0 {
            break;
        }
        // `seal` prepends a fresh nonce, so a sealed chunk is exactly
        // the `nonce ‖ ct ‖ tag` the decoder reads back below.
        let chunk = aead::seal(key, &buf[..n], &[]);
        write_ciphertext(&chunk)
            .with_context(|| format!("writing encrypted chunk to {}", dst.display()))?;
        written_pt += n as u64;
        if n < chunk_size {
            break;
        }
    }

    if written_pt != pt_size {
        anyhow::bail!(
            "encrypt read {} bytes from plaintext but stat reported {} \
             (file shrunk during encrypt?)",
            written_pt,
            pt_size
        );
    }

    writer
        .flush()
        .with_context(|| format!("flushing {}", dst.display()))?;
    writer
        .get_ref()
        .sync_all()
        .with_context(|| format!("syncing {}", dst.display()))
}

/// Read up to `buf.len()` bytes from `reader` into `buf`. Returns
/// the number of bytes actually read (0 at EOF). Unlike
/// `Read::read_exact`, partial reads at EOF are reported rather
/// than treated as errors.
fn read_exact_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = reader
            .read(&mut buf[total..])
            .context("reading plaintext chunk")?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

/// Decrypt `path` under `key` in place. Inverse of
/// [`encrypt_file_in_place`].
///
/// Validates the magic, schema version, and stitched plaintext
/// size against the header.
pub fn decrypt_file_in_place(path: &Path, key: &[u8]) -> Result<()> {
    let tmp_path = path.with_extension("dec.tmp");
    let mut out = create_private_file(&tmp_path)?;
    let result = decrypt_into(path, &mut out, key, u32::MAX).and_then(|()| {
        out.sync_all()
            .with_context(|| format!("syncing {}", tmp_path.display()))
    });
    drop(out);

    match result {
        Ok(()) => {
            fs::rename(&tmp_path, path).with_context(|| {
                format!("atomic rename {} → {}", tmp_path.display(), path.display())
            })?;
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

/// Decode `src` into a caller-owned staging file without modifying `src`.
/// Accepts frames up to the chunk size used by [`encrypt_file`]. The caller
/// must create the stage privately, clean it up on error (it may contain
/// partial plaintext), and sync it before publication.
pub fn decrypt_file_into(src: &Path, dst: &mut File, key: &[u8]) -> Result<()> {
    decrypt_into(src, dst, key, DEFAULT_CHUNK_SIZE as u32)
}

fn decrypt_into(src: &Path, dst: &mut File, key: &[u8], max_chunk_size: u32) -> Result<()> {
    let key = aead::Key::from_slice(key).map_err(|e| anyhow::anyhow!("snapshot encryption {e}"))?;
    let ct_file =
        File::open(src).with_context(|| format!("opening ciphertext {}", src.display()))?;
    let mut reader = BufReader::new(ct_file);
    let header = read_header(&mut reader, src)?;
    if header.chunk_size > max_chunk_size {
        anyhow::bail!(
            "{} declared chunk size exceeds {max_chunk_size} bytes",
            src.display()
        );
    }
    let mut writer = BufWriter::new(dst);

    // Each on-disk chunk is `nonce ‖ ct ‖ tag`; read the whole frame
    // and hand it to `aead::open`.
    let framed_chunk_size = (header.chunk_size as usize)
        .checked_add(NONCE_SIZE + TAG_SIZE)
        .context("ciphertext frame is too large for this platform")?;
    let mut framed = vec![0u8; framed_chunk_size];
    let mut written_pt: u64 = 0;
    loop {
        let n = read_exact_up_to(&mut reader, &mut framed)?;
        if n == 0 {
            break; // clean EOF on a chunk boundary
        }
        if n < NONCE_SIZE + TAG_SIZE {
            anyhow::bail!(
                "ciphertext chunk truncated: got {n} bytes \
                 (minimum {} for nonce+tag)",
                NONCE_SIZE + TAG_SIZE
            );
        }
        let pt = aead::open(&key, &framed[..n], &[]).map_err(|_| {
            anyhow::anyhow!("AES-256-GCM authentication failure — wrong key or tampered ciphertext")
        })?;
        written_pt = written_pt
            .checked_add(pt.len() as u64)
            .context("decrypted size overflow")?;
        if written_pt > header.pt_size {
            anyhow::bail!(
                "decrypted frame exceeds declared plaintext size {}",
                header.pt_size
            );
        }
        writer.write_all(&pt).context("writing plaintext chunk")?;
    }

    if written_pt != header.pt_size {
        anyhow::bail!(
            "decrypted size {} != declared plaintext size {} (truncated or corrupted)",
            written_pt,
            header.pt_size
        );
    }
    writer.flush().context("flushing decrypt staging")
}

/// Snapshot encryption header — what `read_header` returns.
#[derive(Debug, Clone, Copy)]
pub struct EncryptionHeader {
    pub version: u8,
    pub chunk_size: u32,
    pub pt_size: u64,
}

/// Probe a file's encryption status. Returns `Some(header)` if
/// the file begins with the `MVSE` magic, `None` otherwise. Cheap —
/// reads only the first 24 bytes.
pub fn probe(path: &Path) -> Result<Option<EncryptionHeader>> {
    if !path.exists() {
        return Ok(None);
    }
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.len() < HEADER_SIZE as u64 {
        return Ok(None);
    }
    let mut buf = [0u8; HEADER_SIZE];
    let mut f =
        File::open(path).with_context(|| format!("opening {} for probe", path.display()))?;
    f.read_exact(&mut buf)
        .with_context(|| format!("reading header from {}", path.display()))?;
    Ok(parse_header(&buf))
}

fn parse_header(buf: &[u8; HEADER_SIZE]) -> Option<EncryptionHeader> {
    if &buf[0..4] != MAGIC {
        return None;
    }
    let version = buf[4];
    let chunk_size = u32::from_le_bytes(buf[8..12].try_into().expect("four chunk-size bytes"));
    let pt_size = u64::from_le_bytes(buf[12..20].try_into().expect("eight plaintext-size bytes"));
    Some(EncryptionHeader {
        version,
        chunk_size,
        pt_size,
    })
}

/// Read + validate the header, returning the parsed fields. Errors
/// when the magic / version don't match expectations.
fn read_header(reader: &mut impl Read, path: &Path) -> Result<EncryptionHeader> {
    let mut buf = [0u8; HEADER_SIZE];
    reader
        .read_exact(&mut buf)
        .with_context(|| format!("reading header from {}", path.display()))?;
    let header = parse_header(&buf).ok_or_else(|| {
        anyhow::anyhow!(
            "{} is not a snapshot-encrypted file (missing MVSE magic)",
            path.display()
        )
    })?;
    if header.version != SCHEMA_VERSION {
        anyhow::bail!(
            "{} has encryption schema version {}, agent only knows {SCHEMA_VERSION}",
            path.display(),
            header.version
        );
    }
    if header.chunk_size == 0 {
        anyhow::bail!("{} declared chunk_size = 0 (invalid)", path.display());
    }
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; KEY_SIZE] {
        [0xAA; KEY_SIZE]
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
    }

    fn read_file(path: &Path) -> Vec<u8> {
        fs::read(path).unwrap()
    }

    #[test]
    fn round_trip_under_one_chunk() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        let plaintext = b"hello world, this is one tiny chunk".to_vec();
        write_file(&path, &plaintext);

        encrypt_file_in_place(&path, &test_key()).unwrap();
        // Encrypted file must NOT contain the plaintext.
        let ct = read_file(&path);
        assert!(!ct.windows(11).any(|w| w == b"hello world"));
        // Magic check.
        assert_eq!(&ct[0..4], MAGIC);

        decrypt_file_in_place(&path, &test_key()).unwrap();
        assert_eq!(read_file(&path), plaintext);
    }

    #[test]
    fn encrypt_file_writes_only_ciphertext_and_leaves_the_source() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("volume.ext4");
        let dst = tmp.path().join("sealed").join("volume.mvve");
        fs::create_dir(dst.parent().unwrap()).unwrap();
        let plaintext = b"writable guest data that must survive sealing".to_vec();
        write_file(&src, &plaintext);

        encrypt_file(&src, &dst, &test_key()).unwrap();
        assert_eq!(read_file(&src), plaintext, "the source is left as it was");
        let sealed_dir: Vec<_> = fs::read_dir(dst.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            sealed_dir,
            ["volume.mvve"],
            "nothing but ciphertext beside it"
        );
        let ct = read_file(&dst);
        assert_eq!(&ct[0..4], MAGIC);
        assert!(!ct.windows(14).any(|w| w == b"writable guest"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        decrypt_file_in_place(&dst, &test_key()).unwrap();
        assert_eq!(read_file(&dst), plaintext);
    }

    #[test]
    fn encrypt_file_refuses_an_existing_destination_and_keeps_it() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("volume.ext4");
        let dst = tmp.path().join("volume.mvve");
        write_file(&src, b"data");
        write_file(&dst, b"previous ciphertext");
        assert!(encrypt_file(&src, &dst, &test_key()).is_err());
        assert_eq!(read_file(&dst), b"previous ciphertext");
    }

    #[test]
    fn encrypt_file_returns_digest_of_the_persisted_header_and_frames() {
        use sha2::{Digest as _, Sha256};

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("volume.ext4");
        let dst = tmp.path().join("volume.mvve");
        write_file(&src, &vec![0x43; DEFAULT_CHUNK_SIZE + 7]);

        let digest = encrypt_file(&src, &dst, &test_key()).unwrap();
        let ciphertext = read_file(&dst);
        assert_eq!(
            ciphertext.len(),
            HEADER_SIZE + DEFAULT_CHUNK_SIZE + 7 + 2 * (NONCE_SIZE + TAG_SIZE)
        );
        assert_eq!(digest, hex::encode(Sha256::digest(ciphertext)));
    }

    #[test]
    fn round_trip_multi_chunk_uses_distinct_nonces() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        // 3.5 chunks at chunk_size=64: produce 4 chunks (3 full + 1
        // partial). Tiny chunk size exercises the multi-chunk path
        // without burning megabytes.
        let plaintext = vec![0x42u8; 64 * 3 + 32];
        write_file(&path, &plaintext);

        encrypt_file_in_place_using_chunk_size(&path, &test_key(), 64).unwrap();
        let ct = read_file(&path);
        // Header (24) + 3 full chunks (64+12+16 = 92 each = 276) + 1
        // partial chunk (32+12+16 = 60) = 360 total.
        assert_eq!(ct.len(), HEADER_SIZE + 3 * (64 + 28) + (32 + 28));

        // Pull out the nonces (bytes 24..36, 24+92..24+92+12, etc.)
        // and assert they're all distinct — fresh nonce per chunk.
        let chunk_full = 64 + 28;
        let n1 = &ct[HEADER_SIZE..HEADER_SIZE + NONCE_SIZE];
        let n2 = &ct[HEADER_SIZE + chunk_full..HEADER_SIZE + chunk_full + NONCE_SIZE];
        let n3 = &ct[HEADER_SIZE + chunk_full * 2..HEADER_SIZE + chunk_full * 2 + NONCE_SIZE];
        let n4 = &ct[HEADER_SIZE + chunk_full * 3..HEADER_SIZE + chunk_full * 3 + NONCE_SIZE];
        assert_ne!(n1, n2);
        assert_ne!(n2, n3);
        assert_ne!(n3, n4);

        decrypt_file_in_place(&path, &test_key()).unwrap();
        assert_eq!(read_file(&path), plaintext);
    }

    #[test]
    fn round_trip_empty_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("empty.bin");
        write_file(&path, b"");
        encrypt_file_in_place(&path, &test_key()).unwrap();
        let ct = read_file(&path);
        // Empty plaintext encodes as header-only (no chunks).
        assert_eq!(ct.len(), HEADER_SIZE);
        assert_eq!(&ct[0..4], MAGIC);
        decrypt_file_in_place(&path, &test_key()).unwrap();
        assert_eq!(read_file(&path), b"");
    }

    #[test]
    fn round_trip_exactly_chunk_size_boundary() {
        // File whose size is an exact multiple of chunk_size — the
        // last chunk is "full". The encryptor must not write an empty
        // trailing chunk.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("aligned.bin");
        let plaintext = vec![0x11u8; 64 * 2];
        write_file(&path, &plaintext);
        encrypt_file_in_place_using_chunk_size(&path, &test_key(), 64).unwrap();
        let ct = read_file(&path);
        // Header + 2 full chunks = 24 + 2*(64+28) = 208.
        assert_eq!(ct.len(), HEADER_SIZE + 2 * (64 + 28));
        decrypt_file_in_place(&path, &test_key()).unwrap();
        assert_eq!(read_file(&path), plaintext);
    }

    #[test]
    fn in_place_decrypt_does_not_remove_an_existing_stage() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        let stage = path.with_extension("dec.tmp");
        write_file(&path, b"snapshot bytes");
        encrypt_file_in_place(&path, &test_key()).unwrap();
        let ciphertext = read_file(&path);
        write_file(&stage, b"existing stage");

        assert!(decrypt_file_in_place(&path, &test_key()).is_err());
        assert_eq!(read_file(&path), ciphertext);
        assert_eq!(read_file(&stage), b"existing stage");
    }

    #[test]
    fn decoder_does_not_write_a_frame_past_declared_plaintext() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        let dst = tmp.path().join("stage");
        write_file(&path, &[0x42; 96]);
        encrypt_file_in_place_using_chunk_size(&path, &test_key(), 64).unwrap();
        let mut bytes = read_file(&path);
        bytes[12..20].copy_from_slice(&64u64.to_le_bytes());
        write_file(&path, &bytes);
        let mut out = create_private_file(&dst).unwrap();

        assert!(decrypt_file_into(&path, &mut out, &test_key()).is_err());
        assert_eq!(read_file(&dst), [0x42; 64]);
    }

    #[test]
    fn in_place_decrypt_accepts_historical_snapshot_chunk_sizes_above_managed_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        let plaintext = b"snapshot bytes";
        write_file(&path, plaintext);
        encrypt_file_in_place_using_chunk_size(&path, &test_key(), DEFAULT_CHUNK_SIZE + 1).unwrap();
        decrypt_file_in_place(&path, &test_key()).unwrap();
        assert_eq!(read_file(&path), plaintext);
    }

    #[test]
    fn decrypt_rejects_wrong_key() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        write_file(&path, b"sensitive bytes");
        encrypt_file_in_place(&path, &test_key()).unwrap();

        let mut wrong = test_key();
        wrong[0] ^= 0xFF;
        let err = decrypt_file_in_place(&path, &wrong).unwrap_err();
        let s = err.to_string();
        assert!(
            s.contains("authentication failure") || s.contains("tampered"),
            "want auth failure context, got: {s}"
        );
    }

    #[test]
    fn decrypt_rejects_tampered_ciphertext() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        write_file(&path, &vec![0u8; 1024]);
        encrypt_file_in_place(&path, &test_key()).unwrap();

        // Flip one byte deep inside the first chunk's ciphertext
        // (past the header + nonce).
        let mut ct = read_file(&path);
        let target = HEADER_SIZE + NONCE_SIZE + 64;
        assert!(ct.len() > target);
        ct[target] ^= 0xFF;
        fs::write(&path, &ct).unwrap();

        let err = decrypt_file_in_place(&path, &test_key()).unwrap_err();
        assert!(err.to_string().contains("authentication failure"));
    }

    #[test]
    fn decrypt_rejects_truncated_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        write_file(&path, b"some plaintext here");
        encrypt_file_in_place(&path, &test_key()).unwrap();
        let mut ct = read_file(&path);
        ct.truncate(ct.len() - 5); // chop the tail
        fs::write(&path, &ct).unwrap();
        assert!(decrypt_file_in_place(&path, &test_key()).is_err());
    }

    #[test]
    fn probe_returns_none_for_unencrypted_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("plain.bin");
        write_file(&path, b"hello plaintext world");
        assert!(probe(&path).unwrap().is_none());
    }

    #[test]
    fn probe_returns_header_for_encrypted_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        write_file(&path, &[1u8; 100]);
        encrypt_file_in_place(&path, &test_key()).unwrap();
        let header = probe(&path).unwrap().unwrap();
        assert_eq!(header.version, SCHEMA_VERSION);
        assert_eq!(header.chunk_size as usize, DEFAULT_CHUNK_SIZE);
        assert_eq!(header.pt_size, 100);
    }

    #[test]
    fn probe_returns_none_for_missing_file() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(probe(&tmp.path().join("nope.bin")).unwrap().is_none());
    }

    #[test]
    fn encrypt_rejects_wrong_key_size() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        write_file(&path, b"data");
        let short = [0u8; 16];
        let err = encrypt_file_in_place(&path, &short).unwrap_err();
        assert!(err.to_string().contains("must be 32 bytes"));
    }

    #[test]
    fn encrypt_failure_leaves_plaintext_intact() {
        // Pre-create the .enc.tmp so create_new fails; ensures the
        // cleanup path doesn't destroy the original.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact.bin");
        write_file(&path, b"important plaintext");
        let blocker = path.with_extension("enc.tmp");
        write_file(&blocker, b"blocking");

        assert!(encrypt_file_in_place(&path, &test_key()).is_err());
        assert_eq!(read_file(&path), b"important plaintext");
        assert_eq!(read_file(&blocker), b"blocking");
    }
}
