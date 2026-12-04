//! Idempotent extraction of the host-vm payload to a content-hashed dir
//! under the supplied cache root (typically `~/.mvm/cache/host-bins`).
//! Re-verifies each binary's SHA-256 against the payload's on every call — a
//! corrupted or tampered on-disk cache fails closed.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use mvm_client::build_types::{BootPayloadError, BootPayloadSource, BuilderBootPayload};

use super::source::{PayloadBinary, host_payload};

/// The refusal, naming the rebuild for *this* binary's profile.
///
/// Bare `just build embed` writes `target/debug/mvmctl`, so a release-profile binary
/// sent to it is never replaced — and a `PATH` carrying `target/release` ahead
/// of `target/debug` keeps resolving to the one that refused. The profile has
/// to travel with the instruction or the instruction cannot work.
pub(crate) fn no_payload_message(debug_profile: bool) -> String {
    let (profile, binary) = if debug_profile {
        ("", "./target/debug/mvmctl")
    } else {
        (" --release", "./target/release/mvmctl")
    };
    format!(
        "this mvmctl was built without the embedded Linux host binaries, so it \
         cannot bootstrap a builder VM. Rebuild and invoke the same profile: \
         `just build embed{profile}` then `{binary}` (or \
         `cargo build{profile} --features embed-host-bins`). Official release \
         binaries always carry them. Invoke the rebuilt path explicitly so PATH \
         cannot select the other profile."
    )
}

/// Extract this process's payload under `cache_root`.
///
/// Refuses before touching the cache when there is no payload. Without that the
/// empty table extracts an empty directory and every caller fails later,
/// somewhere else, as a missing file — the failure would be read as a corrupted
/// cache rather than as a build that was never asked to embed anything.
pub fn ensure_extracted(cache_root: &Path) -> std::io::Result<PathBuf> {
    extract_payload(host_payload()?, cache_root)
}

fn extract_payload(payload: &[PayloadBinary], cache_root: &Path) -> std::io::Result<PathBuf> {
    let combined_hash = combined_hash_hex(payload);
    let target = cache_root.join(&combined_hash);
    std::fs::create_dir_all(&target)?;
    // Lock the parent + restrict its perms.
    let perm = std::fs::Permissions::from_mode(0o700);
    let _ = std::fs::set_permissions(cache_root, perm.clone());
    let _ = std::fs::set_permissions(&target, perm);

    for bin in payload {
        let final_path = target.join(&bin.name);
        if final_path.exists() && verify_sha(&final_path, &bin.sha256_hex)? {
            continue;
        }
        let mut staged = tempfile::NamedTempFile::new_in(&target)?;
        staged.write_all(&bin.contents().map_err(|e| {
            std::io::Error::new(e.kind(), format!("read payload {}: {e}", bin.name))
        })?)?;
        if !verify_sha(staged.path(), &bin.sha256_hex)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("payload SHA mismatch for {}", bin.name),
            ));
        }
        staged
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))?;
        staged.as_file().sync_all()?;
        staged.persist(&final_path)?;
    }
    Ok(target)
}

/// Where this process extracts its payload: `~/.mvm/cache/host-bins`.
pub fn host_bin_cache_root() -> PathBuf {
    PathBuf::from(mvm_core::config::mvm_cache_dir()).join("host-bins")
}

/// The builder boot payload source `mvmctl` registers with `mvm-build`, which
/// cannot reach the embedded binaries itself.
pub struct EmbeddedBootPayload;

impl BootPayloadSource for EmbeddedBootPayload {
    fn boot_payload(&self) -> Result<BuilderBootPayload, BootPayloadError> {
        let cache_root = host_bin_cache_root();
        builder_boot_payload(&cache_root).map_err(|source| BootPayloadError::Io {
            op: "extracting mvmctl's embedded builder binaries into",
            path: cache_root,
            source,
        })
    }
}

/// The builder boot payload for this process.
///
/// Built from the extracted payload, and each builder binary is held to the
/// SHA-256 this `mvmctl` was compiled with a second time as it is read in, so
/// the chain from compiled-in digest to the bytes a builder guest executes has
/// no unchecked step.
pub fn builder_boot_payload(cache_root: &Path) -> std::io::Result<BuilderBootPayload> {
    boot_payload_from(host_payload()?, cache_root)
}

fn boot_payload_from(
    payload: &[PayloadBinary],
    cache_root: &Path,
) -> std::io::Result<BuilderBootPayload> {
    let dir = extract_payload(payload, cache_root)?;
    payload
        .iter()
        .fold(
            BuilderBootPayload::builder().host_bin_dir(dir),
            |builder, bin| builder.expected_sha256(&bin.name, &bin.sha256_hex),
        )
        .build()
        .map_err(std::io::Error::other)
}

pub struct BootHostBinaries {
    pub dir: PathBuf,
    pub stage0_init: Vec<u8>,
}

pub fn ensure_boot_host_binaries(cache_root: &Path) -> anyhow::Result<BootHostBinaries> {
    let dir = ensure_extracted(cache_root)
        .map_err(|e| anyhow::anyhow!("extract embedded host-vm binaries: {e}"))?;
    let stage0_init = std::fs::read(dir.join("stage0-init"))
        .map_err(|e| anyhow::anyhow!("read embedded stage0-init: {e}"))?;
    Ok(BootHostBinaries { dir, stage0_init })
}

fn combined_hash_hex(payload: &[PayloadBinary]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for bin in payload {
        h.update(bin.name.as_bytes());
        h.update(bin.sha256_hex.as_bytes());
    }
    hex::encode(h.finalize())
}

fn verify_sha(path: &Path, expected_hex: &str) -> std::io::Result<bool> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path)?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(hex::encode(h.finalize()) == expected_hex)
}

#[cfg(test)]
mod tests {
    use super::{boot_payload_from, combined_hash_hex, extract_payload, no_payload_message};
    use crate::host_binaries::source::{CompiledIn, PayloadBinary, PayloadSource};
    use std::os::unix::fs::PermissionsExt;

    fn sha(bytes: &[u8]) -> String {
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes))
    }

    fn fake_payload() -> Vec<PayloadBinary> {
        [
            ("mvm-host-vm-init", b"INIT".as_slice()),
            ("mvm-builderd", b"BUILDERD".as_slice()),
            ("mvm-setpriv", b"SETPRIV".as_slice()),
            ("stage0-init", b"SEED".as_slice()),
        ]
        .into_iter()
        .map(|(name, bytes)| PayloadBinary::compiled_in(name, &sha(bytes), bytes))
        .collect()
    }

    #[test]
    fn the_boot_payload_carries_the_builder_binaries_only() {
        let cache = tempfile::tempdir().unwrap();
        let payload = boot_payload_from(&fake_payload(), cache.path()).unwrap();
        let names: Vec<&str> = payload.manifest().members().map(|(n, _)| n).collect();
        assert_eq!(names, ["mvm-builderd", "mvm-host-vm-init", "mvm-setpriv"]);
    }

    /// A payload entry whose bytes do not hash to the digest compiled beside
    /// them never reaches a builder guest: extraction refuses it first.
    #[test]
    fn a_tampered_payload_binary_is_refused() {
        let cache = tempfile::tempdir().unwrap();
        let mut payload = fake_payload();
        payload[0] = PayloadBinary::compiled_in("mvm-host-vm-init", &sha(b"INIT"), b"TAMPERED");
        let err = boot_payload_from(&payload, cache.path()).unwrap_err();
        assert!(err.to_string().contains("mvm-host-vm-init"), "{err}");
        assert!(
            !cache
                .path()
                .join(combined_hash_hex(&payload))
                .join("mvm-host-vm-init")
                .exists()
        );
    }

    #[test]
    fn a_verified_cache_hit_does_not_decode_the_payload() {
        let cache = tempfile::tempdir().unwrap();
        let digest = sha(b"INIT");
        let payload = [PayloadBinary::compiled_in("init", &digest, b"INIT")];
        let dir = extract_payload(&payload, cache.path()).unwrap();
        let path = dir.join("init");
        assert_eq!(std::fs::read(&path).unwrap(), b"INIT");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let broken = [PayloadBinary::compiled_compressed(
            "init",
            &digest,
            b"not zstd".as_slice(),
            4,
        )];
        assert_eq!(extract_payload(&broken, cache.path()).unwrap(), dir);

        std::fs::write(&path, b"damaged cache").unwrap();
        assert!(extract_payload(&broken, cache.path()).is_err());
        assert_eq!(extract_payload(&payload, cache.path()).unwrap(), dir);
        assert_eq!(std::fs::read(path).unwrap(), b"INIT");
    }

    #[test]
    fn combined_hash_is_sha256_hex() {
        let hash = combined_hash_hex(&CompiledIn.load().unwrap());
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    /// A release-profile binary told to run bare `just build embed` gets a *debug*
    /// binary, which never replaces the one that refused — so the same refusal
    /// returns forever.
    #[test]
    fn a_release_build_is_told_to_rebuild_the_release_profile() {
        let msg = no_payload_message(false);
        assert!(msg.contains("just build embed --release"), "{msg}");
        assert!(msg.contains("./target/release/mvmctl"), "{msg}");
        assert!(
            msg.contains("cargo build --release --features embed-host-bins"),
            "{msg}"
        );
    }

    #[test]
    fn a_debug_build_is_told_to_rebuild_the_debug_profile() {
        let msg = no_payload_message(true);
        assert!(msg.contains("just build embed"), "{msg}");
        assert!(msg.contains("./target/debug/mvmctl"), "{msg}");
        assert!(!msg.contains("--release"), "{msg}");
    }
}
