//! In-memory host signing key loaded from the host key file.
//!
//! Holds an Ed25519 signing key + its public form. `SigningKey`
//! zeroizes on drop.

use std::path::Path;

use anyhow::{Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use mvm_core::security::SIG_ALG_ED25519;

#[cfg(test)]
std::thread_local! {
    static TEST_SIGNING_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A software-only host signer.
///
/// `Debug` is delegated to `SigningKey`'s redacting Debug impl —
/// `ed25519-dalek` v2 prints `SigningKey(<redacted>)` rather than the
/// raw bytes, so a `dbg!()` of a `Keystore` cannot leak the key.
#[derive(Debug)]
pub struct Keystore {
    /// The signing half. `SigningKey` zeroizes on drop.
    signing_key: SigningKey,
    /// Cached public key bytes (32 for Ed25519).
    pub_key_bytes: Vec<u8>,
}

impl Keystore {
    /// Generate a fresh in-memory key from `SysRng`.
    #[cfg(test)]
    pub(crate) fn generate() -> Self {
        use rand::Rng;
        let signing_key = {
            let mut __ed_seed = [0u8; 32];
            rand::rng().fill_bytes(&mut __ed_seed);
            SigningKey::from_bytes(&__ed_seed)
        };
        let pub_key_bytes = signing_key.verifying_key().to_bytes().to_vec();
        Self {
            signing_key,
            pub_key_bytes,
        }
    }

    /// Load a key from a 32-byte file. Refuses any file whose contents
    /// aren't exactly 32 bytes.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("host signer key file read failed: {}", path.display()))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            anyhow::anyhow!("host signer key file must be 32 bytes; got {}", v.len())
        })?;
        let signing_key = SigningKey::from_bytes(&arr);
        let pub_key_bytes = signing_key.verifying_key().to_bytes().to_vec();
        Ok(Self {
            signing_key,
            pub_key_bytes,
        })
    }

    /// Sign opaque bytes. Returns the raw signature + `SIG_ALG_ED25519`.
    /// The caller is responsible for the canonical form of `bytes`
    /// (JCS for credentials, ExecutionPlan's own canonical form for
    /// plans).
    pub fn sign(&self, bytes: &[u8]) -> SignResult {
        #[cfg(test)]
        TEST_SIGNING_CALLS.with(|calls| {
            calls.set(
                calls
                    .get()
                    .checked_add(1)
                    .expect("test signing count overflow"),
            );
        });
        let signature = self.signing_key.sign(bytes);
        SignResult {
            sig_alg: SIG_ALG_ED25519,
            signature: signature.to_bytes().to_vec(),
            pub_key_bytes: self.pub_key_bytes.clone(),
        }
    }

    /// Public key bytes (32 for Ed25519). Cheap clone.
    pub fn pub_key(&self) -> Vec<u8> {
        self.pub_key_bytes.clone()
    }

    /// Test-only synchronous observation; it does not count another worker thread.
    #[cfg(test)]
    pub(crate) fn test_signing_calls() -> usize {
        TEST_SIGNING_CALLS.with(std::cell::Cell::get)
    }

    /// Typed public identity for protocol validation; no private bytes escape.
    pub(crate) fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing_key.verifying_key()
    }
}

/// Output of a software-path sign.
pub struct SignResult {
    pub sig_alg: u8,
    pub signature: Vec<u8>,
    pub pub_key_bytes: Vec<u8>,
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Verifier, VerifyingKey};

    use super::*;

    #[test]
    fn generate_and_sign_then_verify_roundtrip() {
        let store = Keystore::generate();
        let msg = b"canonical-bytes-to-sign";
        let result = store.sign(msg);
        assert_eq!(result.sig_alg, SIG_ALG_ED25519);
        assert_eq!(result.signature.len(), 64);
        assert_eq!(result.pub_key_bytes.len(), 32);

        // Reconstruct the verifying key from the bytes and verify.
        let pub_arr: [u8; 32] = result.pub_key_bytes.try_into().unwrap();
        let verify_key = VerifyingKey::from_bytes(&pub_arr).unwrap();
        let sig_arr: [u8; 64] = result.signature.try_into().unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        verify_key.verify(msg, &sig).expect("signature must verify");
    }

    #[test]
    fn load_from_file_round_trip_yields_stable_pub_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, [7u8; 32]).unwrap();

        let store_a = Keystore::load_from_file(&path).unwrap();
        let store_b = Keystore::load_from_file(&path).unwrap();
        assert_eq!(store_a.pub_key(), store_b.pub_key());

        let msg = b"stability-check";
        let result_a = store_a.sign(msg);
        let result_b = store_b.sign(msg);
        assert_eq!(result_a.signature, result_b.signature);
    }

    #[test]
    fn load_from_file_rejects_wrong_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("badkey");
        std::fs::write(&path, [0u8; 16]).unwrap();
        let err = Keystore::load_from_file(&path).unwrap_err();
        assert!(err.to_string().contains("32 bytes"));
    }
}
