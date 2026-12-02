//! Default (non-FIPS) backend: the backend trait family implemented over the
//! workspace's pure-Rust crypto crates (`aes-gcm`, `sha2`, `hmac`,
//! `ed25519-dalek`). Compiled out of the FIPS profile, where the
//! validated-module backend replaces it.
//!
//! AEAD wire format: `nonce (12) ‖ ciphertext ‖ tag (16)` — the layout the
//! at-rest funnel has always written, with the nonce drawn fresh from the OS
//! CSPRNG on every seal and never caller-supplied.

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac as _};
use rand::Rng as _;
use sha2::{Digest as _, Sha256};

use crate::aead::{Aead as _, Aes256Gcm};
use crate::backend::{AeadBackend, Backend, HashBackend, HkdfBackend, HmacBackend, SigningBackend};

/// Nonce size for AES-256-GCM: 96 bits / 12 bytes.
const NONCE_SIZE: usize = 12;

/// Authentication tag size: 128 bits / 16 bytes.
const TAG_SIZE: usize = 16;

/// HKDF-SHA-256 output ceiling: 255 blocks of 32 bytes (RFC 5869).
const HKDF_MAX_OUT: usize = 255 * 32;

/// Errors surfaced by the software backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftwareError {
    /// The cipher reported a failure while sealing.
    Seal,
    /// Framed input was shorter than a bare nonce + tag.
    TooShort {
        /// Actual frame length in bytes.
        got: usize,
    },
    /// GCM tag did not verify: wrong key, or the ciphertext/nonce/tag was
    /// tampered with.
    Auth,
    /// HKDF salt or info was empty; both backends require both present.
    EmptyHkdfInput,
    /// HKDF output length exceeded the RFC 5869 ceiling.
    OutputTooLong {
        /// Requested output length in bytes.
        requested: usize,
        /// Maximum output length in bytes.
        max: usize,
    },
    /// A MAC or signature did not verify (including a public key that is
    /// not a valid point, which this backend detects at verification).
    Verify,
}

impl std::fmt::Display for SoftwareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Seal => f.write_str("cipher failed to seal"),
            Self::TooShort { got } => write!(
                f,
                "sealed frame too short: {got} bytes (minimum {} for nonce+tag)",
                NONCE_SIZE + TAG_SIZE
            ),
            Self::Auth => {
                f.write_str("authentication tag mismatch — wrong key or tampered ciphertext")
            }
            Self::EmptyHkdfInput => f.write_str("HKDF salt and info must both be non-empty"),
            Self::OutputTooLong { requested, max } => {
                write!(f, "HKDF output too long: {requested} bytes (maximum {max})")
            }
            Self::Verify => f.write_str("MAC or signature verification failed"),
        }
    }
}

impl std::error::Error for SoftwareError {}

/// The software backend: pure-Rust implementations of the backend trait
/// family. Always ready — there is no module whose self-tests could fail.
#[derive(Debug, Clone, Copy, Default)]
pub struct Software;

impl Backend for Software {
    type Error = SoftwareError;

    fn ready() -> Result<(), Self::Error> {
        Ok(())
    }
}

impl AeadBackend for Software {
    fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Self::Error> {
        let mut nonce = [0u8; NONCE_SIZE];
        rand::rng().fill_bytes(&mut nonce);
        let ciphertext = Aes256Gcm
            .encrypt(key, &nonce, plaintext, aad)
            .map_err(|_| SoftwareError::Seal)?;
        let mut out = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn open(key: &[u8; 32], framed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Self::Error> {
        if framed.len() < NONCE_SIZE + TAG_SIZE {
            return Err(SoftwareError::TooShort { got: framed.len() });
        }
        let (nonce_bytes, ciphertext) = framed.split_at(NONCE_SIZE);
        let nonce = <[u8; NONCE_SIZE]>::try_from(nonce_bytes)
            .expect("split_at(NONCE_SIZE) guarantees length");
        Aes256Gcm
            .decrypt(key, &nonce, ciphertext, aad)
            .map_err(|_| SoftwareError::Auth)
    }
}

impl HashBackend for Software {
    fn sha256(data: &[u8]) -> Result<[u8; 32], Self::Error> {
        let digest = Sha256::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }
}

/// The HMAC-SHA-256 tag of the concatenation of `parts` under `key`.
fn hmac_tag(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    out
}

impl HmacBackend for Software {
    fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], Self::Error> {
        Ok(hmac_tag(key, &[data]))
    }

    fn verify_hmac_sha256(key: &[u8], data: &[u8], tag: &[u8]) -> Result<(), Self::Error> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
            .expect("HMAC accepts keys of any length");
        mac.update(data);
        // Constant-time comparison inside `verify_slice`; a plain `==` on MAC
        // tags would leak match length through timing.
        mac.verify_slice(tag).map_err(|_| SoftwareError::Verify)
    }
}

impl HkdfBackend for Software {
    fn hkdf_sha256(
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        out_len: usize,
    ) -> Result<Vec<u8>, Self::Error> {
        if salt.is_empty() || info.is_empty() {
            return Err(SoftwareError::EmptyHkdfInput);
        }
        if out_len > HKDF_MAX_OUT {
            return Err(SoftwareError::OutputTooLong {
                requested: out_len,
                max: HKDF_MAX_OUT,
            });
        }
        // RFC 5869 extract: PRK = HMAC(salt, IKM).
        let prk = hmac_tag(salt, &[ikm]);
        // Expand: T(i) = HMAC(PRK, T(i-1) ‖ info ‖ i), concatenated and
        // truncated to `out_len`. The ceiling check above bounds the block
        // count at 255, so the counter always fits a byte.
        let mut out = Vec::with_capacity(out_len);
        let mut previous: [u8; 32] = [0; 32];
        let mut previous_len = 0;
        for index in 1..=out_len.div_ceil(32) {
            let counter =
                u8::try_from(index).expect("the output ceiling bounds the block count at 255");
            let block = hmac_tag(&prk, &[&previous[..previous_len], info, &[counter]]);
            let take = (out_len - out.len()).min(block.len());
            out.extend_from_slice(&block[..take]);
            previous = block;
            previous_len = previous.len();
        }
        Ok(out)
    }
}

impl SigningBackend for Software {
    fn ed25519_public_key(seed: &[u8; 32]) -> Result<[u8; 32], Self::Error> {
        Ok(SigningKey::from_bytes(seed).verifying_key().to_bytes())
    }

    fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 64], Self::Error> {
        Ok(SigningKey::from_bytes(seed).sign(message).to_bytes())
    }

    fn ed25519_verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Self::Error> {
        let verifying_key =
            VerifyingKey::from_bytes(public_key).map_err(|_| SoftwareError::Verify)?;
        verifying_key
            .verify(message, &Signature::from_bytes(signature))
            .map_err(|_| SoftwareError::Verify)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [42; 32];

    #[test]
    fn always_ready() {
        assert_eq!(Software::ready(), Ok(()));
    }

    #[test]
    fn seal_open_round_trip_and_fresh_nonce() {
        for plaintext in [b"".as_slice(), b"payload".as_slice()] {
            let framed = Software::seal(&KEY, plaintext, b"context").unwrap();
            assert_eq!(framed.len(), NONCE_SIZE + plaintext.len() + TAG_SIZE);
            assert_eq!(
                Software::open(&KEY, &framed, b"context").unwrap(),
                plaintext
            );
        }
        let a = Software::seal(&KEY, b"same", &[]).unwrap();
        let b = Software::seal(&KEY, b"same", &[]).unwrap();
        assert_ne!(a, b, "each seal must draw a fresh nonce");
    }

    #[test]
    fn open_rejects_tampering_wrong_key_and_short_frames() {
        let framed = Software::seal(&KEY, b"payload", b"context").unwrap();
        for index in 0..framed.len() {
            let mut tampered = framed.clone();
            tampered[index] ^= 1;
            assert_eq!(
                Software::open(&KEY, &tampered, b"context"),
                Err(SoftwareError::Auth),
                "byte {index}"
            );
        }
        assert_eq!(
            Software::open(&[0; 32], &framed, b"context"),
            Err(SoftwareError::Auth)
        );
        assert_eq!(
            Software::open(&KEY, &framed, b"other"),
            Err(SoftwareError::Auth)
        );
        assert_eq!(
            Software::open(&KEY, &[0u8; NONCE_SIZE + TAG_SIZE - 1], b"context"),
            Err(SoftwareError::TooShort {
                got: NONCE_SIZE + TAG_SIZE - 1
            })
        );
    }

    #[test]
    fn hmac_verify_accepts_the_real_tag_and_rejects_others() {
        let tag = Software::hmac_sha256(b"key", b"data").unwrap();
        assert_eq!(Software::verify_hmac_sha256(b"key", b"data", &tag), Ok(()));
        assert_eq!(
            Software::verify_hmac_sha256(b"key", b"data!", &tag),
            Err(SoftwareError::Verify)
        );
        let mut wrong = tag;
        wrong[0] ^= 1;
        assert_eq!(
            Software::verify_hmac_sha256(b"key", b"data", &wrong),
            Err(SoftwareError::Verify)
        );
        assert_eq!(
            Software::verify_hmac_sha256(b"key", b"data", &tag[..31]),
            Err(SoftwareError::Verify)
        );
    }

    #[test]
    fn hkdf_refuses_empty_inputs_and_overlong_output() {
        assert_eq!(
            Software::hkdf_sha256(&[], b"ikm", b"info", 32),
            Err(SoftwareError::EmptyHkdfInput)
        );
        assert_eq!(
            Software::hkdf_sha256(b"salt", b"ikm", &[], 32),
            Err(SoftwareError::EmptyHkdfInput)
        );
        assert_eq!(
            Software::hkdf_sha256(b"salt", b"ikm", b"info", HKDF_MAX_OUT + 1),
            Err(SoftwareError::OutputTooLong {
                requested: HKDF_MAX_OUT + 1,
                max: HKDF_MAX_OUT
            })
        );
        assert_eq!(
            Software::hkdf_sha256(b"salt", b"ikm", b"info", 0).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            Software::hkdf_sha256(b"salt", b"ikm", b"info", HKDF_MAX_OUT)
                .unwrap()
                .len(),
            HKDF_MAX_OUT
        );
    }

    #[test]
    fn ed25519_rejects_bad_keys_and_tampered_signatures() {
        let seed = [7; 32];
        let public = Software::ed25519_public_key(&seed).unwrap();
        let signature = Software::ed25519_sign(&seed, b"message").unwrap();
        assert_eq!(
            Software::ed25519_verify(&public, b"message", &signature),
            Ok(())
        );

        let mut tampered = signature;
        tampered[10] ^= 1;
        assert_eq!(
            Software::ed25519_verify(&public, b"message", &tampered),
            Err(SoftwareError::Verify)
        );
        assert_eq!(
            Software::ed25519_verify(&public, b"other", &signature),
            Err(SoftwareError::Verify)
        );
        // Not a valid public-key point encoding.
        assert_eq!(
            Software::ed25519_verify(&[0xff; 32], b"message", &signature),
            Err(SoftwareError::Verify)
        );
    }
}
