//! FIPS profile backend: the backend trait family implemented over the
//! embedded validated module (AWS-LC-FIPS) through `aws-lc-rs`.
//!
//! Every operation first passes the fail-closed readiness gate: the module's
//! power-on integrity check and CASTs run at load, and a module that failed
//! them refuses all cryptographic services. The gate's signal is
//! `aws_lc_rs::try_fips_mode()`, which reports that the module initialized in
//! FIPS mode — which happens only after those self-tests pass. At the same
//! initialization the gate holds the process to the Security Policy's
//! operating-environment requirement: a ptrace-traced process (or one whose
//! trace state is unreadable) refuses all services, because tracing tools in
//! the OE invalidate the module's validation. `aws-lc-rs`
//! 1.17.x does not publicly expose the module's per-operation service
//! indicator (`FIPS_service_indicator_*` is wrapped crate-internally and only
//! in debug builds), so this backend cannot assert approved-ness per call;
//! instead each operation below uses only services the module's own FIPS
//! test suite classifies as approved, and HKDF enforces the module's
//! documented approved-mode preconditions (non-empty salt and info).
//!
//! AEAD wire format: `version (1) ‖ nonce (12) ‖ ciphertext ‖ tag (16)`,
//! sealed with the module's random-nonce AEAD so no caller ever supplies a
//! nonce. The leading version byte is the clean-start format marker: this
//! profile only reads data it sealed, and a frame without the marker fails
//! with a typed refusal instead of a decrypt attempt.

use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use aws_lc_rs::{digest, hkdf, hmac, signature};
use std::sync::OnceLock;

use crate::backend::{AeadBackend, Backend, HashBackend, HkdfBackend, HmacBackend, SigningBackend};

/// Required key size: 256 bits / 32 bytes.
pub const KEY_SIZE: usize = 32;

/// Nonce size for AES-256-GCM: 96 bits / 12 bytes.
pub const NONCE_SIZE: usize = 12;

/// Authentication tag size: 128 bits / 16 bytes.
pub const TAG_SIZE: usize = 16;

/// Format-version marker prefixing every AEAD frame this backend seals.
/// Frames without it belong to the non-FIPS format and are refused by
/// [`Fips::open`].
pub const FRAME_VERSION: u8 = 0xF1;

/// HKDF-SHA-256 output ceiling: 255 blocks of 32 bytes (RFC 5869).
const HKDF_MAX_OUT: usize = 255 * 32;

/// Bytes preceding the ciphertext: version marker plus nonce.
const PREFIX_SIZE: usize = 1 + NONCE_SIZE;

/// Errors surfaced by the FIPS backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FipsError {
    /// The module's power-on self-tests (integrity check and CASTs) did not
    /// pass in this process; every operation refuses rather than run outside
    /// the module's validated state.
    ModuleNotReady,
    /// The frame lacks the FIPS format marker: it was sealed by the
    /// non-FIPS profile (or is not a sealed frame at all), and this profile
    /// does not read old-format data.
    NotFipsSealed,
    /// Framed input was shorter than marker + nonce + tag.
    TooShort {
        /// Actual frame length in bytes.
        got: usize,
    },
    /// GCM tag did not verify: wrong key, or the ciphertext/nonce/tag was
    /// tampered with. The single failure mode a caller must fail closed on.
    Auth,
    /// The module reported a failure while producing sealed, derived, or
    /// signed output.
    Seal,
    /// HKDF salt or info was empty; the module's HKDF is only approved with
    /// both present.
    EmptyHkdfInput,
    /// HKDF output length exceeded the RFC 5869 ceiling.
    OutputTooLong {
        /// Requested output length in bytes.
        requested: usize,
        /// Maximum output length in bytes.
        max: usize,
    },
    /// An Ed25519 seed or public key failed to parse.
    InvalidKey,
    /// A MAC or signature did not verify.
    Verify,
    /// The process is ptrace-traced (or its trace state is unreadable) at
    /// module initialization: tracing tools in the operating environment
    /// invalidate the module's validation, so every operation refuses.
    TracedEnvironment,
}

impl std::fmt::Display for FipsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModuleNotReady => f.write_str(
                "FIPS module self-tests did not pass; refusing cryptographic operations",
            ),
            Self::NotFipsSealed => f.write_str(
                "not a FIPS-sealed frame: format marker missing (old-format data is not \
                 readable in the FIPS profile)",
            ),
            Self::TooShort { got } => write!(
                f,
                "FIPS-sealed frame too short: {got} bytes (minimum {} for marker+nonce+tag)",
                PREFIX_SIZE + TAG_SIZE
            ),
            Self::Auth => {
                f.write_str("authentication tag mismatch — wrong key or tampered ciphertext")
            }
            Self::Seal => f.write_str("FIPS module operation failed"),
            Self::EmptyHkdfInput => f.write_str("HKDF salt and info must both be non-empty"),
            Self::OutputTooLong { requested, max } => {
                write!(f, "HKDF output too long: {requested} bytes (maximum {max})")
            }
            Self::InvalidKey => f.write_str("Ed25519 key failed to parse"),
            Self::Verify => f.write_str("MAC or signature verification failed"),
            Self::TracedEnvironment => f.write_str(
                "process is ptrace-traced (or its trace state is unreadable); tracing tools in \
                 the operating environment invalidate the module's validation — refusing \
                 cryptographic services",
            ),
        }
    }
}

impl std::error::Error for FipsError {}

/// Latched outcome of the module's power-on self-tests.
///
/// The integrity check and CASTs run at module load (a static constructor);
/// this records what they concluded so every operation can refuse in the
/// failure case instead of using a module left in its error state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModuleState {
    Ready,
    SelfTestFailed,
    Traced,
}

/// Probe the loaded module once. `try_fips_mode` reports whether the module
/// initialized in FIPS mode, which happens only after its power-on integrity
/// check and CASTs pass. A module that reports ready is then held to the
/// operating-environment requirement: a ptrace-traced process (or one whose
/// trace state cannot be read) is refused. The check runs once, at module
/// initialization — a tracer attaching afterwards is an OE violation this
/// profile cannot detect, which the deployment documentation states as an
/// operator obligation.
fn probe() -> ModuleState {
    if aws_lc_rs::try_fips_mode().is_err() {
        return ModuleState::SelfTestFailed;
    }
    match crate::env::ptrace_traced() {
        Ok(false) => ModuleState::Ready,
        Ok(true) | Err(_) => ModuleState::Traced,
    }
}

static MODULE_STATE: OnceLock<ModuleState> = OnceLock::new();

/// Fail-closed gate consulted by every operation. Pure so the refusal
/// transition is unit-testable without breaking a real module.
fn gate(state: ModuleState) -> Result<(), FipsError> {
    match state {
        ModuleState::Ready => Ok(()),
        ModuleState::SelfTestFailed => Err(FipsError::ModuleNotReady),
        ModuleState::Traced => Err(FipsError::TracedEnvironment),
    }
}

fn ensure_ready() -> Result<(), FipsError> {
    gate(*MODULE_STATE.get_or_init(probe))
}

/// The FIPS backend: the backend trait family routed through the validated
/// module. See the module documentation for the readiness signal and its
/// limits.
#[derive(Debug, Clone, Copy, Default)]
pub struct Fips;

impl Backend for Fips {
    type Error = FipsError;

    fn ready() -> Result<(), Self::Error> {
        ensure_ready()
    }
}

impl AeadBackend for Fips {
    /// Seal `plaintext` under `key`, returning `version ‖ nonce ‖ ciphertext
    /// ‖ tag` with the nonce generated inside the module.
    fn seal(key: &[u8; KEY_SIZE], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, FipsError> {
        ensure_ready()?;
        let key =
            RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| FipsError::ModuleNotReady)?;
        let mut ciphertext = plaintext.to_vec();
        let nonce = key
            .seal_in_place_append_tag(Aad::from(aad), &mut ciphertext)
            .map_err(|_| FipsError::Seal)?;

        let mut out = Vec::with_capacity(PREFIX_SIZE + ciphertext.len() + TAG_SIZE);
        out.push(FRAME_VERSION);
        out.extend_from_slice(nonce.as_ref());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Open a `version ‖ nonce ‖ ciphertext ‖ tag` frame produced by
    /// [`Fips::seal`]. Authentication failure never returns plaintext.
    fn open(key: &[u8; KEY_SIZE], framed: &[u8], aad: &[u8]) -> Result<Vec<u8>, FipsError> {
        ensure_ready()?;
        let Some((&version, rest)) = framed.split_first() else {
            return Err(FipsError::TooShort { got: 0 });
        };
        if version != FRAME_VERSION {
            return Err(FipsError::NotFipsSealed);
        }
        if rest.len() < NONCE_SIZE + TAG_SIZE {
            return Err(FipsError::TooShort { got: framed.len() });
        }
        let (nonce_bytes, ciphertext) = rest.split_at(NONCE_SIZE);
        let nonce = Nonce::try_assume_unique_for_key(nonce_bytes)
            .expect("split_at(NONCE_SIZE) guarantees a 12-byte nonce");
        let key =
            RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| FipsError::ModuleNotReady)?;
        let mut in_out = ciphertext.to_vec();
        let plaintext_len = key
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| FipsError::Auth)?
            .len();
        in_out.truncate(plaintext_len);
        Ok(in_out)
    }
}

impl HashBackend for Fips {
    fn sha256(data: &[u8]) -> Result<[u8; 32], FipsError> {
        ensure_ready()?;
        let digest = digest::digest(&digest::SHA256, data);
        let out: [u8; 32] = digest
            .as_ref()
            .try_into()
            .expect("SHA-256 digests are 32 bytes");
        Ok(out)
    }
}

impl HmacBackend for Fips {
    fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], FipsError> {
        ensure_ready()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let tag: [u8; 32] = hmac::sign(&key, data)
            .as_ref()
            .try_into()
            .expect("HMAC-SHA-256 tags are 32 bytes");
        Ok(tag)
    }

    fn verify_hmac_sha256(key: &[u8], data: &[u8], tag: &[u8]) -> Result<(), FipsError> {
        ensure_ready()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        hmac::verify(&key, data, tag).map_err(|_| FipsError::Verify)
    }
}

/// The `Okm` length requested from the module: `Prk::expand` only accepts a
/// `KeyType`, and the module is asked for exactly `out_len` bytes.
struct OkmLength(usize);

impl hkdf::KeyType for OkmLength {
    fn len(&self) -> usize {
        self.0
    }
}

impl HkdfBackend for Fips {
    fn hkdf_sha256(
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        out_len: usize,
    ) -> Result<Vec<u8>, FipsError> {
        ensure_ready()?;
        // Approved-mode preconditions documented on the module's HKDF: the
        // PRK must come from `Salt::extract` over a non-empty salt, and the
        // concatenated info must be non-empty.
        if salt.is_empty() || info.is_empty() {
            return Err(FipsError::EmptyHkdfInput);
        }
        if out_len > HKDF_MAX_OUT {
            return Err(FipsError::OutputTooLong {
                requested: out_len,
                max: HKDF_MAX_OUT,
            });
        }
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(ikm);
        let info_slices = [info];
        let okm =
            prk.expand(&info_slices, OkmLength(out_len))
                .map_err(|_| FipsError::OutputTooLong {
                    requested: out_len,
                    max: HKDF_MAX_OUT,
                })?;
        let mut out = vec![0u8; out_len];
        okm.fill(&mut out).map_err(|_| FipsError::Seal)?;
        Ok(out)
    }
}

impl SigningBackend for Fips {
    fn ed25519_public_key(seed: &[u8; 32]) -> Result<[u8; 32], FipsError> {
        ensure_ready()?;
        let key_pair = ed25519_key_pair(seed)?;
        use aws_lc_rs::signature::KeyPair as _;
        let public: [u8; 32] = key_pair
            .public_key()
            .as_ref()
            .try_into()
            .expect("Ed25519 public keys are 32 bytes");
        Ok(public)
    }

    fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 64], FipsError> {
        ensure_ready()?;
        let key_pair = ed25519_key_pair(seed)?;
        let signature: [u8; 64] = key_pair
            .try_sign(message)
            .map_err(|_| FipsError::Seal)?
            .as_ref()
            .try_into()
            .expect("Ed25519 signatures are 64 bytes");
        Ok(signature)
    }

    fn ed25519_verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), FipsError> {
        ensure_ready()?;
        signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
            .verify(message, signature)
            .map_err(|_| FipsError::Verify)
    }
}

fn ed25519_key_pair(seed: &[u8; 32]) -> Result<signature::Ed25519KeyPair, FipsError> {
    signature::Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| FipsError::InvalidKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_SIZE] = [42; KEY_SIZE];

    #[test]
    fn seal_open_round_trip() {
        for plaintext in [b"".as_slice(), b"payload".as_slice()] {
            let framed = Fips::seal(&KEY, plaintext, b"context").unwrap();
            assert_eq!(Fips::open(&KEY, &framed, b"context").unwrap(), plaintext);
        }
    }

    #[test]
    fn output_layout_is_marker_nonce_ciphertext_tag() {
        let framed = Fips::seal(&KEY, b"test", &[]).unwrap();
        assert_eq!(framed.len(), PREFIX_SIZE + 4 + TAG_SIZE);
        assert_eq!(framed[0], FRAME_VERSION);
    }

    #[test]
    fn fresh_module_nonce_per_seal() {
        let a = Fips::seal(&KEY, b"same", &[]).unwrap();
        let b = Fips::seal(&KEY, b"same", &[]).unwrap();
        assert_ne!(a, b, "each seal must draw a fresh module nonce");
    }

    #[test]
    fn open_rejects_tampering_everywhere() {
        let framed = Fips::seal(&KEY, b"payload", b"context").unwrap();
        for index in 1..framed.len() {
            let mut tampered = framed.clone();
            tampered[index] ^= 1;
            assert_eq!(
                Fips::open(&KEY, &tampered, b"context"),
                Err(FipsError::Auth),
                "byte {index}"
            );
        }
        // A flipped marker is a format refusal, not an auth failure.
        let mut wrong_marker = framed.clone();
        wrong_marker[0] ^= 1;
        assert_eq!(
            Fips::open(&KEY, &wrong_marker, b"context"),
            Err(FipsError::NotFipsSealed)
        );
    }

    #[test]
    fn wrong_key_and_wrong_aad_fail_auth() {
        let framed = Fips::seal(&KEY, b"secret", b"context").unwrap();
        assert_eq!(
            Fips::open(&[0; KEY_SIZE], &framed, b"context"),
            Err(FipsError::Auth)
        );
        assert_eq!(Fips::open(&KEY, &framed, b"other"), Err(FipsError::Auth));
        assert_eq!(Fips::open(&KEY, &framed, &[]), Err(FipsError::Auth));
    }

    #[test]
    fn old_format_frame_is_refused_with_a_typed_error() {
        // A frame sealed by the default (non-FIPS) backend: nonce ‖ ct ‖ tag
        // with a caller-independent nonce and no format marker.
        use crate::aead::{Aead, Aes256Gcm};
        let legacy_nonce = [7u8; NONCE_SIZE];
        let mut framed = legacy_nonce.to_vec();
        framed.extend_from_slice(
            &Aes256Gcm
                .encrypt(&KEY, &legacy_nonce, b"legacy", &[])
                .unwrap(),
        );
        assert_eq!(
            Fips::open(&KEY, &framed, &[]),
            Err(FipsError::NotFipsSealed)
        );
    }

    #[test]
    fn open_rejects_short_frames() {
        assert_eq!(
            Fips::open(&KEY, &[], &[]),
            Err(FipsError::TooShort { got: 0 })
        );
        let mut short = vec![FRAME_VERSION];
        short.extend_from_slice(&[0u8; NONCE_SIZE + TAG_SIZE - 1]);
        assert_eq!(
            Fips::open(&KEY, &short, &[]),
            Err(FipsError::TooShort { got: short.len() })
        );
    }

    #[test]
    fn self_test_failure_refuses_operations() {
        assert_eq!(
            gate(ModuleState::SelfTestFailed),
            Err(FipsError::ModuleNotReady)
        );
        assert_eq!(gate(ModuleState::Ready), Ok(()));
    }

    #[test]
    fn a_traced_environment_refuses_operations() {
        assert_eq!(gate(ModuleState::Traced), Err(FipsError::TracedEnvironment));
    }

    #[test]
    fn hkdf_refuses_empty_inputs_and_overlong_output() {
        assert_eq!(
            Fips::hkdf_sha256(&[], b"ikm", b"info", 32),
            Err(FipsError::EmptyHkdfInput)
        );
        assert_eq!(
            Fips::hkdf_sha256(b"salt", b"ikm", &[], 32),
            Err(FipsError::EmptyHkdfInput)
        );
        assert_eq!(
            Fips::hkdf_sha256(b"salt", b"ikm", b"info", HKDF_MAX_OUT + 1),
            Err(FipsError::OutputTooLong {
                requested: HKDF_MAX_OUT + 1,
                max: HKDF_MAX_OUT
            })
        );
    }

    #[test]
    fn module_initializes_on_a_healthy_host() {
        assert_eq!(probe(), ModuleState::Ready);
        assert_eq!(Fips::ready(), Ok(()));
    }
}
