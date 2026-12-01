//! FIPS profile AEAD backend: AES-256-GCM through the embedded validated
//! module (AWS-LC-FIPS), with module-internal nonce generation.
//!
//! The approved storage scenario is the module's random-nonce AEAD
//! (`EVP_aead_aes_256_gcm_randnonce`, surfaced by `aws-lc-rs` as
//! [`RandomizedNonceKey`]): the nonce is drawn inside the module during
//! sealing and returned for framing, so no caller ever supplies one.
//!
//! Wire: `version (1) ‖ nonce (12) ‖ ciphertext ‖ tag (16)`.
//!
//! The leading version byte is the clean-start format marker: this profile
//! only reads data it sealed. [`open`] refuses a frame without the marker
//! with [`FipsAeadError::NotFipsSealed`] instead of attempting a decrypt, so
//! old-format (`nonce ‖ ciphertext ‖ tag`) blobs fail with a typed error. A
//! legacy blob whose first nonce byte happens to collide with the marker
//! still fails closed as [`FipsAeadError::Auth`]; it is never opened.

use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use std::sync::OnceLock;

/// Required key size: 256 bits / 32 bytes.
pub const KEY_SIZE: usize = 32;

/// Nonce size for AES-256-GCM: 96 bits / 12 bytes.
pub const NONCE_SIZE: usize = 12;

/// Authentication tag size: 128 bits / 16 bytes.
pub const TAG_SIZE: usize = 16;

/// Format-version marker prefixing every frame this backend seals. Frames
/// without it belong to the non-FIPS format and are refused by [`open`].
pub const FRAME_VERSION: u8 = 0xF1;

/// Bytes preceding the ciphertext: version marker plus nonce.
const PREFIX_SIZE: usize = 1 + NONCE_SIZE;

/// Errors surfaced by [`seal`] and [`open`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FipsAeadError {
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
    /// The module reported a failure while sealing.
    Seal,
}

impl std::fmt::Display for FipsAeadError {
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
            Self::Seal => f.write_str("FIPS module failed to seal"),
        }
    }
}

impl std::error::Error for FipsAeadError {}

/// Latched outcome of the module's power-on self-tests.
///
/// The integrity check and CASTs run at module load (a static constructor);
/// this records what they concluded so every operation can refuse in the
/// failure case instead of using a module left in its error state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModuleState {
    Ready,
    SelfTestFailed,
}

/// Probe the loaded module once. `try_fips_mode` reports whether the module
/// initialized in FIPS mode, which happens only after its power-on integrity
/// check and CASTs pass.
fn probe() -> ModuleState {
    match aws_lc_rs::try_fips_mode() {
        Ok(()) => ModuleState::Ready,
        Err(_) => ModuleState::SelfTestFailed,
    }
}

static MODULE_STATE: OnceLock<ModuleState> = OnceLock::new();

/// Fail-closed gate consulted by every operation. Pure so the refusal
/// transition is unit-testable without breaking a real module.
fn ready(state: ModuleState) -> Result<(), FipsAeadError> {
    match state {
        ModuleState::Ready => Ok(()),
        ModuleState::SelfTestFailed => Err(FipsAeadError::ModuleNotReady),
    }
}

fn ensure_ready() -> Result<(), FipsAeadError> {
    ready(*MODULE_STATE.get_or_init(probe))
}

/// Seal `plaintext` under `key`, returning `version ‖ nonce ‖ ciphertext ‖
/// tag` with the nonce generated inside the module.
///
/// `aad` is authenticated but not written into the frame; [`open`] must be
/// handed the same bytes.
///
/// # Errors
/// [`FipsAeadError::ModuleNotReady`] when the module's self-tests failed,
/// [`FipsAeadError::Seal`] when the module reports a sealing failure.
pub fn seal(key: &[u8; KEY_SIZE], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, FipsAeadError> {
    ensure_ready()?;
    let key =
        RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| FipsAeadError::ModuleNotReady)?;
    let mut ciphertext = plaintext.to_vec();
    let nonce = key
        .seal_in_place_append_tag(Aad::from(aad), &mut ciphertext)
        .map_err(|_| FipsAeadError::Seal)?;

    let mut out = Vec::with_capacity(PREFIX_SIZE + ciphertext.len() + TAG_SIZE);
    out.push(FRAME_VERSION);
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open a `version ‖ nonce ‖ ciphertext ‖ tag` frame produced by [`seal`].
///
/// # Errors
/// [`FipsAeadError::ModuleNotReady`] when the module's self-tests failed,
/// [`FipsAeadError::NotFipsSealed`] when the format marker is missing (an
/// old-format or foreign blob), [`FipsAeadError::TooShort`] when the frame
/// can't hold a marker, nonce, and tag, and [`FipsAeadError::Auth`] on any
/// tag mismatch. Authentication failure never returns plaintext.
pub fn open(key: &[u8; KEY_SIZE], framed: &[u8], aad: &[u8]) -> Result<Vec<u8>, FipsAeadError> {
    ensure_ready()?;
    let Some((&version, rest)) = framed.split_first() else {
        return Err(FipsAeadError::TooShort { got: 0 });
    };
    if version != FRAME_VERSION {
        return Err(FipsAeadError::NotFipsSealed);
    }
    if rest.len() < NONCE_SIZE + TAG_SIZE {
        return Err(FipsAeadError::TooShort { got: framed.len() });
    }
    let (nonce_bytes, ciphertext) = rest.split_at(NONCE_SIZE);
    let nonce = Nonce::try_assume_unique_for_key(nonce_bytes)
        .expect("split_at(NONCE_SIZE) guarantees a 12-byte nonce");
    let key =
        RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| FipsAeadError::ModuleNotReady)?;
    let mut in_out = ciphertext.to_vec();
    let plaintext_len = key
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| FipsAeadError::Auth)?
        .len();
    in_out.truncate(plaintext_len);
    Ok(in_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_SIZE] = [42; KEY_SIZE];

    #[test]
    fn seal_open_round_trip() {
        for plaintext in [b"".as_slice(), b"payload".as_slice()] {
            let framed = seal(&KEY, plaintext, b"context").unwrap();
            assert_eq!(open(&KEY, &framed, b"context").unwrap(), plaintext);
        }
    }

    #[test]
    fn output_layout_is_marker_nonce_ciphertext_tag() {
        let framed = seal(&KEY, b"test", &[]).unwrap();
        assert_eq!(framed.len(), PREFIX_SIZE + 4 + TAG_SIZE);
        assert_eq!(framed[0], FRAME_VERSION);
    }

    #[test]
    fn fresh_module_nonce_per_seal() {
        let a = seal(&KEY, b"same", &[]).unwrap();
        let b = seal(&KEY, b"same", &[]).unwrap();
        assert_ne!(a, b, "each seal must draw a fresh module nonce");
    }

    #[test]
    fn open_rejects_tampering_everywhere() {
        let framed = seal(&KEY, b"payload", b"context").unwrap();
        for index in 1..framed.len() {
            let mut tampered = framed.clone();
            tampered[index] ^= 1;
            assert_eq!(
                open(&KEY, &tampered, b"context"),
                Err(FipsAeadError::Auth),
                "byte {index}"
            );
        }
        // A flipped marker is a format refusal, not an auth failure.
        let mut wrong_marker = framed.clone();
        wrong_marker[0] ^= 1;
        assert_eq!(
            open(&KEY, &wrong_marker, b"context"),
            Err(FipsAeadError::NotFipsSealed)
        );
    }

    #[test]
    fn wrong_key_and_wrong_aad_fail_auth() {
        let framed = seal(&KEY, b"secret", b"context").unwrap();
        assert_eq!(
            open(&[0; KEY_SIZE], &framed, b"context"),
            Err(FipsAeadError::Auth)
        );
        assert_eq!(open(&KEY, &framed, b"other"), Err(FipsAeadError::Auth));
        assert_eq!(open(&KEY, &framed, &[]), Err(FipsAeadError::Auth));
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
        assert_eq!(open(&KEY, &framed, &[]), Err(FipsAeadError::NotFipsSealed));
    }

    #[test]
    fn open_rejects_short_frames() {
        assert_eq!(
            open(&KEY, &[], &[]),
            Err(FipsAeadError::TooShort { got: 0 })
        );
        let mut short = vec![FRAME_VERSION];
        short.extend_from_slice(&[0u8; NONCE_SIZE + TAG_SIZE - 1]);
        assert_eq!(
            open(&KEY, &short, &[]),
            Err(FipsAeadError::TooShort { got: short.len() })
        );
    }

    #[test]
    fn self_test_failure_refuses_operations() {
        assert_eq!(
            ready(ModuleState::SelfTestFailed),
            Err(FipsAeadError::ModuleNotReady)
        );
        assert_eq!(ready(ModuleState::Ready), Ok(()));
    }

    #[test]
    fn module_initializes_on_a_healthy_host() {
        assert_eq!(probe(), ModuleState::Ready);
    }
}
