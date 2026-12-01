//! The crypto-backend trait family: one contract per operation class, one
//! implementation per build.
//!
//! A backend is a stateless type implementing [`Backend`] plus the operation
//! traits ([`AeadBackend`], [`HashBackend`], [`HmacBackend`], [`HkdfBackend`],
//! [`SigningBackend`]). Exactly one backend exists per build, chosen by
//! feature and re-exported as [`Selected`]: the software backend in default
//! builds, the validated-module backend under the `fips` feature. Selection is
//! compile-time only — never `dyn` across backends, and every method is an
//! associated function without a `self` receiver, so the family is not
//! object-safe by construction. A FIPS-profile binary must contain no
//! non-module cryptography for these purposes, and a runtime-dispatch seam
//! linking both implementations would defeat that.
//!
//! Callers program against the traits and name only [`Selected`]. A future
//! backend (a recertified module line, a platform-native module) is a new
//! implementation plus one more arm in the selection below — call sites do
//! not change.

/// Shared contract of every backend: its error type and readiness gate.
pub trait Backend {
    /// Failure modes surfaced by this backend's operations.
    type Error: std::error::Error;

    /// Fail-closed readiness gate, consulted by every operation.
    ///
    /// The FIPS backend reports the validated module's power-on state: its
    /// integrity check and CASTs run at module load, and a failed module
    /// refuses every operation. The software backend has no module and is
    /// always ready.
    ///
    /// # Errors
    /// The backend's error when its cryptographic services must be refused.
    fn ready() -> Result<(), Self::Error>;
}

/// Authenticated encryption with associated data.
///
/// The backend owns nonce generation and output framing: `seal` takes no
/// nonce, so a caller-supplied nonce is unrepresentable, and each backend
/// frames its own output (the FIPS backend prefixes a format-version marker;
/// the software backend writes the historical `nonce ‖ ciphertext ‖ tag`
/// layout). A frame is opened only by the backend that sealed it.
pub trait AeadBackend: Backend {
    /// Encrypt `plaintext` under `key` with a fresh backend-generated nonce,
    /// returning one framed blob. `aad` is authenticated but not stored in
    /// the frame; [`open`](Self::open) must be handed the same bytes.
    ///
    /// # Errors
    /// The backend's readiness refusal, or a module failure while sealing.
    fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Self::Error>;

    /// Open a frame produced by [`seal`](Self::seal). Authentication failure
    /// never returns plaintext.
    ///
    /// # Errors
    /// The backend's readiness refusal, a typed refusal for frames from
    /// another format, or an authentication failure (wrong key, wrong `aad`,
    /// or tampered bytes).
    fn open(key: &[u8; 32], framed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

/// One-shot hashing.
pub trait HashBackend: Backend {
    /// The SHA-256 digest of `data`.
    ///
    /// # Errors
    /// The backend's readiness refusal.
    fn sha256(data: &[u8]) -> Result<[u8; 32], Self::Error>;
}

/// HMAC-SHA-256 (RFC 2104).
pub trait HmacBackend: Backend {
    /// The HMAC-SHA-256 tag of `data` under `key`. Keys of any length are
    /// accepted, per the RFC.
    ///
    /// # Errors
    /// The backend's readiness refusal.
    fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], Self::Error>;

    /// Verify an HMAC-SHA-256 tag in constant time.
    ///
    /// # Errors
    /// The backend's readiness refusal, or its verification failure when the
    /// tag does not match.
    fn verify_hmac_sha256(key: &[u8], data: &[u8], tag: &[u8]) -> Result<(), Self::Error>;
}

/// HKDF-SHA-256 (RFC 5869 extract-and-expand).
///
/// Both backends refuse an empty `salt` or `info`: the validated module's
/// HKDF is only approved with both present, and requiring them everywhere
/// keeps the contract identical across backends (a non-empty salt and a
/// context label are the recommended usage regardless).
pub trait HkdfBackend: Backend {
    /// Derive `out_len` bytes of key material from `ikm`, `salt`, and `info`.
    ///
    /// # Errors
    /// The backend's readiness refusal, its empty-salt-or-info refusal, or
    /// its too-long refusal when `out_len` exceeds 255 times the SHA-256
    /// output length (8160 bytes).
    fn hkdf_sha256(
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        out_len: usize,
    ) -> Result<Vec<u8>, Self::Error>;
}

/// Ed25519 (RFC 8032) signatures.
///
/// Keys are exchanged as fixed-size byte arrays — a 32-byte seed, a 32-byte
/// public key, a 64-byte signature — so no implementation's key types leak
/// through the contract and callers keep custody of secret material.
pub trait SigningBackend: Backend {
    /// Derive the public key from a 32-byte seed.
    ///
    /// # Errors
    /// The backend's readiness refusal, or its invalid-key refusal if the
    /// seed fails to parse.
    fn ed25519_public_key(seed: &[u8; 32]) -> Result<[u8; 32], Self::Error>;

    /// Sign `message` with the key derived from `seed`.
    ///
    /// # Errors
    /// The backend's readiness refusal, its invalid-key refusal, or a module
    /// failure while signing.
    fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 64], Self::Error>;

    /// Verify a signature over `message` under `public_key`.
    ///
    /// # Errors
    /// The backend's readiness refusal, or its verification failure when the
    /// signature does not match or the public key is not a valid point
    /// (backends differ on whether a malformed key is detected at parse or
    /// at verification, so both surface as the verification failure).
    fn ed25519_verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Self::Error>;
}

/// The backend this build selected: the validated-module backend under the
/// `fips` feature, the software backend otherwise.
#[cfg(all(feature = "fips", target_os = "linux"))]
pub use crate::fips::Fips as Selected;
/// The backend this build selected: the validated-module backend under the
/// `fips` feature, the software backend otherwise.
#[cfg(not(feature = "fips"))]
pub use crate::software::Software as Selected;
