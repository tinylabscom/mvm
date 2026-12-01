//! Error type for the attestation surface.
//!
//! Kept in its own module so the CLI can match on variants by name
//! rather than text.

use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AttestationError {
    /// A report failed signature verification (bad sig, missing
    /// pubkey, or canonical-bytes mismatch).
    #[error("attestation signature failed: {0}")]
    SignatureInvalid(String),

    /// The signer_id in a report does not match any trusted key.
    #[error("no trusted attestation key matched signer_id `{0}`")]
    UnknownSigner(String),

    /// Report parse / decode failure (malformed JSON, bad hex,
    /// schema mismatch).
    #[error("attestation report parse failed: {0}")]
    Parse(String),

    /// Report schema_version newer than this build supports.
    #[error("attestation schema_version {found} > supported {supported}")]
    UnsupportedSchema { found: u32, supported: u32 },
}
