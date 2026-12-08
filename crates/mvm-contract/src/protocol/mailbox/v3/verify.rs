//! Signature verification of V3 records, under the byte contract's strict
//! Ed25519 rules. Whether the key is one to trust is [`super::chain`]'s job.

use core::ops::Deref;

use super::frame::{Record, Signed, key_id};
use crate::crypto::{StrictRefusal, ed25519_verify_strict};

/// Why a signed record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureError {
    /// The key's SHA-256 is not the signer identifier the record names. This
    /// is judged before the signature itself.
    KeyIdMismatch,
    Strict(StrictRefusal),
}

/// A record whose signature verified under the key given to [`judge`]. It says
/// nothing about whose key that is.
#[derive(Debug)]
pub struct Verified<'a, R>(&'a Signed<R>);

// By hand: a derive would ask the record itself to be `Copy`.
impl<R> Clone for Verified<'_, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R> Copy for Verified<'_, R> {}

impl<R> Deref for Verified<'_, R> {
    type Target = Signed<R>;

    fn deref(&self) -> &Signed<R> {
        self.0
    }
}

/// Verify a decoded record under `public_key`, which must be the key the
/// record's signer identifier names.
///
/// # Errors
/// `KeyIdMismatch`, then the first strict rule broken.
pub fn judge<'a, R: Record>(
    signed: &'a Signed<R>,
    public_key: &[u8; 32],
) -> Result<Verified<'a, R>, SignatureError> {
    if key_id(public_key) != *signed.signer() {
        return Err(SignatureError::KeyIdMismatch);
    }
    ed25519_verify_strict(public_key, &signed.signed_message(), signed.signature())
        .map_err(SignatureError::Strict)?;
    Ok(Verified(signed))
}
