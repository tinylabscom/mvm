//! The crate's one seam for audit-chain cryptography.
//!
//! Every hash and Ed25519 operation the audit chain performs — the chain
//! hash, the Merkle tree hashes, the envelope seal, and signature
//! verification — goes through these functions. With the `host-crypto` feature they route through the
//! mvm-crypto backend funnel, whose compile-time selection puts the
//! validated module under the FIPS profile and the software backend
//! everywhere else; without it (the no_std browser-verifier build) they run
//! on the direct no_std crates. Both arms produce identical bytes: SHA-256
//! and Ed25519 are deterministic, and the funnel's known-answer tests pin
//! the same vectors these functions' callers are frozen against.
//!
//! Keeping the seam this narrow is deliberate: a second definition of any
//! of these operations is a second definition of what the chain *is*.

#[cfg(feature = "protocol")]
use alloc::string::String;

/// SHA-256 of `bytes`.
///
/// # Panics
/// Under `host-crypto`, panics if the backend refuses the operation — only
/// possible when a validated module is in its error state, where refusing
/// (here: stopping the caller) is the required behavior.
#[cfg(feature = "host-crypto")]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use mvm_crypto::backend::{HashBackend as _, Selected};
    Selected::sha256(bytes)
        .unwrap_or_else(|err| panic!("crypto backend refused a SHA-256 operation: {err}"))
}

/// SHA-256 of `bytes`.
#[cfg(not(feature = "host-crypto"))]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

/// SHA-256 over the concatenation of `parts` (RFC 6962 tree hashing).
///
/// # Panics
/// Same condition as [`sha256`]: under `host-crypto`, a backend refusal
/// (module error state) panics; never otherwise.
#[cfg(all(feature = "host-crypto", feature = "protocol"))]
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut joined = alloc::vec::Vec::with_capacity(parts.iter().map(|part| part.len()).sum());
    for part in parts {
        joined.extend_from_slice(part);
    }
    sha256(&joined)
}

/// SHA-256 over the concatenation of `parts` (RFC 6962 tree hashing).
#[cfg(all(not(feature = "host-crypto"), feature = "protocol"))]
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The Ed25519 signature over `message` under the key `seed` derives.
///
/// # Errors
/// Under `host-crypto`, the backend's refusal (a validated module in its
/// error state) as a displayable reason. The no_std arm is infallible.
#[cfg(all(feature = "host-crypto", feature = "protocol"))]
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 64], String> {
    use mvm_crypto::backend::{Selected, SigningBackend as _};
    Selected::ed25519_sign(seed, message).map_err(|err| err.to_string())
}

/// The Ed25519 signature over `message` under the key `seed` derives.
///
/// # Errors
/// Never; the signature is pure arithmetic over the seed. The `Result`
/// matches the `host-crypto` arm so callers are feature-blind.
#[cfg(all(not(feature = "host-crypto"), feature = "protocol"))]
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 64], String> {
    use ed25519_dalek::{Signer as _, SigningKey};
    Ok(SigningKey::from_bytes(seed).sign(message).to_bytes())
}

/// Whether `signature` is a valid Ed25519 signature over `message` under
/// `public_key`. A malformed public key is an invalid signature, not an
/// error.
///
/// # Panics
/// Under `host-crypto`, panics if the backend *refused to answer* (a
/// validated module in its error state): that is not a verdict about the
/// signature, and continuing would let an unverifiable chain pass as merely
/// invalid — or worse, invite a retry against a broken module.
#[must_use]
#[cfg(all(feature = "host-crypto", feature = "protocol"))]
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    use mvm_crypto::backend::{Backend as _, Selected, SigningBackend as _};
    match Selected::ed25519_verify(public_key, message, signature) {
        Ok(()) => true,
        Err(_) => {
            if let Err(not_ready) = Selected::ready() {
                panic!("crypto backend refused a verification: {not_ready}");
            }
            // The backend answered: the key or signature is invalid.
            false
        }
    }
}

/// Whether `signature` is a valid Ed25519 signature over `message` under
/// `public_key`. A malformed public key is an invalid signature, not an
/// error.
#[must_use]
#[cfg(all(not(feature = "host-crypto"), feature = "protocol"))]
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    key.verify(message, &Signature::from_bytes(signature))
        .is_ok()
}

/// Why [`ed25519_verify_strict`] refused. Each reason is one rule; when a
/// signature breaks several, the first in this order is named.
#[cfg(feature = "protocol")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrictRefusal {
    KeyNotOnCurve,
    NonCanonicalKey,
    SmallOrderKey,
    RNotOnCurve,
    NonCanonicalR,
    SmallOrderR,
    /// `S` is not below the group order.
    NonCanonicalS,
    /// All encodings are acceptable and the equation does not hold.
    Invalid,
}

/// Why a point encoding is unacceptable: not on the curve, then not in its one
/// canonical form, then of small order. The library takes a non-canonical
/// encoding and reports every strict refusal alike, so both checks are here.
#[cfg(feature = "protocol")]
fn point_fault(bytes: &[u8; 32], faults: [StrictRefusal; 3]) -> Result<(), StrictRefusal> {
    let [off_curve, non_canonical, small_order] = faults;
    let point = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| off_curve)?;
    if point.to_edwards().compress().to_bytes() != *bytes {
        return Err(non_canonical);
    }
    if point.is_weak() {
        return Err(small_order);
    }
    Ok(())
}

/// Whether the little-endian scalar is below the group order.
#[cfg(feature = "protocol")]
fn below_group_order(s: &[u8]) -> bool {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    s.iter().rev().lt(L.iter().rev())
}

/// [`ed25519_verify`] under the strict rules: canonical encodings only and no
/// small-order key or `R`. The encoding checks are the same on every build and
/// the equation is the selected backend's.
///
/// # Errors
/// The first rule broken.
///
/// # Panics
/// As [`ed25519_verify`].
#[cfg(feature = "protocol")]
pub fn ed25519_verify_strict(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), StrictRefusal> {
    use StrictRefusal as E;
    point_fault(
        public_key,
        [E::KeyNotOnCurve, E::NonCanonicalKey, E::SmallOrderKey],
    )?;
    let mut r = [0u8; 32];
    r.copy_from_slice(&signature[..32]);
    point_fault(&r, [E::RNotOnCurve, E::NonCanonicalR, E::SmallOrderR])?;
    if !below_group_order(&signature[32..]) {
        return Err(E::NonCanonicalS);
    }
    if ed25519_verify(public_key, message, signature) {
        Ok(())
    } else {
        Err(E::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The seam must produce the standard answers under every backend: these
    // vectors are the same ones the funnel's known-answer tests pin.
    #[test]
    fn sha256_matches_the_standard_encoding() {
        assert_eq!(
            crate::hash::hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            crate::hash::hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[cfg(feature = "protocol")]
    #[test]
    fn ed25519_sign_and_verify_round_trip_and_reject_tampering() {
        let seed = [7u8; 32];
        let signature = ed25519_sign(&seed, b"message").expect("sign");
        let public_key = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        assert!(ed25519_verify(&public_key, b"message", &signature));

        let mut tampered = signature;
        tampered[10] ^= 1;
        assert!(!ed25519_verify(&public_key, b"message", &tampered));
        assert!(!ed25519_verify(&public_key, b"other", &signature));
        assert!(!ed25519_verify(&[0xff; 32], b"message", &signature));
    }
}
