//! The typed approval request: the bytes a sandbox supervisor signs in an
//! approval core, the digest every device recomputes from what it shows, and
//! the operation identifier of one approval.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use super::Id;
use super::wire::{Reader, WireError, Writer};

/// Longest target.
pub const MAX_TARGET: usize = 256;

const REQUEST_DOMAIN: &[u8] = b"mvm.approval.request";
const OPERATION_DOMAIN: &[u8] = b"mvm.approval.operation";

/// A target is 1 to 256 bytes of printable ASCII (0x20 to 0x7e) and never holds
/// a double quote or a backslash.
#[must_use]
pub fn valid_target(target: &[u8]) -> bool {
    (1..=MAX_TARGET).contains(&target.len())
        && target
            .iter()
            .all(|b| (0x20..=0x7e).contains(b) && *b != b'"' && *b != b'\\')
}

/// What a host asks a device to approve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedRequest {
    /// From a registry that belongs to the sandbox work; any 2-byte value but 0.
    pub action_code: u16,
    pub target: Vec<u8>,
    pub operation_id: Id,
}

impl TypedRequest {
    /// Action code (2), target length (2), target, operation ID (32).
    pub fn to_bytes(&self) -> Result<Vec<u8>, WireError> {
        if self.action_code == 0 {
            return Err(WireError::UnknownValue);
        }
        if self.target.len() > MAX_TARGET {
            return Err(WireError::TooLong);
        }
        if !valid_target(&self.target) {
            return Err(WireError::UnknownValue);
        }
        let mut w = Writer::new();
        w.u16(self.action_code);
        w.var16(&self.target, MAX_TARGET)?;
        w.bytes(&self.operation_id);
        Ok(w.into_bytes())
    }

    /// Parse exactly the bytes [`Self::to_bytes`] makes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let action_code = r.u16()?;
        let target = r.var16(MAX_TARGET)?.to_vec();
        let operation_id = r.array()?;
        r.finish()?;
        if action_code == 0 || !valid_target(&target) {
            return Err(WireError::UnknownValue);
        }
        Ok(Self {
            action_code,
            target,
            operation_id,
        })
    }

    /// SHA-256 of `"mvm.approval.request"` followed by the request bytes.
    pub fn digest(&self) -> Result<Id, WireError> {
        Ok(Sha256::new()
            .chain_update(REQUEST_DOMAIN)
            .chain_update(self.to_bytes()?)
            .finalize()
            .into())
    }
}

/// The operation identifier of one approval: SHA-256 of
/// `"mvm.approval.operation"`, the box identity and the 32-byte approval
/// identifier (a durable monotonic counter held by the host component).
#[must_use]
pub fn operation_id(box_identity: &Id, approval_identifier: &[u8; 32]) -> Id {
    Sha256::new()
        .chain_update(OPERATION_DOMAIN)
        .chain_update(box_identity)
        .chain_update(approval_identifier)
        .finalize()
        .into()
}
