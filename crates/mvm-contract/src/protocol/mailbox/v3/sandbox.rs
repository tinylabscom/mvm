//! Sandbox records: the owner's roster of devices and the owner-key recovery
//! exchange.

use alloc::vec::Vec;

use super::frame::{Record, RecordType};
use super::wire::{Reader, WireError, Writer, strictly_ascending};
use super::{Id, KeyAgreementKey};

/// Rights bits: send 0, task 1, answer 2, read 3, approve 4.
pub const RIGHTS_BITS: u16 = 0b1_1111;
/// Most host long-term authority keys in a roster.
pub const MAX_HOST_KEYS: usize = 4;
/// Most devices in a roster.
pub const MAX_DEVICES: usize = 16;

/// One device the owner has admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub principal: Id,
    pub signing_key: Id,
    pub key_agreement_key: KeyAgreementKey,
    pub rights: u16,
}

impl Device {
    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        if self.rights & !RIGHTS_BITS != 0 {
            return Err(WireError::ReservedBits);
        }
        w.bytes(&self.principal);
        w.bytes(&self.signing_key);
        w.bytes(&self.key_agreement_key);
        w.u16(self.rights);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let d = Self {
            principal: r.array()?,
            signing_key: r.array()?,
            key_agreement_key: r.array()?,
            rights: r.u16()?,
        };
        if d.rights & !RIGHTS_BITS != 0 {
            return Err(WireError::ReservedBits);
        }
        Ok(d)
    }
}

/// The owner's signed list of a box and its devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roster {
    pub box_id: Id,
    /// 1 or more; each roster advances it by exactly one.
    pub version: u64,
    pub owner_key: Id,
    pub recovery_key: Id,
    /// Waiting period before a recovery takes effect, in milliseconds.
    pub recovery_wait: u64,
    /// The principal that supervises the sandbox.
    pub sandbox_supervisor: Id,
    /// The host's long-term authority keys, one to four, in the plan's order.
    pub host_authority_keys: Vec<Id>,
    /// At most 16, strictly ascending by principal.
    pub devices: Vec<Device>,
}

impl Record for Roster {
    const TYPE: RecordType = RecordType::Roster;
    const NAME: &'static str = "roster";
    const MAX_BYTES: usize = 24_576;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        if self.version == 0 {
            return Err(WireError::UnknownValue);
        }
        strictly_ascending(self.devices.iter().map(|d| d.principal))?;
        w.bytes(&self.box_id);
        w.u64(self.version);
        w.bytes(&self.owner_key);
        w.bytes(&self.recovery_key);
        w.u64(self.recovery_wait);
        w.bytes(&self.sandbox_supervisor);
        w.list8(&self.host_authority_keys, 1, MAX_HOST_KEYS, |w, k| {
            w.bytes(k);
            Ok(())
        })?;
        w.list8(&self.devices, 0, MAX_DEVICES, |w, d| d.write(w))
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let roster = Self {
            box_id: r.array()?,
            version: r.u64()?,
            owner_key: r.array()?,
            recovery_key: r.array()?,
            recovery_wait: r.u64()?,
            sandbox_supervisor: r.array()?,
            host_authority_keys: r.list8(1, MAX_HOST_KEYS, |r| r.array())?,
            devices: r.list8(0, MAX_DEVICES, Device::read)?,
        };
        if roster.version == 0 {
            return Err(WireError::UnknownValue);
        }
        strictly_ascending(roster.devices.iter().map(|d| d.principal))?;
        Ok(roster)
    }
}

/// The recovery key's order to replace the owner key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerRecovery {
    pub box_id: Id,
    pub old_owner: Id,
    /// Different from `old_owner`.
    pub new_owner: Id,
    pub issued: u64,
}

impl Record for OwnerRecovery {
    const TYPE: RecordType = RecordType::OwnerRecovery;
    const NAME: &'static str = "owner-recovery";
    const MAX_BYTES: usize = 512;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        if self.new_owner == self.old_owner {
            return Err(WireError::UnknownValue);
        }
        w.bytes(&self.box_id);
        w.bytes(&self.old_owner);
        w.bytes(&self.new_owner);
        w.u64(self.issued);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let o = Self {
            box_id: r.array()?,
            old_owner: r.array()?,
            new_owner: r.array()?,
            issued: r.u64()?,
        };
        if o.new_owner == o.old_owner {
            return Err(WireError::UnknownValue);
        }
        Ok(o)
    }
}

wire_enum!(
    /// A device's answer to an approval question.
    Decision(u8) { Approve = 1, Deny = 2 }
);

/// A device's answer to an approval, signed by its own signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalAnswer {
    pub mailbox: Id,
    pub device: Id,
    pub box_call_digest: Id,
    pub approval_core_digest: Id,
    pub operation_id: Id,
    /// Digest of the typed request the device was asked to approve.
    pub request_digest: Id,
    pub decision: Decision,
    pub answered: u64,
}

impl Record for ApprovalAnswer {
    const TYPE: RecordType = RecordType::ApprovalAnswer;
    const NAME: &'static str = "approval-answer";
    const MAX_BYTES: usize = 512;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        for id in [
            &self.mailbox,
            &self.device,
            &self.box_call_digest,
            &self.approval_core_digest,
            &self.operation_id,
            &self.request_digest,
        ] {
            w.bytes(id);
        }
        w.u8(self.decision.to_wire());
        w.u64(self.answered);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            mailbox: r.array()?,
            device: r.array()?,
            box_call_digest: r.array()?,
            approval_core_digest: r.array()?,
            operation_id: r.array()?,
            request_digest: r.array()?,
            decision: Decision::from_wire(r.u8()?)?,
            answered: r.u64()?,
        })
    }
}

/// The current owner's cancellation of a pending recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCancellation {
    pub box_id: Id,
    pub recovery_digest: Id,
}

impl Record for RecoveryCancellation {
    const TYPE: RecordType = RecordType::RecoveryCancellation;
    const NAME: &'static str = "recovery-cancellation";
    const MAX_BYTES: usize = 256;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.bytes(&self.box_id);
        w.bytes(&self.recovery_digest);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            box_id: r.array()?,
            recovery_digest: r.array()?,
        })
    }
}

/// The authority's record that a recovery has taken effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryEffective {
    pub box_id: Id,
    pub recovery_digest: Id,
    pub started: u64,
    /// After `started`.
    pub effective: u64,
    pub new_owner: Id,
}

impl Record for RecoveryEffective {
    const TYPE: RecordType = RecordType::RecoveryEffective;
    const NAME: &'static str = "recovery-effective";
    const MAX_BYTES: usize = 256;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        if self.effective <= self.started {
            return Err(WireError::UnknownValue);
        }
        w.bytes(&self.box_id);
        w.bytes(&self.recovery_digest);
        w.u64(self.started);
        w.u64(self.effective);
        w.bytes(&self.new_owner);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let e = Self {
            box_id: r.array()?,
            recovery_digest: r.array()?,
            started: r.u64()?,
            effective: r.u64()?,
            new_owner: r.array()?,
        };
        if e.effective <= e.started {
            return Err(WireError::UnknownValue);
        }
        Ok(e)
    }
}
