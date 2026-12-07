//! Records of one delivery: the receive request, the receipt for an accepted
//! message, the permit to receive it, the receiver's acknowledgement and the
//! authority's final disposition.

use alloc::vec::Vec;

use super::Id;
use super::core::{Core, Kind, MAX_READERS, ReaderSlot, Role};
use super::frame::{Record, RecordType};
use super::policy::{Capability, OPERATION_REPLY};
use super::wire::{Reader, WireError, Writer, strictly_ascending};

wire_enum!(
    /// What the authority did with a submitted message.
    ReceiptOutcome(u8) { Accepted = 1, Duplicate = 2 }
);
wire_enum!(
    /// How durable the acceptance is.
    Tier(u8) { Ephemeral = 1, LocalDurable = 2, WitnessedDurable = 3 }
);
wire_enum!(
    /// What the receiver did with a delivery.
    AckOutcome(u8) { Processed = 1, RetryLater = 2, RefusedForGood = 3, StillWorking = 4 }
);
wire_enum!(
    /// How a message ended.
    DispositionKind(u8) {
        Expired = 1, Unavailable = 2, GivenUp = 3, PermissionStopped = 4,
        DeadLettered = 5, Late = 6, Replied = 7, Processed = 8, Answered = 9
    }
);
wire_enum!(
    /// Why an outcome happened.
    ReasonCode(u16) {
        None = 0, Takeover = 1, AttemptsExhausted = 2, Revoked = 3, CapabilityExpired = 4,
        SenderGone = 5, NoKeeper = 6, ClockUnknown = 7, Handler = 8, LockLimit = 9
    }
);

/// A receiver's request for the next message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveRequest {
    pub mailbox: Id,
    pub principal: Id,
    pub boot: Id,
    pub epoch: u64,
    /// At least 1, and above the highest the authority has seen from this
    /// receiver (checked by the authority).
    pub counter: u64,
    pub nonce: Id,
    /// The core of a message already held (an extension) or part 0's core (a
    /// result's part). Absent: ask for the next message.
    pub core_digest: Option<Id>,
    /// A result part's number; only with a core digest.
    pub part_number: Option<u16>,
}

impl ReceiveRequest {
    fn check(&self) -> Result<(), WireError> {
        if self.counter == 0 {
            return Err(WireError::UnknownValue);
        }
        if self.part_number.is_some() && self.core_digest.is_none() {
            return Err(WireError::Unexpected);
        }
        Ok(())
    }
}

impl Record for ReceiveRequest {
    const TYPE: RecordType = RecordType::ReceiveRequest;
    const NAME: &'static str = "receive-request";
    const MAX_BYTES: usize = 512;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        w.bytes(&self.mailbox);
        w.bytes(&self.principal);
        w.bytes(&self.boot);
        w.u64(self.epoch);
        w.u64(self.counter);
        w.bytes(&self.nonce);
        w.option(self.core_digest.as_ref(), |w, d| {
            w.bytes(d);
            Ok(())
        })?;
        w.option(self.part_number.as_ref(), |w, n| {
            w.u16(*n);
            Ok(())
        })
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let q = Self {
            mailbox: r.array()?,
            principal: r.array()?,
            boot: r.array()?,
            epoch: r.u64()?,
            counter: r.u64()?,
            nonce: r.array()?,
            core_digest: r.option(|r| r.array())?,
            part_number: r.option(|r| r.u16())?,
        };
        q.check()?;
        Ok(q)
    }
}

/// The authority's receipt for a submitted core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub core_digest: Id,
    pub outcome: ReceiptOutcome,
    pub tier: Tier,
    pub hosts_holding: u8,
    /// Bit 0 is the most significant bit of the first byte and stands for the
    /// first required reader in core order.
    pub readers_present: [u8; 3],
    pub standby_absent: bool,
    pub observed: u64,
    pub authority_generation: u32,
}

impl Receipt {
    /// Whether no bit past `reader_count` is set.
    #[must_use]
    pub fn readers_present_valid(&self, reader_count: usize) -> bool {
        (reader_count..24).all(|bit| self.readers_present[bit / 8] & (0x80 >> (bit % 8)) == 0)
    }
}

impl Record for Receipt {
    const TYPE: RecordType = RecordType::Receipt;
    const NAME: &'static str = "receipt";
    const MAX_BYTES: usize = 512;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.bytes(&self.core_digest);
        w.u8(self.outcome.to_wire());
        w.u8(self.tier.to_wire());
        w.u8(self.hosts_holding);
        w.bytes(&self.readers_present);
        w.flag(self.standby_absent);
        w.u64(self.observed);
        w.u32(self.authority_generation);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            core_digest: r.array()?,
            outcome: ReceiptOutcome::from_wire(r.u8()?)?,
            tier: Tier::from_wire(r.u8()?)?,
            hosts_holding: r.u8()?,
            readers_present: r.array()?,
            standby_absent: r.flag()?,
            observed: r.u64()?,
            authority_generation: r.u32()?,
        })
    }
}

/// Permission to receive one message, for one boot and epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permit {
    pub receive_request: Id,
    pub core_digest: Id,
    pub receipt_digest: Id,
    pub receiver: Id,
    pub role: Role,
    pub boot: Id,
    pub epoch: u64,
    pub reader_key_id: Id,
    pub sender_enrollment: Id,
    pub directory_version: u64,
    pub capability_id: Id,
    /// 1 to 9; the ninth is the handover permit, and only it has the handover
    /// byte. An extension repeats the attempt number in a second permit.
    pub attempt: u8,
    pub handover: bool,
    pub issued: u64,
    /// After `issued`.
    pub deadline: u64,
    pub one_reply_allowed: bool,
    /// Empty unless a reply is allowed; at most 18, ascending.
    pub caller_readers: Vec<ReaderSlot>,
    pub authority_generation: u32,
}

impl Permit {
    /// Whether `one_reply_allowed` is 1 exactly when `core` is a call whose
    /// capability may reply. A decoder holds neither, so the caller that does
    /// applies this.
    #[must_use]
    pub fn one_reply_allowed_matches(&self, core: &Core, capability: &Capability) -> bool {
        let allowed = core.kind == Kind::Call && capability.operations & OPERATION_REPLY != 0;
        self.one_reply_allowed == allowed
    }

    fn check(&self) -> Result<(), WireError> {
        if !(1..=9).contains(&self.attempt)
            || self.deadline <= self.issued
            || (self.attempt == 9) != self.handover
        {
            return Err(WireError::UnknownValue);
        }
        if !self.one_reply_allowed && !self.caller_readers.is_empty() {
            return Err(WireError::Unexpected);
        }
        strictly_ascending(self.caller_readers.iter())
    }
}

impl Record for Permit {
    const TYPE: RecordType = RecordType::Permit;
    const NAME: &'static str = "permit";
    const MAX_BYTES: usize = 2048;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        w.bytes(&self.receive_request);
        w.bytes(&self.core_digest);
        w.bytes(&self.receipt_digest);
        w.bytes(&self.receiver);
        w.u8(self.role.to_wire());
        w.bytes(&self.boot);
        w.u64(self.epoch);
        w.bytes(&self.reader_key_id);
        w.bytes(&self.sender_enrollment);
        w.u64(self.directory_version);
        w.bytes(&self.capability_id);
        w.u8(self.attempt);
        w.flag(self.handover);
        w.u64(self.issued);
        w.u64(self.deadline);
        w.flag(self.one_reply_allowed);
        w.list8(&self.caller_readers, 0, MAX_READERS, |w, s| {
            s.write(w);
            Ok(())
        })?;
        w.u32(self.authority_generation);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let permit = Self {
            receive_request: r.array()?,
            core_digest: r.array()?,
            receipt_digest: r.array()?,
            receiver: r.array()?,
            role: Role::from_wire(r.u8()?)?,
            boot: r.array()?,
            epoch: r.u64()?,
            reader_key_id: r.array()?,
            sender_enrollment: r.array()?,
            directory_version: r.u64()?,
            capability_id: r.array()?,
            attempt: r.u8()?,
            handover: r.flag()?,
            issued: r.u64()?,
            deadline: r.u64()?,
            one_reply_allowed: r.flag()?,
            caller_readers: r.list8(0, MAX_READERS, ReaderSlot::read)?,
            authority_generation: r.u32()?,
        };
        permit.check()?;
        Ok(permit)
    }
}

/// The receiver's answer to a delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acknowledgement {
    pub permit_digest: Id,
    pub outcome: AckOutcome,
    pub reason: ReasonCode,
}

impl Record for Acknowledgement {
    const TYPE: RecordType = RecordType::Acknowledgement;
    const NAME: &'static str = "acknowledgement";
    const MAX_BYTES: usize = 256;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.bytes(&self.permit_digest);
        w.u8(self.outcome.to_wire());
        w.u16(self.reason.to_wire());
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            permit_digest: r.array()?,
            outcome: AckOutcome::from_wire(r.u8()?)?,
            reason: ReasonCode::from_wire(r.u16()?)?,
        })
    }
}

/// How the authority finished a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disposition {
    pub core_digest: Id,
    pub kind: DispositionKind,
    pub reason: ReasonCode,
    pub epoch: u64,
    pub observed: u64,
    pub authority_generation: u32,
    /// Present exactly for [`DispositionKind::Replied`]; absent for every other
    /// outcome, answered included.
    pub reply_core_digest: Option<Id>,
}

impl Disposition {
    fn check(&self) -> Result<(), WireError> {
        match (
            self.kind == DispositionKind::Replied,
            self.reply_core_digest.is_some(),
        ) {
            (true, false) => Err(WireError::Missing),
            (false, true) => Err(WireError::Unexpected),
            _ => Ok(()),
        }
    }
}

impl Record for Disposition {
    const TYPE: RecordType = RecordType::Disposition;
    const NAME: &'static str = "disposition";
    const MAX_BYTES: usize = 512;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        w.bytes(&self.core_digest);
        w.u8(self.kind.to_wire());
        w.u16(self.reason.to_wire());
        w.u64(self.epoch);
        w.u64(self.observed);
        w.u32(self.authority_generation);
        w.option(self.reply_core_digest.as_ref(), |w, d| {
            w.bytes(d);
            Ok(())
        })
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let d = Self {
            core_digest: r.array()?,
            kind: DispositionKind::from_wire(r.u8()?)?,
            reason: ReasonCode::from_wire(r.u16()?)?,
            epoch: r.u64()?,
            observed: r.u64()?,
            authority_generation: r.u32()?,
            reply_core_digest: r.option(|r| r.array())?,
        };
        d.check()?;
        Ok(d)
    }
}
