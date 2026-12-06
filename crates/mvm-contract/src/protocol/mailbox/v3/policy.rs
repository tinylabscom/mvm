//! Authorization records: the capability that grants a sender its rights, the
//! revocation snapshot of an authorization domain, and the manifest of a
//! large result.

use alloc::vec::Vec;

use super::Id;
use super::core::{Priority, printable, valid_padded};
use super::frame::{Record, RecordType};
use super::wire::{Reader, WireError, Writer, strictly_ascending};

/// Operation bits: send 0, receive 1, reply 2, monitor 3, administer 4.
pub const OPERATION_BITS: u16 = 0b1_1111;
/// The operation bit that lets a holder reply.
pub const OPERATION_REPLY: u16 = 1 << 2;
/// Kind bits: call 0, cast 1, reply 2.
pub const KIND_BITS: u8 = 0b111;
/// Class bits: bit n is class n+1, classes 1 to 6.
pub const CLASS_BITS: u16 = 0b11_1111;

const MAX_CONTENT_TYPES: usize = 32;
const MAX_CONTENT_TYPE: usize = 128;
const MAX_REVOKED: usize = 64;
const MAX_PARTS: usize = 256;

/// What a sender may do, signed by its authorization domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub capability_id: Id,
    pub issuer: Id,
    pub subject: Id,
    pub tenant: Id,
    pub domain: Id,
    pub mailbox: Id,
    pub recipient: Id,
    pub operations: u16,
    pub kinds: u8,
    pub classes: u16,
    pub highest_priority: Priority,
    /// One to 32, each at most 128 printable ASCII bytes, strictly ascending
    /// bytewise.
    pub content_types: Vec<Vec<u8>>,
    pub handling_ms: u32,
    /// 1 to 8.
    pub attempts: u8,
    pub may_carry: bool,
    /// A power of two from 1 KiB to 2 MiB.
    pub max_padded_body: u32,
    pub messages_per_minute: u32,
    pub outstanding_calls: u32,
    pub queue_bytes: u64,
    pub min_epoch: u64,
    pub max_epoch: u64,
    pub policy_epoch: u64,
    pub not_before: u64,
    pub expires: u64,
    pub revocation_id: Id,
}

impl Capability {
    fn check(&self) -> Result<(), WireError> {
        if self.operations & !OPERATION_BITS != 0
            || self.kinds & !KIND_BITS != 0
            || self.classes & !CLASS_BITS != 0
        {
            return Err(WireError::ReservedBits);
        }
        if !(1..=8).contains(&self.attempts)
            || self.min_epoch > self.max_epoch
            || self.expires <= self.not_before
            || !valid_padded(self.max_padded_body)
            || !self.content_types.iter().all(|t| printable(t))
        {
            return Err(WireError::UnknownValue);
        }
        strictly_ascending(self.content_types.iter())
    }
}

impl Record for Capability {
    const TYPE: RecordType = RecordType::Capability;
    const NAME: &'static str = "capability";
    const MAX_BYTES: usize = 8192;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        for id in [
            &self.capability_id,
            &self.issuer,
            &self.subject,
            &self.tenant,
            &self.domain,
            &self.mailbox,
            &self.recipient,
        ] {
            w.bytes(id);
        }
        w.u16(self.operations);
        w.u8(self.kinds);
        w.u16(self.classes);
        w.u8(self.highest_priority.to_wire());
        w.list8(&self.content_types, 1, MAX_CONTENT_TYPES, |w, t| {
            w.var16(t, MAX_CONTENT_TYPE)
        })?;
        w.u32(self.handling_ms);
        w.u8(self.attempts);
        w.flag(self.may_carry);
        w.u32(self.max_padded_body);
        w.u32(self.messages_per_minute);
        w.u32(self.outstanding_calls);
        w.u64(self.queue_bytes);
        w.u64(self.min_epoch);
        w.u64(self.max_epoch);
        w.u64(self.policy_epoch);
        w.u64(self.not_before);
        w.u64(self.expires);
        w.bytes(&self.revocation_id);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let c = Self {
            capability_id: r.array()?,
            issuer: r.array()?,
            subject: r.array()?,
            tenant: r.array()?,
            domain: r.array()?,
            mailbox: r.array()?,
            recipient: r.array()?,
            operations: r.u16()?,
            kinds: r.u8()?,
            classes: r.u16()?,
            highest_priority: Priority::from_wire(r.u8()?)?,
            content_types: r.list8(1, MAX_CONTENT_TYPES, |r| {
                Ok(r.var16(MAX_CONTENT_TYPE)?.to_vec())
            })?,
            handling_ms: r.u32()?,
            attempts: r.u8()?,
            may_carry: r.flag()?,
            max_padded_body: r.u32()?,
            messages_per_minute: r.u32()?,
            outstanding_calls: r.u32()?,
            queue_bytes: r.u64()?,
            min_epoch: r.u64()?,
            max_epoch: r.u64()?,
            policy_epoch: r.u64()?,
            not_before: r.u64()?,
            expires: r.u64()?,
            revocation_id: r.array()?,
        };
        c.check()?;
        Ok(c)
    }
}

/// The complete set of revoked identifiers of a domain at a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationSnapshot {
    pub domain: Id,
    pub version: u64,
    pub issued: u64,
    /// After `issued`.
    pub expires: u64,
    /// At most 64, strictly ascending.
    pub revoked: Vec<Id>,
}

impl RevocationSnapshot {
    fn check(&self) -> Result<(), WireError> {
        if self.expires <= self.issued || self.version == 0 {
            return Err(WireError::UnknownValue);
        }
        strictly_ascending(self.revoked.iter())
    }
}

impl Record for RevocationSnapshot {
    const TYPE: RecordType = RecordType::RevocationSnapshot;
    const NAME: &'static str = "revocation-snapshot";
    const MAX_BYTES: usize = 4096;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        w.bytes(&self.domain);
        w.u64(self.version);
        w.u64(self.issued);
        w.u64(self.expires);
        w.list8(&self.revoked, 0, MAX_REVOKED, |w, id| {
            w.bytes(id);
            Ok(())
        })
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let s = Self {
            domain: r.array()?,
            version: r.u64()?,
            issued: r.u64()?,
            expires: r.u64()?,
            revoked: r.list8(0, MAX_REVOKED, |r| r.array())?,
        };
        s.check()?;
        Ok(s)
    }
}

/// Part 0 of a large result: what the parts must add up to. Carried inside a
/// body, so not signed itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub result: Id,
    /// 1 to 256.
    pub part_count: u16,
    /// The sum of the padded sizes of every part, from `(part_count + 1)` times
    /// 1 KiB to that many times 2 MiB. That it equals the sum is checked by the
    /// caller holding the parts.
    pub total_bytes: u64,
    pub whole_digest: Id,
    /// One body commitment per part, in part order.
    pub commitments: Vec<Id>,
}

impl Manifest {
    fn check(&self) -> Result<(), WireError> {
        if usize::from(self.part_count) != self.commitments.len() {
            return Err(WireError::BadCount);
        }
        if !(super::core::min_result_bytes(self.part_count)
            ..=super::core::max_result_bytes(self.part_count))
            .contains(&self.total_bytes)
        {
            return Err(WireError::UnknownValue);
        }
        Ok(())
    }
}

impl Record for Manifest {
    const TYPE: RecordType = RecordType::Manifest;
    const NAME: &'static str = "manifest";
    const MAX_BYTES: usize = 8704;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        w.bytes(&self.result);
        w.u16(self.part_count);
        w.u64(self.total_bytes);
        w.bytes(&self.whole_digest);
        w.list16(&self.commitments, 1, MAX_PARTS, |w, c| {
            w.bytes(c);
            Ok(())
        })
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let m = Self {
            result: r.array()?,
            part_count: r.u16()?,
            total_bytes: r.u64()?,
            whole_digest: r.array()?,
            commitments: r.list16(1, MAX_PARTS, |r| r.array())?,
        };
        m.check()?;
        Ok(m)
    }
}
