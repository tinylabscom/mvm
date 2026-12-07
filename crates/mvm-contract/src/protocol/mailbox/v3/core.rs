//! The signed message core and the body plaintext.

use alloc::vec::Vec;

use super::Id;
use super::frame::{Record, RecordType, Signed};
use super::wire::{Reader, WireError, Writer, strictly_ascending};

wire_enum!(
    /// Whether a message expects a reply.
    Kind(u8) { Call = 1, Cast = 2, Reply = 3 }
);
wire_enum!(
    /// A reader's role.
    Role(u8) { Active = 1, Standby = 2, Keeper = 3, Investigator = 4, Device = 5 }
);
wire_enum!(
    /// What a message is for.
    Class(u8) {
        Application = 1, Supervision = 2, SandboxCommand = 3, SandboxTask = 4,
        SandboxQuestion = 5, ResultPart = 6
    }
);
wire_enum!(
    /// Delivery priority.
    Priority(u8) { Ordinary = 0, Critical = 1, Supervision = 2 }
);

/// The core's flag byte. Bit 0: safe to repeat. Bit 1: may be carried.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoreFlags(u8);

impl CoreFlags {
    /// Bit 0.
    pub const SAFE_TO_REPEAT: u8 = 1;
    /// Bit 1.
    pub const MAY_BE_CARRIED: u8 = 2;

    /// Build from wire bits, refusing reserved ones.
    pub fn from_bits(bits: u8) -> Result<Self, WireError> {
        if bits & !(Self::SAFE_TO_REPEAT | Self::MAY_BE_CARRIED) != 0 {
            return Err(WireError::ReservedBits);
        }
        Ok(Self(bits))
    }

    /// The wire bits.
    #[must_use]
    pub fn bits(self) -> u8 {
        self.0
    }
}

/// A required reader: a principal under a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReaderSlot {
    /// Reader principal.
    pub principal: Id,
    /// Role when named.
    pub role: Role,
}

impl ReaderSlot {
    pub(super) fn write(&self, w: &mut Writer) {
        w.bytes(&self.principal);
        w.u8(self.role.to_wire());
    }

    pub(super) fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            principal: r.array()?,
            role: Role::from_wire(r.u8()?)?,
        })
    }
}

/// Position of a message inside a large result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultPart {
    /// Result identifier.
    pub result: Id,
    /// This part's number: 0 is the manifest, 1 to `count` are data parts.
    pub number: u16,
    /// Number of data parts after the manifest, 1 to 256.
    pub count: u16,
    /// Total bytes of the whole result.
    pub total_bytes: u64,
    /// Core digest of part 0; present exactly for parts after 0.
    pub first: Option<Id>,
}

/// Smallest padded size, 1 KiB.
pub const MIN_PADDED: u32 = 1024;
/// Largest padded size, 2 MiB.
pub const MAX_PADDED: u32 = 2_097_152;
/// Largest body value, 1 MiB.
pub const MAX_VALUE: usize = 1_048_576;
/// Largest ordering scope.
pub const MAX_SCOPE: usize = 64;
/// Most required readers.
pub const MAX_READERS: usize = 18;
const MAX_TEXT: usize = 128;

/// A content type is printable ASCII: bytes 0x20 to 0x7e.
pub(super) fn printable(text: &[u8]) -> bool {
    text.iter().all(|b| (0x20..=0x7e).contains(b))
}

/// The smallest padded size, a power of two from 1 KiB to 2 MiB, that holds
/// `len` bytes of plaintext.
#[must_use]
pub fn padded_size(len: usize) -> Option<u32> {
    let mut size = MIN_PADDED;
    while size <= MAX_PADDED {
        if usize::try_from(size).is_ok_and(|s| s >= len) {
            return Some(size);
        }
        size <<= 1;
    }
    None
}

pub(super) fn valid_padded(size: u32) -> bool {
    (MIN_PADDED..=MAX_PADDED).contains(&size) && size.is_power_of_two()
}

/// The most bytes a result of `count` data parts may total: every part, the
/// manifest included, at the largest padded size.
#[must_use]
pub fn max_result_bytes(count: u16) -> u64 {
    (u64::from(count) + 1) * u64::from(MAX_PADDED)
}

/// The fewest bytes a result of `count` data parts may total: every part, the
/// manifest included, at the smallest padded size.
#[must_use]
pub fn min_result_bytes(count: u16) -> u64 {
    (u64::from(count) + 1) * u64::from(MIN_PADDED)
}

/// Whether `total_bytes` of a result equals the padded sizes of all its cores:
/// part 0 and the `count` parts after it, given in any order. The total is also
/// within the bounds of [`min_result_bytes`] and [`max_result_bytes`]. Needs
/// every part, so the caller that holds them applies it; the manifest's own
/// total is compared the same way.
#[must_use]
pub fn result_total_is_padded_sum(cores: &[&Core]) -> bool {
    let Some(zero) = cores
        .iter()
        .find_map(|c| c.result_part.filter(|p| p.number == 0))
    else {
        return false;
    };
    (min_result_bytes(zero.count)..=max_result_bytes(zero.count)).contains(&zero.total_bytes)
        && cores.len() == usize::from(zero.count) + 1
        && cores.iter().map(|c| u64::from(c.padded_size)).sum::<u64>() == zero.total_bytes
}

/// What the sender signs: everything but the body and the key locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Core {
    pub tenant: Id,
    pub domain: Id,
    pub sender: Id,
    pub sender_boot: Id,
    pub sender_epoch: u64,
    pub destination: Id,
    pub recipient: Id,
    pub message_id: Id,
    pub correlation: Option<Id>,
    pub kind: Kind,
    /// Required for a reply.
    pub in_reply_to: Option<Id>,
    /// Required for a call.
    pub return_mailbox: Option<Id>,
    pub ordering_scope: Vec<u8>,
    pub sequence: u64,
    pub created: u64,
    pub expires: u64,
    pub capability_id: Id,
    pub policy_epoch: u64,
    pub flags: CoreFlags,
    pub operation_id: Option<Id>,
    pub priority: Priority,
    /// Group identifier and membership version.
    pub group: Option<(Id, u64)>,
    pub result_part: Option<ResultPart>,
    pub class: Class,
    /// One to 18, strictly ascending by (principal, role).
    pub readers: Vec<ReaderSlot>,
    pub body_id: Id,
    pub key_fingerprint: Id,
    /// Padded size of the body plaintext.
    pub padded_size: u32,
    pub body_commitment: Id,
}

impl Core {
    fn check(&self) -> Result<(), WireError> {
        if self.flags.bits() & CoreFlags::MAY_BE_CARRIED != 0
            && self.flags.bits() & CoreFlags::SAFE_TO_REPEAT == 0
        {
            return Err(WireError::UnknownValue);
        }
        if self.class == Class::Supervision && self.flags.bits() & CoreFlags::SAFE_TO_REPEAT == 0 {
            return Err(WireError::UnknownValue);
        }
        if self.kind == Kind::Reply && self.in_reply_to.is_none() {
            return Err(WireError::Missing);
        }
        if self.kind == Kind::Call && self.return_mailbox.is_none() {
            return Err(WireError::Missing);
        }
        if let Some(p) = &self.result_part {
            if p.count == 0 || p.count > 256 || p.number > p.count {
                return Err(WireError::BadCount);
            }
            if !(min_result_bytes(p.count)..=max_result_bytes(p.count)).contains(&p.total_bytes) {
                return Err(WireError::UnknownValue);
            }
            match (p.number, p.first) {
                (0, Some(_)) => return Err(WireError::Unexpected),
                (n, None) if n > 0 => return Err(WireError::Missing),
                _ => {}
            }
        }
        if !valid_padded(self.padded_size) {
            return Err(WireError::UnknownValue);
        }
        if self.readers.is_empty() || self.readers.len() > MAX_READERS {
            return Err(WireError::BadCount);
        }
        strictly_ascending(self.readers.iter())
    }
}

fn opt_id(w: &mut Writer, v: Option<&Id>) -> Result<(), WireError> {
    w.option(v, |w, id| {
        w.bytes(id);
        Ok(())
    })
}

impl Record for Core {
    const TYPE: RecordType = RecordType::Core;
    const NAME: &'static str = "core";
    const MAX_BYTES: usize = 4096;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        for id in [&self.tenant, &self.domain, &self.sender, &self.sender_boot] {
            w.bytes(id);
        }
        w.u64(self.sender_epoch);
        w.bytes(&self.destination);
        w.bytes(&self.recipient);
        w.bytes(&self.message_id);
        opt_id(w, self.correlation.as_ref())?;
        w.u8(self.kind.to_wire());
        opt_id(w, self.in_reply_to.as_ref())?;
        opt_id(w, self.return_mailbox.as_ref())?;
        w.var16(&self.ordering_scope, MAX_SCOPE)?;
        w.u64(self.sequence);
        w.u64(self.created);
        w.u64(self.expires);
        w.bytes(&self.capability_id);
        w.u64(self.policy_epoch);
        w.u8(self.flags.bits());
        opt_id(w, self.operation_id.as_ref())?;
        w.u8(self.priority.to_wire());
        w.option(self.group.as_ref(), |w, (id, version)| {
            w.bytes(id);
            w.u64(*version);
            Ok(())
        })?;
        w.option(self.result_part.as_ref(), |w, p| {
            w.bytes(&p.result);
            w.u16(p.number);
            w.u16(p.count);
            w.u64(p.total_bytes);
            opt_id(w, p.first.as_ref())
        })?;
        w.u8(self.class.to_wire());
        w.list8(&self.readers, 1, MAX_READERS, |w, s| {
            s.write(w);
            Ok(())
        })?;
        w.bytes(&self.body_id);
        w.bytes(&self.key_fingerprint);
        w.u32(self.padded_size);
        w.bytes(&self.body_commitment);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let tenant = r.array()?;
        let domain = r.array()?;
        let sender = r.array()?;
        let sender_boot = r.array()?;
        let sender_epoch = r.u64()?;
        let destination = r.array()?;
        let recipient = r.array()?;
        let message_id = r.array()?;
        let correlation = r.option(|r| r.array())?;
        let kind = Kind::from_wire(r.u8()?)?;
        let in_reply_to = r.option(|r| r.array())?;
        let return_mailbox = r.option(|r| r.array())?;
        let ordering_scope = r.var16(MAX_SCOPE)?.to_vec();
        let sequence = r.u64()?;
        let created = r.u64()?;
        let expires = r.u64()?;
        let capability_id = r.array()?;
        let policy_epoch = r.u64()?;
        let flags = CoreFlags::from_bits(r.u8()?)?;
        let operation_id = r.option(|r| r.array())?;
        let priority = Priority::from_wire(r.u8()?)?;
        let group = r.option(|r| Ok((r.array()?, r.u64()?)))?;
        let result_part = r.option(|r| {
            Ok(ResultPart {
                result: r.array()?,
                number: r.u16()?,
                count: r.u16()?,
                total_bytes: r.u64()?,
                first: r.option(|r| r.array())?,
            })
        })?;
        let class = Class::from_wire(r.u8()?)?;
        let readers = r.list8(1, MAX_READERS, ReaderSlot::read)?;
        let core = Self {
            tenant,
            domain,
            sender,
            sender_boot,
            sender_epoch,
            destination,
            recipient,
            message_id,
            correlation,
            kind,
            in_reply_to,
            return_mailbox,
            ordering_scope,
            sequence,
            created,
            expires,
            capability_id,
            policy_epoch,
            flags,
            operation_id,
            priority,
            group,
            result_part,
            class,
            readers,
            body_id: r.array()?,
            key_fingerprint: r.array()?,
            padded_size: r.u32()?,
            body_commitment: r.array()?,
        };
        core.check()?;
        Ok(core)
    }
}

/// Why a result part does not belong with its part 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultPartError {
    /// One of the two cores carries no result part.
    NotAResultPart,
    /// The supposed part 0 is not numbered 0.
    PartZeroIsNotZero,
    /// The part is numbered 0 itself.
    PartNumberIsZero,
    /// The part's part-0 digest is not the digest of the given part 0.
    FirstDigestMismatch,
    /// A field that must equal part 0's differs; the name is the field's.
    Differs(&'static str),
}

impl Core {
    /// Check a later result part against part 0: every core field must equal
    /// part 0's except the message identifier, created time, sequence, the part
    /// number, the part-0 digest and the body fields (body identifier, padded
    /// size, body commitment). The key fingerprint must equal part 0's: a part
    /// is sealed under part 0's message key.
    pub fn check_against_part_zero(&self, part_zero: &Signed<Core>) -> Result<(), ResultPartError> {
        let zero = part_zero.record();
        let (Some(zp), Some(p)) = (zero.result_part, self.result_part) else {
            return Err(ResultPartError::NotAResultPart);
        };
        if zp.number != 0 {
            return Err(ResultPartError::PartZeroIsNotZero);
        }
        if p.number == 0 {
            return Err(ResultPartError::PartNumberIsZero);
        }
        if p.first != Some(part_zero.digest()) {
            return Err(ResultPartError::FirstDigestMismatch);
        }
        macro_rules! same {
            ($($name:ident),+ $(,)?) => {
                $(if self.$name != zero.$name {
                    return Err(ResultPartError::Differs(stringify!($name)));
                })+
            };
        }
        if p.result != zp.result {
            return Err(ResultPartError::Differs("result"));
        }
        if p.count != zp.count {
            return Err(ResultPartError::Differs("count"));
        }
        if p.total_bytes != zp.total_bytes {
            return Err(ResultPartError::Differs("total_bytes"));
        }
        same!(
            tenant,
            domain,
            sender,
            sender_boot,
            sender_epoch,
            destination,
            recipient,
            correlation,
            kind,
            in_reply_to,
            return_mailbox,
            ordering_scope,
            expires,
            capability_id,
            policy_epoch,
            flags,
            operation_id,
            priority,
            group,
            class,
            readers,
            key_fingerprint,
        );
        Ok(())
    }
}

/// The plaintext a body seals, before padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyPlaintext {
    /// At most 128 bytes.
    pub content_type: Vec<u8>,
    pub content_version: u16,
    pub causation: Option<Id>,
    /// At most 128 bytes.
    pub trace: Vec<u8>,
    /// At most 1 MiB.
    pub value: Vec<u8>,
}

impl BodyPlaintext {
    /// Encode and zero-pad to `padded`, which must be the smallest padded size
    /// that holds the plaintext.
    pub fn encode(&self, padded: u32) -> Result<Vec<u8>, WireError> {
        if !printable(&self.content_type) {
            return Err(WireError::UnknownValue);
        }
        let mut w = Writer::new();
        w.var16(&self.content_type, MAX_TEXT)?;
        w.u16(self.content_version);
        opt_id(&mut w, self.causation.as_ref())?;
        w.var16(&self.trace, MAX_TEXT)?;
        w.var32(&self.value, MAX_VALUE)?;
        let mut out = w.into_bytes();
        if padded_size(out.len()) != Some(padded) {
            return Err(WireError::UnknownValue);
        }
        out.resize(usize::try_from(padded).map_err(|_| WireError::TooLong)?, 0);
        Ok(out)
    }

    /// Decode a whole padded plaintext, refusing a non-minimal size and any
    /// non-zero padding.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let len = u32::try_from(bytes.len()).map_err(|_| WireError::TooLong)?;
        if !valid_padded(len) {
            return Err(WireError::UnknownValue);
        }
        let mut r = Reader::new(bytes);
        let body = Self {
            content_type: r.var16(MAX_TEXT)?.to_vec(),
            content_version: r.u16()?,
            causation: r.option(|r| r.array())?,
            trace: r.var16(MAX_TEXT)?.to_vec(),
            value: r.var32(MAX_VALUE)?.to_vec(),
        };
        if !printable(&body.content_type) {
            return Err(WireError::UnknownValue);
        }
        let used = bytes.len() - r.remaining();
        if padded_size(used) != Some(len) {
            return Err(WireError::UnknownValue);
        }
        let padding = r.remaining();
        if r.array_pad_is_zero(padding)? {
            Ok(body)
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}
