//! Channel frames: the one wrapper for every exchange between a guest or
//! device and its authority, and between authorities.
//!
//! A frame is a kind (1), a body length (4, at most 2,300,000) and the body.
//! The guest holds no journal, so a delivery bundle carries everything it needs
//! to verify a delivery.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::Id;
use super::any::validate_record;
use super::delivery::{Permit, ReceiveRequest};
use super::envelope::Envelope;
use super::frame::{Record, RecordType, Signed, decode_unsigned, encode_unsigned};
use super::trust::{Challenge, Directory, WorkingKeyCertificate};
use super::wire::{Reader, WireError, Writer};

/// Largest frame body.
pub const MAX_BODY: usize = 2_300_000;
/// Most certificates in a delivery bundle.
pub const MAX_CERTIFICATES: usize = 4;

wire_enum!(
    /// Why an authority refused a request.
    RefusalReason(u16) {
        Malformed = 1, Unauthorized = 2, StaleCounter = 3, Expired = 4, OverALimit = 5,
        Unavailable = 6, SnapshotStale = 7, NotLive = 8, WrongEpoch = 9
    }
);

/// What a guest needs to verify one delivery without a journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub permit: Signed<Permit>,
    pub envelope: Envelope,
    pub sender_directory: Signed<Directory>,
    /// At most four.
    pub certificates: Vec<Signed<WorkingKeyCertificate>>,
}

/// One frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Kind 1.
    ReceiveRequest(Box<Signed<ReceiveRequest>>),
    /// Kind 2: everything a guest needs to verify one delivery.
    DeliveryBundle(Box<Bundle>),
    /// Kind 3: nothing to deliver. Names the request's digest, or, when it
    /// answers a committed-answer pull (kind 14), the operation ID.
    NoMessage { request_digest: Id },
    /// Kind 4.
    PartFetch { permit_digest: Id, part_number: u16 },
    /// Kind 5: a result part's envelope (its core is numbered above 0).
    Part(Box<Envelope>),
    /// Kind 6.
    Refusal {
        request_digest: Id,
        reason: RefusalReason,
    },
    /// Kind 7.
    CertificateRequest { key_id: Id, generation: u32 },
    /// Kind 8.
    Certificate(Box<Signed<WorkingKeyCertificate>>),
    /// Kind 9: 96 bytes, or 160 for a device that appends its signature.
    SessionChallengeRequest {
        mailbox: Id,
        principal: Id,
        boot: Id,
        /// A device's signature by its signing key over
        /// [`session_request_message`].
        device_signature: Option<[u8; 64]>,
    },
    /// Kind 10.
    SessionChallenge(Box<Signed<Challenge>>),
    /// Kind 11: a whole record submitted by a guest, device or host component.
    RecordSubmission { record: Vec<u8> },
    /// Kind 12: a receipt, roster, owner recovery, recovery cancellation,
    /// recovery effective, generation statement or approval answer.
    RecordDelivery { record: Vec<u8> },
    /// Kind 13: a nonce the requester chose; answered by a generation statement.
    StatementRequest { nonce: Id },
    /// Kind 14: pull the committed answer of one approval.
    CommittedAnswerPull { operation_id: Id },
}

/// The message a device signs in a session challenge request.
#[must_use]
pub fn session_request_message(mailbox: &Id, principal: &Id, boot: &Id) -> Vec<u8> {
    let mut m = Vec::with_capacity(b"mvm.mailbox.v3.session\0".len() + 96);
    m.extend_from_slice(b"mvm.mailbox.v3.session\0");
    m.extend_from_slice(mailbox);
    m.extend_from_slice(principal);
    m.extend_from_slice(boot);
    m
}

/// Record types a kind 12 frame may deliver.
fn deliverable(ty: RecordType) -> bool {
    matches!(
        ty,
        RecordType::Receipt
            | RecordType::Roster
            | RecordType::OwnerRecovery
            | RecordType::RecoveryCancellation
            | RecordType::RecoveryEffective
            | RecordType::GenerationStatement
            | RecordType::ApprovalAnswer
    )
}

fn record_bytes(w: &mut Writer, record: &[u8], delivery: bool) -> Result<(), WireError> {
    let ty = validate_record(record)?;
    if delivery && !deliverable(ty) {
        return Err(WireError::UnknownValue);
    }
    w.var32(record, MAX_BODY - 4)
}

fn read_record(r: &mut Reader<'_>, delivery: bool) -> Result<Vec<u8>, WireError> {
    let record = r.var32(MAX_BODY - 4)?;
    let ty = validate_record(record)?;
    if delivery && !deliverable(ty) {
        return Err(WireError::UnknownValue);
    }
    Ok(record.to_vec())
}

fn envelope_bytes(w: &mut Writer, e: &Envelope) -> Result<(), WireError> {
    w.var32(&encode_unsigned(e)?, Envelope::MAX_BYTES)
}

/// A part frame carries the envelope of a result part: a core numbered above 0.
fn check_part(e: &Envelope) -> Result<(), WireError> {
    if e.core.record().result_part.is_some_and(|p| p.number > 0) {
        Ok(())
    } else {
        Err(WireError::UnknownValue)
    }
}

fn read_envelope(r: &mut Reader<'_>) -> Result<Envelope, WireError> {
    decode_unsigned(r.var32(Envelope::MAX_BYTES)?)
}

impl Frame {
    /// The kind byte.
    #[must_use]
    pub fn kind(&self) -> u8 {
        match self {
            Self::ReceiveRequest(_) => 1,
            Self::DeliveryBundle(_) => 2,
            Self::NoMessage { .. } => 3,
            Self::PartFetch { .. } => 4,
            Self::Part(_) => 5,
            Self::Refusal { .. } => 6,
            Self::CertificateRequest { .. } => 7,
            Self::Certificate(_) => 8,
            Self::SessionChallengeRequest { .. } => 9,
            Self::SessionChallenge(_) => 10,
            Self::RecordSubmission { .. } => 11,
            Self::RecordDelivery { .. } => 12,
            Self::StatementRequest { .. } => 13,
            Self::CommittedAnswerPull { .. } => 14,
        }
    }

    fn write_body(&self, w: &mut Writer) -> Result<(), WireError> {
        match self {
            Self::ReceiveRequest(s) => w.bytes(s.bytes()),
            Self::DeliveryBundle(b) => {
                w.var16(b.permit.bytes(), Permit::MAX_BYTES)?;
                envelope_bytes(w, &b.envelope)?;
                w.var16(b.sender_directory.bytes(), Directory::MAX_BYTES)?;
                w.list8(&b.certificates, 0, MAX_CERTIFICATES, |w, c| {
                    w.var16(c.bytes(), WorkingKeyCertificate::MAX_BYTES)
                })?;
            }
            Self::NoMessage { request_digest } => w.bytes(request_digest),
            Self::PartFetch {
                permit_digest,
                part_number,
            } => {
                w.bytes(permit_digest);
                w.u16(*part_number);
            }
            Self::Part(e) => {
                check_part(e)?;
                envelope_bytes(w, e)?;
            }
            Self::Refusal {
                request_digest,
                reason,
            } => {
                w.bytes(request_digest);
                w.u16(reason.to_wire());
            }
            Self::CertificateRequest { key_id, generation } => {
                w.bytes(key_id);
                w.u32(*generation);
            }
            Self::Certificate(c) => w.bytes(c.bytes()),
            Self::SessionChallengeRequest {
                mailbox,
                principal,
                boot,
                device_signature,
            } => {
                w.bytes(mailbox);
                w.bytes(principal);
                w.bytes(boot);
                if let Some(sig) = device_signature {
                    w.bytes(sig);
                }
            }
            Self::SessionChallenge(c) => w.bytes(c.bytes()),
            Self::RecordSubmission { record } => record_bytes(w, record, false)?,
            Self::RecordDelivery { record } => record_bytes(w, record, true)?,
            Self::StatementRequest { nonce } => w.bytes(nonce),
            Self::CommittedAnswerPull { operation_id } => w.bytes(operation_id),
        }
        Ok(())
    }

    /// The frame's bytes.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut body = Writer::new();
        self.write_body(&mut body)?;
        let body = body.into_bytes();
        let mut w = Writer::new();
        w.u8(self.kind());
        w.var32(&body, MAX_BODY)?;
        Ok(w.into_bytes())
    }

    /// Decode a frame. A short input, a length that disagrees with the input,
    /// an unknown kind or bytes left over are all refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut outer = Reader::new(bytes);
        let kind = outer.u8()?;
        let body = outer.var32(MAX_BODY)?;
        outer.finish()?;
        if !(1..=14).contains(&kind) {
            return Err(WireError::UnknownValue);
        }
        // Kinds whose body is one whole record.
        match kind {
            1 => return Ok(Self::ReceiveRequest(Box::new(Signed::decode(body)?))),
            8 => return Ok(Self::Certificate(Box::new(Signed::decode(body)?))),
            10 => return Ok(Self::SessionChallenge(Box::new(Signed::decode(body)?))),
            _ => {}
        }
        let mut r = Reader::new(body);
        let frame = match kind {
            2 => Self::DeliveryBundle(Box::new(Bundle {
                permit: Signed::decode(r.var16(Permit::MAX_BYTES)?)?,
                envelope: read_envelope(&mut r)?,
                sender_directory: Signed::decode(r.var16(Directory::MAX_BYTES)?)?,
                certificates: r.list8(0, MAX_CERTIFICATES, |r| {
                    Signed::decode(r.var16(WorkingKeyCertificate::MAX_BYTES)?)
                })?,
            })),
            3 => Self::NoMessage {
                request_digest: r.array()?,
            },
            4 => Self::PartFetch {
                permit_digest: r.array()?,
                part_number: r.u16()?,
            },
            5 => {
                let e = read_envelope(&mut r)?;
                check_part(&e)?;
                Self::Part(Box::new(e))
            }
            6 => Self::Refusal {
                request_digest: r.array()?,
                reason: RefusalReason::from_wire(r.u16()?)?,
            },
            7 => Self::CertificateRequest {
                key_id: r.array()?,
                generation: r.u32()?,
            },
            9 => {
                let mailbox = r.array()?;
                let principal = r.array()?;
                let boot = r.array()?;
                // Exactly 96 bytes, or 160 with a device's signature.
                let device_signature = match r.remaining() {
                    0 => None,
                    64 => Some(r.array()?),
                    n if n < 64 => return Err(WireError::Truncated),
                    _ => return Err(WireError::TrailingBytes),
                };
                Self::SessionChallengeRequest {
                    mailbox,
                    principal,
                    boot,
                    device_signature,
                }
            }
            11 => Self::RecordSubmission {
                record: read_record(&mut r, false)?,
            },
            12 => Self::RecordDelivery {
                record: read_record(&mut r, true)?,
            },
            13 => Self::StatementRequest { nonce: r.array()? },
            14 => Self::CommittedAnswerPull {
                operation_id: r.array()?,
            },
            _ => return Err(WireError::UnknownValue),
        };
        r.finish()?;
        Ok(frame)
    }
}
