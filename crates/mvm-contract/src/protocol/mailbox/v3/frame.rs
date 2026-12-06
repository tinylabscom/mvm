//! The common prefix, the signature trailer, record digests and the signing
//! transcript shared by every V3 record.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use super::wire::{Reader, WireError, Writer};

/// First four bytes of every record.
pub const MAGIC: [u8; 4] = *b"MVM3";
/// The only record version.
pub const VERSION: u16 = 3;
/// The only suite: Ed25519, hybrid X25519 and ML-KEM-768, AES-256-GCM, SHA-256.
pub const SUITE: u16 = 1;
/// Signature algorithm 1: Ed25519.
pub const SIGNATURE_ALGORITHM: u16 = 1;
/// Prefix length: magic, type, version, suite.
pub const PREFIX_LEN: usize = 9;
/// Signature trailer length: algorithm, signer key identifier, signature.
pub const TRAILER_LEN: usize = 2 + 32 + 64;

const TRANSCRIPT_DOMAIN: &[u8] = b"mvm.mailbox.v3.";

/// Record types, by their wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordType {
    Core = 1,
    ReaderLock = 2,
    Envelope = 3,
    Receipt = 4,
    Permit = 5,
    Acknowledgement = 6,
    Disposition = 7,
    WorkingKeyCertificate = 8,
    Enrollment = 9,
    Roster = 10,
    OwnerRecovery = 11,
    Manifest = 12,
    Challenge = 13,
    Directory = 14,
    Capability = 15,
    RecoveryCancellation = 16,
    ReceiveRequest = 17,
    EnrollmentRequest = 18,
    GenerationStatement = 19,
    RevocationSnapshot = 20,
    RecoveryEffective = 21,
    RotationRequest = 22,
    ApprovalAnswer = 23,
}

impl TryFrom<u8> for RecordType {
    type Error = WireError;
    fn try_from(v: u8) -> Result<Self, WireError> {
        use RecordType::*;
        Ok(match v {
            1 => Core,
            2 => ReaderLock,
            3 => Envelope,
            4 => Receipt,
            5 => Permit,
            6 => Acknowledgement,
            7 => Disposition,
            8 => WorkingKeyCertificate,
            9 => Enrollment,
            10 => Roster,
            11 => OwnerRecovery,
            12 => Manifest,
            13 => Challenge,
            14 => Directory,
            15 => Capability,
            16 => RecoveryCancellation,
            17 => ReceiveRequest,
            18 => EnrollmentRequest,
            19 => GenerationStatement,
            20 => RevocationSnapshot,
            21 => RecoveryEffective,
            22 => RotationRequest,
            23 => ApprovalAnswer,
            _ => return Err(WireError::UnknownValue),
        })
    }
}

/// A record's fields. The prefix and trailer belong to this module.
pub trait Record: Sized {
    /// Wire type.
    const TYPE: RecordType;
    /// Lower-case name with spaces as `-`, used in the signing transcript.
    const NAME: &'static str;
    /// Maximum bytes of the whole record, prefix and trailer included.
    const MAX_BYTES: usize;
    /// Write the fields after the prefix.
    fn write(&self, w: &mut Writer) -> Result<(), WireError>;
    /// Read the fields after the prefix.
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError>;
}

fn write_prefix(w: &mut Writer, ty: RecordType) {
    w.bytes(&MAGIC);
    w.u8(ty as u8);
    w.u16(VERSION);
    w.u16(SUITE);
}

fn read_prefix(r: &mut Reader<'_>, ty: RecordType) -> Result<(), WireError> {
    if r.array::<4>()? != MAGIC {
        return Err(WireError::BadMagic);
    }
    if RecordType::try_from(r.u8()?)? != ty || r.u16()? != VERSION || r.u16()? != SUITE {
        return Err(WireError::UnknownValue);
    }
    Ok(())
}

fn check_max<R: Record>(len: usize, trailer: usize) -> Result<(), WireError> {
    if len + trailer > R::MAX_BYTES {
        Err(WireError::TooLong)
    } else {
        Ok(())
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// SHA-256 of a public key: the key identifier.
#[must_use]
pub fn key_id(public_key: &[u8]) -> [u8; 32] {
    sha256(public_key)
}

/// Prefix and fields, without any signature trailer.
pub fn encode_unsigned<R: Record>(r: &R) -> Result<Vec<u8>, WireError> {
    let mut w = Writer::new();
    write_prefix(&mut w, R::TYPE);
    r.write(&mut w)?;
    let out = w.into_bytes();
    check_max::<R>(out.len(), 0)?;
    Ok(out)
}

/// Decode a record that carries no signature trailer.
pub fn decode_unsigned<R: Record>(bytes: &[u8]) -> Result<R, WireError> {
    check_max::<R>(bytes.len(), 0)?;
    let mut r = Reader::new(bytes);
    read_prefix(&mut r, R::TYPE)?;
    let rec = R::read(&mut r)?;
    r.finish()?;
    Ok(rec)
}

/// A record's identity: SHA-256 of its bytes before the signature algorithm
/// field. A signature change never changes it.
pub fn digest<R: Record>(r: &R) -> Result<[u8; 32], WireError> {
    Ok(sha256(&encode_unsigned(r)?))
}

/// The bytes a signer signs for `r` under key identifier `signer`.
pub fn transcript<R: Record>(r: &R, signer: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    out.extend_from_slice(TRANSCRIPT_DOMAIN);
    out.extend_from_slice(R::NAME.as_bytes());
    out.push(0);
    out.extend_from_slice(&encode_unsigned(r)?);
    out.extend_from_slice(&SIGNATURE_ALGORITHM.to_be_bytes());
    out.extend_from_slice(signer);
    Ok(out)
}

/// A record with its signer and signature, holding the exact bytes it was
/// assembled from or received as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed<R> {
    record: R,
    signer: [u8; 32],
    signature: [u8; 64],
    bytes: Vec<u8>,
}

impl<R: Record> Signed<R> {
    /// Attach a signature made over [`transcript`].
    pub fn assemble(record: R, signer: [u8; 32], signature: [u8; 64]) -> Result<Self, WireError> {
        let mut bytes = encode_unsigned(&record)?;
        check_max::<R>(bytes.len(), TRAILER_LEN)?;
        bytes.extend_from_slice(&SIGNATURE_ALGORITHM.to_be_bytes());
        bytes.extend_from_slice(&signer);
        bytes.extend_from_slice(&signature);
        Ok(Self {
            record,
            signer,
            signature,
            bytes,
        })
    }

    /// Decode received bytes, refusing anything but the one valid form.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        check_max::<R>(bytes.len(), 0)?;
        let mut r = Reader::new(bytes);
        read_prefix(&mut r, R::TYPE)?;
        let record = R::read(&mut r)?;
        if r.u16()? != SIGNATURE_ALGORITHM {
            return Err(WireError::UnknownValue);
        }
        let signer = r.array()?;
        let signature = r.array()?;
        r.finish()?;
        Ok(Self {
            record,
            signer,
            signature,
            bytes: bytes.to_vec(),
        })
    }

    /// The record's fields.
    #[must_use]
    pub fn record(&self) -> &R {
        &self.record
    }

    /// The signer's key identifier.
    #[must_use]
    pub fn signer(&self) -> &[u8; 32] {
        &self.signer
    }

    /// The signature.
    #[must_use]
    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// The exact bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Identity of the record, independent of signer and signature.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.bytes[..self.bytes.len() - TRAILER_LEN])
    }

    /// The message that was signed, built from the stored bytes.
    #[must_use]
    pub fn signed_message(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(TRANSCRIPT_DOMAIN);
        out.extend_from_slice(R::NAME.as_bytes());
        out.push(0);
        out.extend_from_slice(&self.bytes[..self.bytes.len() - 64]);
        out
    }
}
