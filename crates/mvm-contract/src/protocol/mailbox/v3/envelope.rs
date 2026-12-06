//! Per-reader key locks and the envelope that carries a core, its locks and
//! the sealed body.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use super::Id;
use super::core::{Core, MAX_PADDED, ReaderSlot, Role};
use super::frame::{Record, RecordType, Signed};
use super::wire::{Reader, WireError, Writer, strictly_ascending};

wire_enum!(
    /// Key encapsulation algorithm. 1 is the hybrid of X25519 and ML-KEM-768.
    Encapsulation(u16) { Hybrid = 1 }
);
wire_enum!(
    /// Who made a lock.
    LockSigner(u8) { Sender = 1, Keeper = 2 }
);

/// Size of the encapsulated key under suite 1.
pub const ENCAPSULATED_KEY_LEN: usize = 1120;
/// Most locks in an envelope.
pub const MAX_LOCKS: usize = 18;
/// AES-GCM tag size.
pub const TAG_LEN: usize = 16;

/// The message key sealed to one reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderLock {
    pub core_digest: Id,
    pub principal: Id,
    pub role: Role,
    /// Absent exactly for the keeper and investigator roles.
    pub boot: Option<Id>,
    pub key_id: Id,
    pub encapsulation: Encapsulation,
    /// Exactly 1,120 bytes.
    pub encapsulated_key: Vec<u8>,
    pub sealed_key: [u8; 48],
    pub signer: LockSigner,
}

impl ReaderLock {
    fn check(&self) -> Result<(), WireError> {
        let boot_free = matches!(self.role, Role::Keeper | Role::Investigator);
        if boot_free == self.boot.is_some() {
            return Err(if boot_free {
                WireError::Unexpected
            } else {
                WireError::Missing
            });
        }
        if self.encapsulated_key.len() != ENCAPSULATED_KEY_LEN {
            return Err(WireError::UnknownValue);
        }
        Ok(())
    }

    fn sort_key(&self) -> (Id, Role, Id) {
        (self.principal, self.role, self.key_id)
    }
}

impl Record for ReaderLock {
    const TYPE: RecordType = RecordType::ReaderLock;
    const NAME: &'static str = "reader-lock";
    const MAX_BYTES: usize = 1536;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        w.bytes(&self.core_digest);
        w.bytes(&self.principal);
        w.u8(self.role.to_wire());
        w.option(self.boot.as_ref(), |w, b| {
            w.bytes(b);
            Ok(())
        })?;
        w.bytes(&self.key_id);
        w.u16(self.encapsulation.to_wire());
        w.var16(&self.encapsulated_key, ENCAPSULATED_KEY_LEN)?;
        w.bytes(&self.sealed_key);
        w.u8(self.signer.to_wire());
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let lock = Self {
            core_digest: r.array()?,
            principal: r.array()?,
            role: Role::from_wire(r.u8()?)?,
            boot: r.option(|r| r.array())?,
            key_id: r.array()?,
            encapsulation: Encapsulation::from_wire(r.u16()?)?,
            encapsulated_key: r.var16(ENCAPSULATED_KEY_LEN)?.to_vec(),
            sealed_key: r.array()?,
            signer: LockSigner::from_wire(r.u8()?)?,
        };
        lock.check()?;
        Ok(lock)
    }
}

/// Why an envelope that decoded is still not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// A result part (a core numbered above 0) carries locks.
    LocksOnAPart,
    /// A lock names a different core.
    LockForOtherCore,
    /// Locks are not strictly ascending by (principal, role, key identifier).
    LocksUnordered,
    /// More than 18 locks.
    TooManyLocks,
    /// A required reader has no lock under its (principal, role).
    MissingReaderLock,
    /// Ciphertext is not the padded size plus the tag.
    CiphertextLength,
    /// The body commitment is not the digest of nonce and ciphertext.
    CommitmentMismatch,
}

/// A core, its reader locks and the sealed body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub core: Signed<Core>,
    pub locks: Vec<Signed<ReaderLock>>,
    pub nonce: [u8; 12],
    /// Ciphertext with its tag.
    pub ciphertext: Vec<u8>,
}

impl Envelope {
    /// The structural rules that need the core and the locks together. Checks
    /// no signature and opens nothing.
    pub fn check_consistency(&self) -> Result<(), EnvelopeError> {
        if self.locks.len() > MAX_LOCKS {
            return Err(EnvelopeError::TooManyLocks);
        }
        let is_part = self.core.record().result_part.is_some_and(|p| p.number > 0);
        if is_part && !self.locks.is_empty() {
            return Err(EnvelopeError::LocksOnAPart);
        }
        let digest = self.core.digest();
        if self.locks.iter().any(|l| l.record().core_digest != digest) {
            return Err(EnvelopeError::LockForOtherCore);
        }
        strictly_ascending(self.locks.iter().map(|l| l.record().sort_key()))
            .map_err(|_| EnvelopeError::LocksUnordered)?;
        let core = self.core.record();
        let covered = |s: &ReaderSlot| {
            self.locks
                .iter()
                .any(|l| l.record().principal == s.principal && l.record().role == s.role)
        };
        if !is_part && !core.readers.iter().all(covered) {
            return Err(EnvelopeError::MissingReaderLock);
        }
        let want = usize::try_from(core.padded_size)
            .map_err(|_| EnvelopeError::CiphertextLength)?
            + TAG_LEN;
        if self.ciphertext.len() != want {
            return Err(EnvelopeError::CiphertextLength);
        }
        let commitment: Id = Sha256::new()
            .chain_update(self.nonce)
            .chain_update(&self.ciphertext)
            .finalize()
            .into();
        if commitment != core.body_commitment {
            return Err(EnvelopeError::CommitmentMismatch);
        }
        Ok(())
    }
}

impl Record for Envelope {
    const TYPE: RecordType = RecordType::Envelope;
    const NAME: &'static str = "envelope";
    const MAX_BYTES: usize = 2_202_010;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        strictly_ascending(self.locks.iter().map(|l| l.record().sort_key()))?;
        w.var16(self.core.bytes(), Core::MAX_BYTES)?;
        w.list8(&self.locks, 0, MAX_LOCKS, |w, l| {
            w.var16(l.bytes(), ReaderLock::MAX_BYTES)
        })?;
        w.bytes(&self.nonce);
        w.var32(&self.ciphertext, MAX_PADDED as usize + TAG_LEN)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let core = Signed::decode(r.var16(Core::MAX_BYTES)?)?;
        let locks: Vec<Signed<ReaderLock>> = r.list8(0, MAX_LOCKS, |r| {
            Signed::decode(r.var16(ReaderLock::MAX_BYTES)?)
        })?;
        strictly_ascending(locks.iter().map(|l| l.record().sort_key()))?;
        Ok(Self {
            core,
            locks,
            nonce: r.array()?,
            ciphertext: r.var32(MAX_PADDED as usize + TAG_LEN)?.to_vec(),
        })
    }
}
