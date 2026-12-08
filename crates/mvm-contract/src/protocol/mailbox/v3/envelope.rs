//! Per-reader key locks and the envelope that carries a core, its locks and
//! the sealed body.

use crate::crypto::{sha256, sha256_parts};
use alloc::vec::Vec;

use super::Id;
use super::core::{Core, Kind, MAX_PADDED, ReaderSlot, Role};
use super::frame::{Record, RecordType, Signed};
use super::trust::{Directory, KeyState};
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

/// The commitment to the message key that travels with a body: a reader
/// recomputes it from its key and refuses a mismatch before decrypting.
#[must_use]
pub fn key_commitment(key: &[u8; 32], nonce: &[u8; 12]) -> Id {
    // Joined on the stack: the parts helper may copy the key to the heap.
    const LABEL: &[u8] = b"mvm.mailbox.v3.keycommit\0";
    let mut input = [0u8; LABEL.len() + 32 + 12];
    input[..LABEL.len()].copy_from_slice(LABEL);
    input[LABEL.len()..LABEL.len() + 32].copy_from_slice(key);
    input[LABEL.len() + 32..].copy_from_slice(nonce);
    sha256(&input)
}

/// Why a lock that decoded is still refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockError {
    /// The lock names a boot that is not the reader's.
    OtherBoot,
    /// The key identifier is neither the reader's current nor retiring key.
    OtherKey,
    /// The core (or, for a reply, the call's permit) does not name the
    /// principal.
    UnlistedReader,
    /// The principal is named, but not under the lock's role.
    UnlistedRole,
    /// A new lock for the reader's retiring key.
    RetiringKey,
    /// A new lock for a key that neither the directory nor the plan gives
    /// the reader.
    UnlistedKey,
}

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

    /// The context the message key is sealed under; the associated data is
    /// the core digest.
    #[must_use]
    pub fn seal_context(&self) -> Vec<u8> {
        let mut m = b"mvm.mailbox.v3.hpke.lock\0".to_vec();
        m.extend_from_slice(&self.core_digest);
        m.extend_from_slice(&self.principal);
        m.push(self.role.to_wire());
        m.extend_from_slice(&self.key_id);
        m
    }

    /// What a reader checks before opening a lock: its own boot (none for a
    /// keeper or investigator) and one of its own keys.
    ///
    /// # Errors
    /// `OtherBoot`, then `OtherKey`.
    pub fn check_reader(
        &self,
        boot: Option<&Id>,
        current: &Id,
        retiring: Option<&Id>,
    ) -> Result<(), LockError> {
        if self.boot.as_ref() != boot {
            return Err(LockError::OtherBoot);
        }
        if self.key_id != *current && Some(&self.key_id) != retiring {
            return Err(LockError::OtherKey);
        }
        Ok(())
    }

    /// The lock must name a principal and role the core lists, or for a reply
    /// one the call's permit named. A listed active principal may also hold a
    /// standby lock when no standby was enrolled at acceptance.
    ///
    /// # Errors
    /// `UnlistedReader` or `UnlistedRole`.
    pub fn check_listed(
        &self,
        core: &Core,
        permit_callers: &[ReaderSlot],
        no_standby_at_acceptance: bool,
    ) -> Result<(), LockError> {
        let callers = if core.kind == Kind::Reply {
            permit_callers
        } else {
            &[]
        };
        let named = || {
            core.readers
                .iter()
                .chain(callers)
                .filter(|s| s.principal == self.principal)
        };
        if named().next().is_none() {
            return Err(LockError::UnlistedReader);
        }
        let standby_for_active = no_standby_at_acceptance
            && self.role == Role::Standby
            && core
                .readers
                .iter()
                .any(|s| s.principal == self.principal && s.role == Role::Active);
        if !standby_for_active && !named().any(|s| s.role == self.role) {
            return Err(LockError::UnlistedRole);
        }
        Ok(())
    }

    /// A lock added after acceptance, whoever signed it, goes only to the
    /// reader's current directory key, or for a keeper or investigator reader
    /// to the key the plan gives it. `plan_keys` lists those, each as the
    /// reader and its key identifier. The directory's role is the reader's
    /// current one and need not be the role the core named. A lock to a
    /// directory key also names that entry's boot.
    ///
    /// # Errors
    /// `UnlistedKey`, `RetiringKey` or `OtherBoot`.
    pub fn check_new_lock_key(
        &self,
        directory: &Directory,
        plan_keys: &[(ReaderSlot, Id)],
    ) -> Result<(), LockError> {
        if matches!(self.role, Role::Keeper | Role::Investigator) {
            let planned = plan_keys.iter().any(|(s, key)| {
                s.principal == self.principal && s.role == self.role && *key == self.key_id
            });
            return planned.then_some(()).ok_or(LockError::UnlistedKey);
        }
        let mut listed = false;
        let mut retiring = false;
        let mut other_boot = false;
        for e in directory.entries.iter().filter(|e| {
            e.principal == self.principal && sha256(&e.key_agreement_key) == self.key_id
        }) {
            listed = true;
            // A key retiring under any role takes no new lock, whatever the order.
            retiring |= e.key_state == KeyState::Retiring;
            other_boot |= self.boot != Some(e.boot);
        }
        if !listed {
            return Err(LockError::UnlistedKey);
        }
        if retiring {
            return Err(LockError::RetiringKey);
        }
        if other_boot {
            return Err(LockError::OtherBoot);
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
    /// A lock names a principal the core does not list.
    LockForUnlistedReader,
    /// A lock names a listed principal under a role not listed for it.
    LockForUnlistedRole,
    /// A required reader has no lock under its (principal, role).
    MissingReaderLock,
    /// Ciphertext is not the padded size plus the tag.
    CiphertextLength,
    /// The body commitment is not the digest of nonce, ciphertext and key
    /// commitment.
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
    /// See [`key_commitment`].
    pub key_commitment: Id,
}

impl Envelope {
    /// The rules that need the core, the locks and the body together, in
    /// order: ciphertext length, the locks and their core digest, the readers,
    /// then the body commitment. Checks no signature and opens nothing.
    /// `permit_callers` are the readers the call's permit named; they count
    /// only when the core is a reply.
    pub fn check_consistency(
        &self,
        permit_callers: &[ReaderSlot],
        no_standby_at_acceptance: bool,
    ) -> Result<(), EnvelopeError> {
        self.check_with(
            permit_callers,
            no_standby_at_acceptance,
            |_| Ok(()),
            |_| Ok(()),
            || Ok(()),
        )
    }

    /// [`Self::check_consistency`] with acceptance's checks in their places:
    /// `signature` for each lock before its core digest, `key` for each lock
    /// after all are listed, and `readers` once every required reader has one.
    pub(super) fn check_with<E: From<EnvelopeError>>(
        &self,
        permit_callers: &[ReaderSlot],
        no_standby_at_acceptance: bool,
        mut signature: impl FnMut(&Signed<ReaderLock>) -> Result<(), E>,
        mut key: impl FnMut(&ReaderLock) -> Result<(), E>,
        readers: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        let core = self.core.record();
        let want = usize::try_from(core.padded_size)
            .map_err(|_| EnvelopeError::CiphertextLength)?
            + TAG_LEN;
        if self.ciphertext.len() != want {
            return Err(EnvelopeError::CiphertextLength.into());
        }
        if self.locks.len() > MAX_LOCKS {
            return Err(EnvelopeError::TooManyLocks.into());
        }
        let is_part = self.core.record().result_part.is_some_and(|p| p.number > 0);
        if is_part && !self.locks.is_empty() {
            return Err(EnvelopeError::LocksOnAPart.into());
        }
        let digest = self.core.digest();
        for l in &self.locks {
            signature(l)?;
            if l.record().core_digest != digest {
                return Err(EnvelopeError::LockForOtherCore.into());
            }
        }
        strictly_ascending(self.locks.iter().map(|l| l.record().sort_key()))
            .map_err(|_| EnvelopeError::LocksUnordered)?;
        for l in &self.locks {
            l.record()
                .check_listed(core, permit_callers, no_standby_at_acceptance)
                .map_err(|e| match e {
                    LockError::UnlistedRole => EnvelopeError::LockForUnlistedRole,
                    _ => EnvelopeError::LockForUnlistedReader,
                })?;
        }
        for l in &self.locks {
            key(l.record())?;
        }
        let covered = |s: &ReaderSlot| {
            self.locks
                .iter()
                .any(|l| l.record().principal == s.principal && l.record().role == s.role)
        };
        if !is_part && !core.readers.iter().all(covered) {
            return Err(EnvelopeError::MissingReaderLock.into());
        }
        readers()?;
        let commitment: Id = sha256_parts(&[&self.nonce, &self.ciphertext, &self.key_commitment]);
        if commitment != core.body_commitment {
            return Err(EnvelopeError::CommitmentMismatch.into());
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
        w.var32(&self.ciphertext, MAX_PADDED as usize + TAG_LEN)?;
        w.bytes(&self.key_commitment);
        Ok(())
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
            key_commitment: r.array()?,
        })
    }
}
