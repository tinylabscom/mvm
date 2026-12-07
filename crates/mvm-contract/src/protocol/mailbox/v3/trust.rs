//! Records that establish who holds which keys: the authority's working key
//! certificate and generation statement, the enrollment exchange, and the
//! directory of enrolled keys.

use alloc::vec::Vec;

use super::core::Role;
use super::envelope::{ENCAPSULATED_KEY_LEN, Encapsulation};
use super::frame::{Record, RecordType, key_id};
use super::wire::{Reader, WireError, Writer, strictly_ascending};
use super::{Id, KeyAgreementKey};

const MAX_ATTESTATION: usize = 16_384;
const MAX_SUITES: usize = 8;
/// Most directory entries: two keys, current and retiring, for each of 18 readers.
pub const MAX_DIRECTORY: usize = 36;
/// Most (principal, role) pairs in a directory.
const MAX_PAIRS: usize = 18;

/// The long-term authority key's certificate for a working key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkingKeyCertificate {
    pub host: Id,
    pub tenant: Id,
    pub domain: Id,
    pub mailbox: Id,
    pub generation: u32,
    pub working_key: Id,
    pub not_before: u64,
    /// After `not_before`.
    pub expires: u64,
    /// Below `generation`; 0 in the first certificate.
    pub retires_up_to: u32,
}

impl Record for WorkingKeyCertificate {
    const TYPE: RecordType = RecordType::WorkingKeyCertificate;
    const NAME: &'static str = "working-key-certificate";
    const MAX_BYTES: usize = 512;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        if self.expires <= self.not_before
            || self.generation == 0
            || self.retires_up_to >= self.generation
        {
            return Err(WireError::UnknownValue);
        }
        for id in [&self.host, &self.tenant, &self.domain, &self.mailbox] {
            w.bytes(id);
        }
        w.u32(self.generation);
        w.bytes(&self.working_key);
        w.u64(self.not_before);
        w.u64(self.expires);
        w.u32(self.retires_up_to);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let c = Self {
            host: r.array()?,
            tenant: r.array()?,
            domain: r.array()?,
            mailbox: r.array()?,
            generation: r.u32()?,
            working_key: r.array()?,
            not_before: r.u64()?,
            expires: r.u64()?,
            retires_up_to: r.u32()?,
        };
        if c.expires <= c.not_before || c.generation == 0 || c.retires_up_to >= c.generation {
            return Err(WireError::UnknownValue);
        }
        Ok(c)
    }
}

/// The long-term key's statement of the current working-key generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationStatement {
    pub host: Id,
    pub tenant: Id,
    pub mailbox: Id,
    pub nonce: Id,
    pub generation: u32,
    /// The mailbox's roster version; 0 when it has no roster.
    pub roster_version: u64,
    /// The roster's digest: all zero exactly when `roster_version` is 0.
    pub roster_digest: Id,
    pub host_time: u64,
}

impl GenerationStatement {
    fn check(&self) -> Result<(), WireError> {
        if self.generation == 0 || (self.roster_version == 0) != (self.roster_digest == [0; 32]) {
            return Err(WireError::UnknownValue);
        }
        Ok(())
    }
}

impl Record for GenerationStatement {
    const TYPE: RecordType = RecordType::GenerationStatement;
    const NAME: &'static str = "generation-statement";
    const MAX_BYTES: usize = 512;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        for id in [&self.host, &self.tenant, &self.mailbox, &self.nonce] {
            w.bytes(id);
        }
        w.u32(self.generation);
        w.u64(self.roster_version);
        w.bytes(&self.roster_digest);
        w.u64(self.host_time);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let g = Self {
            host: r.array()?,
            tenant: r.array()?,
            mailbox: r.array()?,
            nonce: r.array()?,
            generation: r.u32()?,
            roster_version: r.u64()?,
            roster_digest: r.array()?,
            host_time: r.u64()?,
        };
        g.check()?;
        Ok(g)
    }
}

/// A guest's request to enrol, bound by the channel it arrives on. Not signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRequest {
    pub mailbox: Id,
    pub principal: Id,
    pub boot: Id,
    pub nonce: Id,
    pub key_agreement_key: KeyAgreementKey,
}

impl Record for EnrollmentRequest {
    const TYPE: RecordType = RecordType::EnrollmentRequest;
    const NAME: &'static str = "enrollment-request";
    const MAX_BYTES: usize = 1536;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.bytes(&self.mailbox);
        w.bytes(&self.principal);
        w.bytes(&self.boot);
        w.bytes(&self.nonce);
        w.bytes(&self.key_agreement_key);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            mailbox: r.array()?,
            principal: r.array()?,
            boot: r.array()?,
            nonce: r.array()?,
            key_agreement_key: r.array()?,
        })
    }
}

/// A guest's request to replace its keys within one boot, signed by the signing
/// key it is currently enrolled with (not a retiring one). It is answered by a
/// challenge for the new keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationRequest {
    pub mailbox: Id,
    pub principal: Id,
    pub boot: Id,
    /// At least 1, and must exceed the last one seen for the boot (checked by
    /// the authority).
    pub counter: u64,
    pub nonce: Id,
    pub new_signing_key: Id,
    pub new_key_agreement_key: KeyAgreementKey,
}

impl Record for RotationRequest {
    const TYPE: RecordType = RecordType::RotationRequest;
    const NAME: &'static str = "rotation-request";
    const MAX_BYTES: usize = 1792;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        if self.counter == 0 {
            return Err(WireError::UnknownValue);
        }
        w.bytes(&self.mailbox);
        w.bytes(&self.principal);
        w.bytes(&self.boot);
        w.u64(self.counter);
        w.bytes(&self.nonce);
        w.bytes(&self.new_signing_key);
        w.bytes(&self.new_key_agreement_key);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let q = Self {
            mailbox: r.array()?,
            principal: r.array()?,
            boot: r.array()?,
            counter: r.u64()?,
            nonce: r.array()?,
            new_signing_key: r.array()?,
            new_key_agreement_key: r.array()?,
        };
        if q.counter == 0 {
            return Err(WireError::UnknownValue);
        }
        Ok(q)
    }
}

/// The authority's challenge: a secret sealed to the guest's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub mailbox: Id,
    pub principal: Id,
    pub boot: Id,
    pub host_time: u64,
    pub encapsulation: Encapsulation,
    /// Exactly 1,120 bytes.
    pub encapsulated_key: Vec<u8>,
    pub sealed_secret: [u8; 48],
}

impl Challenge {
    /// The context the challenge secret is sealed under.
    #[must_use]
    pub fn seal_context(&self) -> Vec<u8> {
        let mut m = b"mvm.mailbox.v3.hpke.challenge\0".to_vec();
        m.extend_from_slice(&self.mailbox);
        m.extend_from_slice(&self.principal);
        m.extend_from_slice(&self.boot);
        m
    }
}

impl Record for Challenge {
    const TYPE: RecordType = RecordType::Challenge;
    const NAME: &'static str = "challenge";
    const MAX_BYTES: usize = 1536;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        if self.encapsulated_key.len() != ENCAPSULATED_KEY_LEN {
            return Err(WireError::UnknownValue);
        }
        w.bytes(&self.mailbox);
        w.bytes(&self.principal);
        w.bytes(&self.boot);
        w.u64(self.host_time);
        w.u16(self.encapsulation.to_wire());
        w.var16(&self.encapsulated_key, ENCAPSULATED_KEY_LEN)?;
        w.bytes(&self.sealed_secret);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let c = Self {
            mailbox: r.array()?,
            principal: r.array()?,
            boot: r.array()?,
            host_time: r.u64()?,
            encapsulation: Encapsulation::from_wire(r.u16()?)?,
            encapsulated_key: r.var16(ENCAPSULATED_KEY_LEN)?.to_vec(),
            sealed_secret: r.array()?,
        };
        if c.encapsulated_key.len() != ENCAPSULATED_KEY_LEN {
            return Err(WireError::UnknownValue);
        }
        Ok(c)
    }
}

/// Hardware evidence bound to an enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub kind: u16,
    /// At most 16,384 bytes.
    pub evidence: Vec<u8>,
}

/// A guest's or device's enrollment, signed by its own key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    pub mailbox: Id,
    pub principal: Id,
    pub plan: Id,
    pub boot: Id,
    pub epoch: u64,
    pub signing_key: Id,
    pub key_agreement_key: KeyAgreementKey,
    pub challenge_digest: Id,
    pub secret_digest: Id,
    pub attestation: Option<Attestation>,
    /// One to eight, ascending. Values this build does not know are kept: the
    /// list advertises, it does not select.
    pub suites: Vec<u16>,
}

impl Enrollment {
    fn check(&self) -> Result<(), WireError> {
        if self.suites.is_empty() || self.suites.len() > MAX_SUITES {
            return Err(WireError::BadCount);
        }
        strictly_ascending(self.suites.iter())
    }
}

impl Record for Enrollment {
    const TYPE: RecordType = RecordType::Enrollment;
    const NAME: &'static str = "enrollment";
    const MAX_BYTES: usize = 20_480;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        w.bytes(&self.mailbox);
        w.bytes(&self.principal);
        w.bytes(&self.plan);
        w.bytes(&self.boot);
        w.u64(self.epoch);
        w.bytes(&self.signing_key);
        w.bytes(&self.key_agreement_key);
        w.bytes(&self.challenge_digest);
        w.bytes(&self.secret_digest);
        w.option(self.attestation.as_ref(), |w, a| {
            w.u16(a.kind);
            w.var16(&a.evidence, MAX_ATTESTATION)
        })?;
        w.list8(&self.suites, 1, MAX_SUITES, |w, s| {
            w.u16(*s);
            Ok(())
        })
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let e = Self {
            mailbox: r.array()?,
            principal: r.array()?,
            plan: r.array()?,
            boot: r.array()?,
            epoch: r.u64()?,
            signing_key: r.array()?,
            key_agreement_key: r.array()?,
            challenge_digest: r.array()?,
            secret_digest: r.array()?,
            attestation: r.option(|r| {
                Ok(Attestation {
                    kind: r.u16()?,
                    evidence: r.var16(MAX_ATTESTATION)?.to_vec(),
                })
            })?,
            suites: r.list8(1, MAX_SUITES, |r| r.u16())?,
        };
        e.check()?;
        Ok(e)
    }
}

wire_enum!(
    /// A directory key's state.
    KeyState(u8) { Current = 1, Retiring = 2 }
);

/// One enrolled key in the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    /// Whether this is the principal's current key or its one retiring key.
    pub key_state: KeyState,
    pub principal: Id,
    pub role: Role,
    pub signing_key: Id,
    pub key_agreement_key: KeyAgreementKey,
    pub enrollment: Id,
    pub boot: Id,
    pub epoch: u64,
}

impl DirectoryEntry {
    fn write(&self, w: &mut Writer) {
        w.bytes(&self.principal);
        w.u8(self.role.to_wire());
        w.bytes(&self.signing_key);
        w.bytes(&self.key_agreement_key);
        w.bytes(&self.enrollment);
        w.bytes(&self.boot);
        w.u64(self.epoch);
        w.u8(self.key_state.to_wire());
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            principal: r.array()?,
            role: Role::from_wire(r.u8()?)?,
            signing_key: r.array()?,
            key_agreement_key: r.array()?,
            enrollment: r.array()?,
            boot: r.array()?,
            epoch: r.u64()?,
            key_state: KeyState::from_wire(r.u8()?)?,
        })
    }
}

/// The enrolled keys of one mailbox at one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    pub mailbox: Id,
    pub version: u64,
    /// One to 36, strictly ascending by (principal, role, reader key
    /// identifier), at most two per (principal, role): its current key and one
    /// retiring key, and at most 18 such pairs. The reader key identifier is the SHA-256 of the
    /// key-agreement key.
    pub entries: Vec<DirectoryEntry>,
}

impl Directory {
    fn check(&self) -> Result<(), WireError> {
        if self.version == 0 {
            return Err(WireError::UnknownValue);
        }
        strictly_ascending(
            self.entries
                .iter()
                .map(|e| (e.principal, e.role, key_id(&e.key_agreement_key))),
        )?;
        let mut run = 0;
        let mut pairs = 1;
        for pair in self.entries.windows(2) {
            if (pair[0].principal, pair[0].role) == (pair[1].principal, pair[1].role) {
                run += 1;
                if run >= 2 {
                    return Err(WireError::BadCount);
                }
                if pair[0].key_state == pair[1].key_state {
                    return Err(WireError::UnknownValue);
                }
            } else {
                run = 0;
                pairs += 1;
            }
        }
        if pairs > MAX_PAIRS {
            return Err(WireError::BadCount);
        }
        Ok(())
    }
}

impl Record for Directory {
    const TYPE: RecordType = RecordType::Directory;
    const NAME: &'static str = "directory";
    const MAX_BYTES: usize = 49_152;

    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        self.check()?;
        w.bytes(&self.mailbox);
        w.u64(self.version);
        w.list8(&self.entries, 1, MAX_DIRECTORY, |w, e| {
            e.write(w);
            Ok(())
        })
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let d = Self {
            mailbox: r.array()?,
            version: r.u64()?,
            entries: r.list8(1, MAX_DIRECTORY, DirectoryEntry::read)?,
        };
        d.check()?;
        Ok(d)
    }
}
