//! Whether a record's signer chains to a pinned long-term key at the
//! verifier's time. Nothing here reads a clock or holds state: pinned keys,
//! times and the generations already seen are the caller's to supply.

use alloc::vec::Vec;
use core::ops::Deref;

use super::Id;
use super::core::{Class, Core, Kind, Role};
use super::delivery::{Disposition, Permit, Receipt};
use super::envelope::ReaderLock;
use super::frame::{Record, Signed, key_id};
use super::roster::{JudgedRoster, RIGHT_ANSWER, RIGHT_SEND, RIGHT_TASK};
use super::trust::{Challenge, Directory, GenerationStatement, KeyState, WorkingKeyCertificate};
use super::verify::{SignatureError, Verified, judge};

/// Most long-term keys a plan or topology pins.
pub const MAX_PINNED: usize = 4;

/// What the verifier already holds.
#[derive(Debug, Clone, Copy)]
pub struct Trust<'a> {
    /// The long-term public keys the plan pins, one to [`MAX_PINNED`].
    pub pinned: &'a [Id],
    /// The plan's tenant.
    pub tenant: Id,
    /// The plan's authorization domain.
    pub domain: Id,
    /// What the verifier has seen of each authority's generations. A verifier
    /// that keeps none passes an empty slice.
    pub generations: &'a [Generations],
}

/// What a verifier has seen of one authority's generations, which count per
/// host and mailbox. It only rises, and only through a judged certificate or
/// statement; a holder restores it by judging again the records it kept.
#[derive(Debug, Clone, Copy)]
pub struct Generations {
    host: Id,
    mailbox: Id,
    /// The highest retires-up-to seen in a certificate.
    retired_up_to: u32,
    /// The lowest working-key generation still accepted.
    floor: u32,
}

impl Generations {
    /// Take in what a certificate retires, and its own generation.
    pub fn note_certificate(known: &mut Vec<Self>, certificate: &Certificate<'_>) {
        let c = certificate.fields();
        Self::raise(known, c.host, c.mailbox, c.retires_up_to, c.generation);
    }

    /// Take in the current generation a statement names.
    pub fn note_statement(known: &mut Vec<Self>, statement: &Chained<'_, GenerationStatement>) {
        let s = statement.record();
        Self::raise(known, s.host, s.mailbox, 0, s.generation);
    }

    fn raise(known: &mut Vec<Self>, host: Id, mailbox: Id, retired_up_to: u32, floor: u32) {
        match known
            .iter_mut()
            .find(|g| g.host == host && g.mailbox == mailbox)
        {
            Some(g) => {
                g.retired_up_to = g.retired_up_to.max(retired_up_to);
                g.floor = g.floor.max(floor);
            }
            None => known.push(Self {
                host,
                mailbox,
                retired_up_to,
                floor,
            }),
        }
    }
}

/// The verifier's times for one record.
#[derive(Debug, Clone, Copy)]
pub struct Seen {
    pub now: u64,
    /// When the verifier first held this record durably, if it already does.
    pub first_seen: Option<u64>,
}

/// Why a record does not chain to a pinned key. The variants are in the order
/// they are judged: the certificate, then the record under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainError {
    /// No keys, or more than [`MAX_PINNED`].
    PinnedKeys,
    /// A long-term signature by a key that is not pinned.
    UnpinnedSigner,
    CertificateSignature(SignatureError),
    OtherTenant,
    OtherDomain,
    /// A statement for another host than the one expected.
    OtherHost,
    /// A statement for another nonce than the holder chose.
    OtherNonce,
    /// The certificate (or statement) names another mailbox than the one the
    /// record needs.
    OtherMailbox,
    NotYetValid,
    Expired,
    /// First seen after a later certificate retired its generation.
    Retired,
    /// The generation is older than the verifier accepts.
    BelowFloor,
    /// The record names a signer other than the certificate's working key.
    OtherWorkingKey,
    RecordSignature(SignatureError),
    /// The record names another core than the one given.
    OtherCore,
    GenerationMismatch,
    /// A host time later than the certificate's expiry.
    TimeBeyondCertificate,
}

/// A working-key certificate that chains to a pinned key and was in force.
#[derive(Debug, Clone, Copy)]
pub struct Certificate<'a>(Verified<'a, WorkingKeyCertificate>);

impl Certificate<'_> {
    /// The certified fields.
    #[must_use]
    pub fn fields(&self) -> &WorkingKeyCertificate {
        self.0.record()
    }
}

/// An authority record that chains to a pinned key.
#[derive(Debug)]
pub struct Chained<'a, R>(Verified<'a, R>);

// By hand: a derive would ask the record itself to be `Copy`.
impl<R> Clone for Chained<'_, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R> Copy for Chained<'_, R> {}

impl<R> Deref for Chained<'_, R> {
    type Target = Signed<R>;

    fn deref(&self) -> &Signed<R> {
        &self.0
    }
}

fn pinned_signature<'a, R: Record>(
    signed: &'a Signed<R>,
    pinned: &[Id],
) -> Result<Verified<'a, R>, ChainError> {
    if pinned.is_empty() || pinned.len() > MAX_PINNED {
        return Err(ChainError::PinnedKeys);
    }
    let key = pinned
        .iter()
        .find(|k| key_id(*k) == *signed.signer())
        .ok_or(ChainError::UnpinnedSigner)?;
    judge(signed, key).map_err(ChainError::CertificateSignature)
}

/// Judge a certificate for `mailbox`. A repeat of a record already held is
/// judged at its first-seen time, which later retirement does not undo.
///
/// # Errors
/// The first of [`ChainError`]'s certificate rules broken.
pub fn judge_certificate<'a>(
    certificate: &'a Signed<WorkingKeyCertificate>,
    trust: &Trust<'_>,
    mailbox: &Id,
    seen: Seen,
) -> Result<Certificate<'a>, ChainError> {
    let verified = pinned_signature(certificate, trust.pinned)?;
    let c = certificate.record();
    if c.tenant != trust.tenant {
        return Err(ChainError::OtherTenant);
    }
    if c.domain != trust.domain {
        return Err(ChainError::OtherDomain);
    }
    if c.mailbox != *mailbox {
        return Err(ChainError::OtherMailbox);
    }
    let at = seen.first_seen.unwrap_or(seen.now);
    if at < c.not_before {
        return Err(ChainError::NotYetValid);
    }
    if at >= c.expires {
        return Err(ChainError::Expired);
    }
    if seen.first_seen.is_none() {
        let known = || {
            trust
                .generations
                .iter()
                .filter(|g| g.host == c.host && g.mailbox == c.mailbox)
        };
        if known().any(|g| c.generation <= g.retired_up_to) {
            return Err(ChainError::Retired);
        }
        if known().any(|g| c.generation < g.floor) {
            return Err(ChainError::BelowFloor);
        }
    }
    Ok(Certificate(verified))
}

/// Judge the long-term key's own statement of the current generation, made for
/// the `nonce` the holder chose. `host` is the one whose authority serves the
/// mailbox, from the signed plan or topology and never from the statement
/// itself.
///
/// # Errors
/// An unpinned or bad signature, or another tenant, host, mailbox or nonce.
pub fn judge_statement<'a>(
    statement: &'a Signed<GenerationStatement>,
    trust: &Trust<'_>,
    host: &Id,
    mailbox: &Id,
    nonce: &Id,
) -> Result<Chained<'a, GenerationStatement>, ChainError> {
    let verified = pinned_signature(statement, trust.pinned)?;
    if statement.record().tenant != trust.tenant {
        return Err(ChainError::OtherTenant);
    }
    if statement.record().host != *host {
        return Err(ChainError::OtherHost);
    }
    if statement.record().mailbox != *mailbox {
        return Err(ChainError::OtherMailbox);
    }
    if statement.record().nonce != *nonce {
        return Err(ChainError::OtherNonce);
    }
    Ok(Chained(verified))
}

/// A record an authority's working key signs that names its own mailbox.
///
/// A recovery-effective record is not one: nothing signed binds its box to a
/// certificate's mailbox, so it cannot be judged.
///
/// ```compile_fail,E0277
/// use mvm_contract::protocol::mailbox::v3::chain::AuthorityRecord;
/// use mvm_contract::protocol::mailbox::v3::sandbox::RecoveryEffective;
/// fn judged<R: AuthorityRecord>() {}
/// judged::<RecoveryEffective>();
/// ```
pub trait AuthorityRecord: Record {
    /// Judged at the verifier's current time even when already held.
    const CURRENT_ONLY: bool = false;

    /// The mailbox the record names.
    fn mailbox(&self) -> &Id;

    /// A time a guest would raise its floor to.
    fn host_time(&self) -> Option<u64> {
        None
    }
}

impl AuthorityRecord for Challenge {
    fn mailbox(&self) -> &Id {
        &self.mailbox
    }

    fn host_time(&self) -> Option<u64> {
        Some(self.host_time)
    }
}

impl AuthorityRecord for Directory {
    const CURRENT_ONLY: bool = true;

    fn mailbox(&self) -> &Id {
        &self.mailbox
    }
}

/// A record an authority's working key signs about one core.
pub trait DeliveryRecord: Record {
    /// The digest of the core the record is about.
    fn core_digest(&self) -> &Id;

    /// The authority generation the record carries.
    fn generation(&self) -> u32;

    /// A time a guest would raise its floor to.
    fn host_time(&self) -> Option<u64> {
        None
    }
}

impl DeliveryRecord for Receipt {
    fn core_digest(&self) -> &Id {
        &self.core_digest
    }

    fn generation(&self) -> u32 {
        self.authority_generation
    }
}

impl DeliveryRecord for Permit {
    fn core_digest(&self) -> &Id {
        &self.core_digest
    }

    fn generation(&self) -> u32 {
        self.authority_generation
    }

    fn host_time(&self) -> Option<u64> {
        Some(self.issued)
    }
}

impl DeliveryRecord for Disposition {
    fn core_digest(&self) -> &Id {
        &self.core_digest
    }

    fn generation(&self) -> u32 {
        self.authority_generation
    }
}

/// The certificate for `mailbox`, then the record's signature under its key.
fn under_certificate<'a, 'c, R: Record>(
    record: &'a Signed<R>,
    certificate: &'c Signed<WorkingKeyCertificate>,
    trust: &Trust<'_>,
    mailbox: &Id,
    seen: Seen,
) -> Result<(Verified<'a, R>, &'c WorkingKeyCertificate), ChainError> {
    judge_certificate(certificate, trust, mailbox, seen)?;
    let c = certificate.record();
    if *record.signer() != key_id(&c.working_key) {
        return Err(ChainError::OtherWorkingKey);
    }
    let verified = judge(record, &c.working_key).map_err(ChainError::RecordSignature)?;
    Ok((verified, c))
}

fn within(host_time: Option<u64>, c: &WorkingKeyCertificate) -> Result<(), ChainError> {
    if host_time.is_some_and(|t| t > c.expires) {
        return Err(ChainError::TimeBeyondCertificate);
    }
    Ok(())
}

/// Judge a challenge or directory under the certificate presented for it.
/// `mailbox` is the one the verifier expects it from.
///
/// # Errors
/// The first [`ChainError`] rule broken.
pub fn judge_authority<'a, R: AuthorityRecord>(
    record: &'a Signed<R>,
    certificate: &Signed<WorkingKeyCertificate>,
    trust: &Trust<'_>,
    mailbox: &Id,
    seen: Seen,
) -> Result<Chained<'a, R>, ChainError> {
    let seen = Seen {
        first_seen: seen.first_seen.filter(|_| !R::CURRENT_ONLY),
        ..seen
    };
    let (verified, c) = under_certificate(record, certificate, trust, mailbox, seen)?;
    let r = record.record();
    if r.mailbox() != mailbox {
        return Err(ChainError::OtherMailbox);
    }
    within(r.host_time(), c)?;
    Ok(Chained(verified))
}

/// Judge a receipt, permit or disposition against the core it names, which the
/// verifier already has: from its own journal, or for a guest from the delivery
/// bundle. `mailbox` is the one the verifier expects to be the authority, from
/// what it knows and not from `core`, whose destination must be it. A
/// disposition that accompanies a forwarded reply names the call, so `core` is
/// the call and not the reply.
///
/// # Errors
/// The first [`ChainError`] rule broken.
pub fn judge_delivery<'a, R: DeliveryRecord>(
    record: &'a Signed<R>,
    core: &Signed<Core>,
    mailbox: &Id,
    certificate: &Signed<WorkingKeyCertificate>,
    trust: &Trust<'_>,
    seen: Seen,
) -> Result<Chained<'a, R>, ChainError> {
    let (verified, c) = under_certificate(record, certificate, trust, mailbox, seen)?;
    let r = record.record();
    if *r.core_digest() != core.digest() {
        return Err(ChainError::OtherCore);
    }
    let named = core.record();
    if named.destination != *mailbox {
        return Err(ChainError::OtherMailbox);
    }
    if named.tenant != trust.tenant {
        return Err(ChainError::OtherTenant);
    }
    if named.domain != trust.domain {
        return Err(ChainError::OtherDomain);
    }
    if r.generation() != c.generation {
        return Err(ChainError::GenerationMismatch);
    }
    within(r.host_time(), c)?;
    Ok(Chained(verified))
}

/// The newest directory a holder has accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldDirectory {
    /// The certificate generation it was signed under.
    pub generation: u32,
    pub version: u64,
    pub digest: Id,
}

/// Why a directory was refused, in the order judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectoryError {
    Chain(ChainError),
    /// An entry for a role whose keys come from the plan or the roster.
    RoleNotListed,
    /// Older by (generation, version) than the one held.
    NotNewer,
    /// The held generation and version, with other content.
    Conflicting,
}

/// A directory that passed [`judge_directory`], the only kind keys are taken
/// from.
#[derive(Debug, Clone, Copy)]
pub struct CurrentDirectory<'a> {
    directory: Chained<'a, Directory>,
    generation: u32,
    tenant: Id,
    domain: Id,
}

impl CurrentDirectory<'_> {
    /// The directory's fields.
    #[must_use]
    pub fn fields(&self) -> &Directory {
        self.directory.record()
    }

    /// Whether `core` is of the tenant and authorization domain of the
    /// certificate this directory was accepted under.
    pub(super) fn covers(&self, core: &Core) -> bool {
        core.tenant == self.tenant && core.domain == self.domain
    }

    /// What to hold for judging the next one.
    #[must_use]
    pub fn held(&self) -> HeldDirectory {
        HeldDirectory {
            generation: self.generation,
            version: self.fields().version,
            digest: self.directory.digest(),
        }
    }
}

/// Judge a directory at the current time, and against the newest one held.
/// Versions restart under each certificate generation, so the order is
/// (generation, version).
///
/// # Errors
/// The first [`DirectoryError`] rule broken.
pub fn judge_directory<'a>(
    directory: &'a Signed<Directory>,
    certificate: &Signed<WorkingKeyCertificate>,
    trust: &Trust<'_>,
    mailbox: &Id,
    now: u64,
    held: Option<HeldDirectory>,
) -> Result<CurrentDirectory<'a>, DirectoryError> {
    let seen = Seen {
        now,
        first_seen: None,
    };
    let chained = judge_authority(directory, certificate, trust, mailbox, seen)
        .map_err(DirectoryError::Chain)?;
    let listed = |r: Role| matches!(r, Role::Active | Role::Standby);
    if directory.record().entries.iter().any(|e| !listed(e.role)) {
        return Err(DirectoryError::RoleNotListed);
    }
    let current = CurrentDirectory {
        directory: chained,
        generation: certificate.record().generation,
        tenant: certificate.record().tenant,
        domain: certificate.record().domain,
    };
    if let Some(held) = held {
        let new = current.held();
        let order = (new.generation, new.version).cmp(&(held.generation, held.version));
        if order.is_lt() {
            return Err(DirectoryError::NotNewer);
        }
        if order.is_eq() && new.digest != held.digest {
            return Err(DirectoryError::Conflicting);
        }
    }
    Ok(current)
}

/// Where a sender's signing key comes from.
#[derive(Debug, Clone, Copy)]
pub enum SenderKeys<'a> {
    /// The sender's own enrolled keys, from its home authority's directory.
    Enrolled {
        directory: &'a CurrentDirectory<'a>,
        /// The sender's home mailbox, from the signed plan or topology.
        home: Id,
        /// The plan's sandbox supervisor, whose messages no directory entry
        /// verifies. `None` means the deployment names no supervisor.
        supervisor: Option<Id>,
    },
    /// A sandbox device's key, from the roster.
    Device(&'a JudgedRoster<'a>),
    /// The one exception: a sandbox supervisor's supervision messages are
    /// signed by the destination authority's working key.
    Supervisor {
        /// From the signed plan or topology, or the roster; never from
        /// anything the message carries.
        principal: Id,
        certificate: Certificate<'a>,
    },
}

/// Why a core or lock is not signed by the core's sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SenderError {
    /// The supervisor exception for a core that is not its supervision message
    /// to the certificate's mailbox.
    NotSupervision,
    /// The directory is not the sender's home mailbox's.
    OtherHome,
    /// The sandbox supervisor's messages are verified only under the
    /// destination authority's working key.
    SupervisorKeyOnly,
    OtherTenant,
    OtherDomain,
    /// No key of the sender's has the record's signer identifier.
    UnknownKey,
    /// The sender's retiring key, where only its current one may sign.
    RetiringKey,
    Signature(SignatureError),
    /// The device may not send a message of this class and kind.
    NoRight,
}

/// Whether a retiring key may have signed. It may sign locks for messages
/// issued before its rotation and no core.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RetiringSigner {
    #[default]
    Refuse,
    /// The caller knows the message was issued before the rotation.
    IssuedBeforeRotation,
}

fn judge_by_sender<'a, R: Record>(
    signed: &'a Signed<R>,
    core: &Core,
    keys: &SenderKeys<'_>,
    retiring: RetiringSigner,
) -> Result<Verified<'a, R>, SenderError> {
    let key = match keys {
        SenderKeys::Enrolled {
            directory,
            home,
            supervisor,
        } => {
            if directory.fields().mailbox != *home {
                return Err(SenderError::OtherHome);
            }
            if *supervisor == Some(core.sender) {
                return Err(SenderError::SupervisorKeyOnly);
            }
            let mut found = None;
            for e in &directory.fields().entries {
                if e.principal != core.sender || key_id(&e.signing_key) != *signed.signer() {
                    continue;
                }
                found = Some(&e.signing_key);
                // Retiring under any role is retiring, whatever the order.
                if e.key_state == KeyState::Retiring && retiring == RetiringSigner::Refuse {
                    return Err(SenderError::RetiringKey);
                }
            }
            found
        }
        SenderKeys::Device(roster) => {
            if core.sender == roster.fields().sandbox_supervisor {
                return Err(SenderError::SupervisorKeyOnly);
            }
            roster
                .fields()
                .devices
                .iter()
                .find(|d| d.principal == core.sender && key_id(&d.signing_key) == *signed.signer())
                .map(|d| &d.signing_key)
        }
        SenderKeys::Supervisor {
            principal,
            certificate,
        } => {
            let c = certificate.fields();
            if core.class != Class::Supervision
                || core.sender != *principal
                || core.destination != c.mailbox
                || core.tenant != c.tenant
                || core.domain != c.domain
            {
                return Err(SenderError::NotSupervision);
            }
            Some(&c.working_key).filter(|k| key_id(*k) == *signed.signer())
        }
    };
    let verified =
        judge(signed, key.ok_or(SenderError::UnknownKey)?).map_err(SenderError::Signature)?;
    if let SenderKeys::Enrolled { directory, .. } = keys {
        if core.tenant != directory.tenant {
            return Err(SenderError::OtherTenant);
        }
        if core.domain != directory.domain {
            return Err(SenderError::OtherDomain);
        }
    }
    if let SenderKeys::Device(roster) = keys
        && !device_may_send(roster, core)
    {
        return Err(SenderError::NoRight);
    }
    Ok(verified)
}

/// Send covers command calls and casts, task covers task casts, answer covers
/// replies to a question. A device sends nothing else.
fn device_may_send(roster: &JudgedRoster<'_>, core: &Core) -> bool {
    let right = match (core.class, core.kind) {
        (Class::SandboxCommand, Kind::Call | Kind::Cast) => RIGHT_SEND,
        (Class::SandboxTask, Kind::Cast) => RIGHT_TASK,
        (Class::SandboxQuestion, Kind::Reply) => RIGHT_ANSWER,
        _ => return false,
    };
    roster
        .fields()
        .devices
        .iter()
        .any(|d| d.principal == core.sender && d.rights & right != 0)
}

/// Judge a core under its sender's current key. Boot and epoch are the
/// admission step's to compare.
///
/// # Errors
/// [`SenderError`].
pub fn judge_core<'a>(
    core: &'a Signed<Core>,
    keys: &SenderKeys<'_>,
) -> Result<Verified<'a, Core>, SenderError> {
    judge_by_sender(core, core.record(), keys, RetiringSigner::Refuse)
}

/// Judge a lock the sender of `core` signed.
pub(super) fn judge_sender_lock(
    lock: &Signed<ReaderLock>,
    core: &Core,
    keys: &SenderKeys<'_>,
    retiring: RetiringSigner,
) -> Result<(), SenderError> {
    judge_by_sender(lock, core, keys, retiring).map(|_| ())
}
