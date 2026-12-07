//! The one way an envelope, or a lock added later, is accepted: every
//! signature and lock rule, in the order the byte contract checks untrusted
//! input. Opens and decrypts nothing.

use core::convert::Infallible;

use super::Id;
pub use super::chain::RetiringSigner;
use super::chain::{CurrentDirectory, SenderError, SenderKeys, judge_core, judge_sender_lock};
use super::core::{Core, Kind, ReaderSlot, Role};
use super::envelope::{Envelope, EnvelopeError, LockError, LockSigner, ReaderLock};
use super::frame::{Signed, key_id};
use super::roster::JudgedRoster;
use super::verify::{SignatureError, judge};

/// What the destination holds when it judges locks.
#[derive(Debug, Clone, Copy)]
pub struct LockRules<'a> {
    pub sender: SenderKeys<'a>,
    /// The plan's keeper signing key, if it has a keeper.
    pub keeper_key: Option<&'a Id>,
    /// The readers the call's permit named; they count only for a reply.
    pub permit_callers: &'a [ReaderSlot],
    pub no_standby_at_acceptance: bool,
    /// The destination mailbox's directory.
    pub readers: &'a CurrentDirectory<'a>,
    /// A sandbox's roster, the only source of device readers' keys.
    pub roster: Option<&'a JudgedRoster<'a>>,
    /// Keeper and investigator readers with the key identifier the plan gives.
    pub plan_keys: &'a [(ReaderSlot, Id)],
}

/// Why an envelope or an added lock was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptError<E> {
    /// The core is not signed by its sender.
    Sender(SenderError),
    /// The caller's own checks refused the core.
    Admission(E),
    /// The reader directory is not the destination's, or is of another tenant
    /// or authorization domain than the core.
    OtherDirectory,
    /// A lock is not signed by the key of the signer it names.
    LockSender(SenderError),
    /// A keeper lock with no keeper, or not signed by it.
    LockKeeper(Option<SignatureError>),
    LockKey(LockError),
    /// The core's readers are not the ones the destination derives.
    ReaderSet,
    Envelope(EnvelopeError),
}

impl<E> From<EnvelopeError> for AcceptError<E> {
    fn from(e: EnvelopeError) -> Self {
        Self::Envelope(e)
    }
}

/// An envelope that passed [`accept_envelope`].
#[derive(Debug, Clone, Copy)]
pub struct Accepted<'a>(&'a Envelope);

impl<'a> Accepted<'a> {
    /// The accepted envelope.
    #[must_use]
    pub fn envelope(&self) -> &'a Envelope {
        self.0
    }
}

fn lock_signature<E>(
    lock: &Signed<ReaderLock>,
    core: &Core,
    rules: &LockRules<'_>,
    retiring: RetiringSigner,
) -> Result<(), AcceptError<E>> {
    match lock.record().signer {
        LockSigner::Sender => {
            judge_sender_lock(lock, core, &rules.sender, retiring).map_err(AcceptError::LockSender)
        }
        LockSigner::Keeper => {
            let key = rules.keeper_key.ok_or(AcceptError::LockKeeper(None))?;
            judge(lock, key)
                .map(|_| ())
                .map_err(|e| AcceptError::LockKeeper(Some(e)))
        }
    }
}

fn lock_key<E>(lock: &ReaderLock, rules: &LockRules<'_>) -> Result<(), AcceptError<E>> {
    if lock.role == Role::Device {
        let listed = rules.roster.is_some_and(|r| {
            r.fields().devices.iter().any(|d| {
                d.principal == lock.principal && key_id(&d.key_agreement_key) == lock.key_id
            })
        });
        return listed
            .then_some(())
            .ok_or(AcceptError::LockKey(LockError::UnlistedKey));
    }
    lock.check_new_lock_key(rules.readers.fields(), rules.plan_keys)
        .map_err(AcceptError::LockKey)
}

fn directory_of<E>(core: &Core, rules: &LockRules<'_>) -> Result<(), AcceptError<E>> {
    if core.destination != rules.readers.fields().mailbox || !rules.readers.covers(core) {
        return Err(AcceptError::OtherDirectory);
    }
    Ok(())
}

/// Accept a submitted envelope. `required_readers` is the set the destination
/// derives from the plan, the standby rule and the investigator list; for a
/// reply the permit's caller readers replace it. `admit`
/// runs the caller's capability, tenant, epoch, time, revocation, quota and
/// evidence checks; it runs only for an authenticated core, and before any
/// lock is looked at.
///
/// This is the destination's rule. It is not the rule by which a caller's
/// authority accepts a reply forwarded to it, which this module does not judge.
///
/// # Errors
/// The first rule broken.
pub fn accept_envelope<'a, E>(
    envelope: &'a Envelope,
    rules: &LockRules<'_>,
    required_readers: &[ReaderSlot],
    admit: impl FnOnce(&Core) -> Result<(), E>,
) -> Result<Accepted<'a>, AcceptError<E>> {
    let core = envelope.core.record();
    judge_core(&envelope.core, &rules.sender).map_err(AcceptError::Sender)?;
    admit(core).map_err(AcceptError::Admission)?;
    directory_of(core, rules)?;
    envelope.check_with(
        rules.permit_callers,
        rules.no_standby_at_acceptance,
        |lock| lock_signature(lock, core, rules, RetiringSigner::Refuse),
        |lock| lock_key(lock, rules),
        || {
            let required_readers = match core.kind {
                Kind::Reply => rules.permit_callers,
                Kind::Call | Kind::Cast => required_readers,
            };
            // The core's readers are unique, so equal length and containment
            // make the two sets equal.
            let same = required_readers.len() == core.readers.len()
                && core.readers.iter().all(|r| required_readers.contains(r));
            same.then_some(()).ok_or(AcceptError::ReaderSet)
        },
    )?;
    Ok(Accepted(envelope))
}

/// Accept a lock added to a message already accepted, whose core is `core`.
/// `retiring` says whether the sender's retiring key may have signed it. A result
/// part takes none. That the message is unfinished and has room for another
/// lock is the delivery authority's to check.
///
/// # Errors
/// The first rule broken.
pub fn accept_added_lock(
    lock: &Signed<ReaderLock>,
    core: &Signed<Core>,
    rules: &LockRules<'_>,
    retiring: RetiringSigner,
) -> Result<(), AcceptError<Infallible>> {
    directory_of(core.record(), rules)?;
    if core.record().result_part.is_some_and(|p| p.number > 0) {
        return Err(EnvelopeError::LocksOnAPart.into());
    }
    lock_signature(lock, core.record(), rules, retiring)?;
    if lock.record().core_digest != core.digest() {
        return Err(EnvelopeError::LockForOtherCore.into());
    }
    lock.record()
        .check_listed(
            core.record(),
            rules.permit_callers,
            rules.no_standby_at_acceptance,
        )
        .map_err(|e| match e {
            LockError::UnlistedRole => EnvelopeError::LockForUnlistedRole,
            _ => EnvelopeError::LockForUnlistedReader,
        })?;
    lock_key(lock.record(), rules)
}
