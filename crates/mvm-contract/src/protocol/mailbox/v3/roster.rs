//! A sandbox's owner-signed roster, and what its devices sign. A box checks
//! device keys against the roster, never against a directory.

use super::chain::Chained;
use super::is_next_version;
use super::sandbox::{ApprovalAnswer, Roster};
use super::trust::GenerationStatement;
use super::verify::{SignatureError, Verified, judge};
use super::{Id, frame::Signed};

/// Bits of a device's rights.
pub const RIGHT_SEND: u16 = 1 << 0;
pub const RIGHT_TASK: u16 = 1 << 1;
pub const RIGHT_ANSWER: u16 = 1 << 2;
pub const RIGHT_APPROVE: u16 = 1 << 4;

/// What the plan fixes about a roster. Only the authority, which holds the
/// plan, checks it.
#[derive(Debug, Clone, Copy)]
pub struct RosterPlan<'a> {
    pub supervisor: Id,
    /// The pinned long-term keys, in the plan's order.
    pub authority_keys: &'a [Id],
    pub recovery_wait_floor: u64,
}

/// The newest roster a verifier has accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldRoster {
    pub version: u64,
    pub digest: Id,
    /// The owner public key it was accepted under.
    pub owner: Id,
}

/// Who is judging a roster.
#[derive(Debug, Clone, Copy)]
pub enum RosterRole<'a> {
    /// The authority, which keeps the newest roster itself: it starts at
    /// version 1, takes only the next one or the held one again, and holds
    /// either to the current plan.
    Authority(RosterPlan<'a>),
    /// A guest or device. The statement, made for a nonce the holder chose, is
    /// for one that has no roster or missed one.
    Holder(Option<&'a Chained<'a, GenerationStatement>>),
}

/// What the verifier already holds when a roster arrives.
#[derive(Debug, Clone, Copy)]
pub struct RosterTrust<'a> {
    /// The current owner public key. Only the roster already held is judged
    /// under another, the one recorded with it.
    pub owner: Id,
    pub box_id: Id,
    pub held: Option<HeldRoster>,
    pub role: RosterRole<'a>,
}

/// Why a roster was refused, in the order judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RosterError {
    OwnerSignature(SignatureError),
    OtherBox,
    /// The held version, with other content.
    Conflicting,
    /// Not the held roster, one above it, or the one the statement names.
    VersionNotNext,
    OtherSupervisor,
    OtherAuthorityKeys,
    RecoveryWaitBelowFloor,
}

/// A roster that passed [`judge_roster`].
#[derive(Debug, Clone, Copy)]
pub struct JudgedRoster<'a> {
    verified: Verified<'a, Roster>,
    owner: Id,
}

impl JudgedRoster<'_> {
    /// The roster's fields.
    #[must_use]
    pub fn fields(&self) -> &Roster {
        self.verified.record()
    }

    /// What to hold for judging the next one.
    #[must_use]
    pub fn held(&self) -> HeldRoster {
        HeldRoster {
            version: self.fields().version,
            digest: self.verified.digest(),
            owner: self.owner,
        }
    }
}

/// Judge a roster under the current owner key. The one already held, by version
/// and digest, is accepted again under the key it was accepted under. Owner recovery, which changes that key, is not judged here.
///
/// # Errors
/// The first [`RosterError`] rule broken.
pub fn judge_roster<'a>(
    roster: &'a Signed<Roster>,
    trust: &RosterTrust<'_>,
) -> Result<JudgedRoster<'a>, RosterError> {
    let r = roster.record();
    let digest = roster.digest();
    let held_again = trust
        .held
        .filter(|held| held.version == r.version && held.digest == digest);
    let owner = held_again.map_or(trust.owner, |held| held.owner);
    let verified = judge(roster, &owner).map_err(RosterError::OwnerSignature)?;
    if r.box_id != trust.box_id {
        return Err(RosterError::OtherBox);
    }
    let again = held_again.is_some();
    if !again && trust.held.is_some_and(|held| held.version == r.version) {
        return Err(RosterError::Conflicting);
    }
    let next = match trust.held {
        Some(held) => is_next_version(held.version, r.version),
        None => matches!(trust.role, RosterRole::Authority(_)) && r.version == 1,
    };
    let stated = matches!(trust.role, RosterRole::Holder(Some(s))
        if s.record().roster_version == r.version
            && s.record().roster_digest == digest
            && trust.held.is_none_or(|held| r.version > held.version));
    if !again && !next && !stated {
        return Err(RosterError::VersionNotNext);
    }
    if let RosterRole::Authority(plan) = trust.role {
        if r.sandbox_supervisor != plan.supervisor {
            return Err(RosterError::OtherSupervisor);
        }
        if r.host_authority_keys != plan.authority_keys {
            return Err(RosterError::OtherAuthorityKeys);
        }
        if r.recovery_wait < plan.recovery_wait_floor {
            return Err(RosterError::RecoveryWaitBelowFloor);
        }
    }
    Ok(JudgedRoster { verified, owner })
}

/// Why a device's approval answer was refused, in the order judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnswerError {
    UnknownDevice,
    Signature(SignatureError),
    NoApproveRight,
}

/// Judge an approval answer against the roster. That it answers the request
/// the caller made (core digest, operation, request digest, mailbox) is the
/// caller's to compare.
///
/// # Errors
/// The first [`AnswerError`] rule broken.
pub fn judge_approval_answer<'a>(
    answer: &'a Signed<ApprovalAnswer>,
    roster: &JudgedRoster<'_>,
) -> Result<Verified<'a, ApprovalAnswer>, AnswerError> {
    let device = roster
        .fields()
        .devices
        .iter()
        .find(|d| d.principal == answer.record().device)
        .ok_or(AnswerError::UnknownDevice)?;
    let verified = judge(answer, &device.signing_key).map_err(AnswerError::Signature)?;
    if device.rights & RIGHT_APPROVE == 0 {
        return Err(AnswerError::NoApproveRight);
    }
    Ok(verified)
}
