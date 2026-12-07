//! The delivery state machine: one message, one event, the next state and the
//! durable effects in the order they must happen.
//!
//! Production must derive and validate the authoritative epoch from the
//! canonical runtime gate, and order a permit's commit and release against
//! fencing or promotion; matching two cached or caller-provided epochs, as this
//! model does, is not runtime authorization.
//!
//! The machine does no I/O and never reads a clock; every time it needs
//! arrives as an event field. A pair of state and event that the design does
//! not define is refused, never given a default.

use alloc::vec::Vec;

use super::core::Kind;

/// An epoch number. The authority's current epoch is the only one that is
/// handed permits.
pub type Epoch = u8;

/// The most attempts a capability can allow.
pub const MAX_ATTEMPTS: u8 = 8;
/// The attempt number of the handover permit.
pub const HANDOVER_ATTEMPT: u8 = 9;
/// The most a supervision message is attempted, whatever the capability says.
pub const SUPERVISION_CAP: u8 = 3;
/// Permits per device for a message whose readers are devices.
pub const DEVICE_PERMITS: u8 = 2;
/// Devices a message can name.
pub const MAX_DEVICES: usize = 4;
/// Most parts after part 0 the model carries.
pub const MAX_PARTS: u8 = 8;
/// Locks added after acceptance before a further need ends the message.
pub const MAX_ADDED_LOCKS: u8 = 8;
/// Fetches of one part under one permit.
pub const FETCHES_PER_PART: u8 = 3;

/// Who reads the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Readers {
    /// The destination's mailbox service: leased, acknowledged, carried.
    Services,
    /// Devices, asked a question: no lease, answered by a reply.
    DeviceQuestion,
    /// Devices, asked to approve: no lease, finished by an answer.
    DeviceApproval,
}

/// How a message ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    Processed,
    Replied,
    Answered,
    DeadLettered,
    GivenUp,
    Unavailable,
    Expired,
    PermissionStopped,
}

/// Where a message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Accepted, never delivered.
    PendingNever,
    /// Delivered before, now waiting; held by the epoch it was delivered to.
    PendingHeld,
    /// A permit is out.
    Leased,
    /// Processed; waiting for a committed reply or expiry.
    AwaitingReply,
    /// Moved to the promoted copy; no permit yet.
    Carried,
    /// The promoted copy holds the handover permit.
    LeasedCarried,
    Finished(Outcome),
}

/// The one extension a message gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Extension {
    Unused,
    /// A still-working acknowledgement arrived; the next permit extends.
    Offered,
    /// An extension permit was issued.
    Used,
}

/// Whether the new copy holds the lock the message needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lock {
    Held,
    Missing,
}

/// The permit that is out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lease {
    pub epoch: Epoch,
    /// Counts leases issued for the message; an extension keeps its number.
    pub number: u32,
    pub attempt: u8,
    pub deadline: u64,
    /// The number of the extension permit, once one is issued.
    pub extended_as: Option<u32>,
}

/// What the signed core and the capability fix before any delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Terms {
    pub kind: Kind,
    pub supervision: bool,
    pub readers: Readers,
    /// The principal the core is addressed to (service readers).
    pub recipient: u8,
    pub safe_to_repeat: bool,
    /// The core, the capability and the signed plan all allow a carry.
    pub carriable: bool,
    /// A standby is enrolled to take the message over.
    pub standby_enrolled: bool,
    /// The permit allows a reply (calls only).
    pub reply_allowed: bool,
    /// The capability's attempt limit, 1 to 8.
    pub attempt_limit: u8,
    pub doubt_margin: u64,
    pub expiry: u64,
    pub capability_expiry: u64,
    /// A large result: parts 1 to this count follow part 0 (0 for none).
    pub parts: u8,
    /// Messages that share a key get one answer between them.
    pub answer_key: Option<u8>,
    /// For device readers: bit n set means device n is a reader.
    pub reader_mask: u8,
    /// Identifies the signed core, so a repeated acceptance can be told from
    /// a different message that reuses the identifier.
    pub core: u32,
}

impl Terms {
    /// A call that is safe to repeat, may be carried and allows a reply.
    #[must_use]
    pub fn call() -> Self {
        Self {
            kind: Kind::Call,
            supervision: false,
            readers: Readers::Services,
            recipient: 0,
            safe_to_repeat: true,
            carriable: true,
            standby_enrolled: true,
            reply_allowed: true,
            attempt_limit: 3,
            doubt_margin: 1,
            expiry: 100,
            capability_expiry: 100,
            parts: 0,
            answer_key: None,
            reader_mask: 0b11,
            core: 0,
        }
    }
}

/// One message's delivery state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Message {
    pub kind: Kind,
    pub supervision: bool,
    pub readers: Readers,
    pub recipient: u8,
    pub safe_to_repeat: bool,
    pub carriable: bool,
    pub standby_enrolled: bool,
    pub reply_allowed: bool,
    pub attempt_limit: u8,
    pub doubt_margin: u64,
    pub expiry: u64,
    pub state: State,
    /// The epoch the message was last delivered to while unsettled.
    pub held: Option<Epoch>,
    pub attempts: u8,
    pub handover_used: bool,
    pub extension: Extension,
    pub lease: Option<Lease>,
    pub leases_issued: u32,
    pub lock: Lock,
    pub locks_added: u8,
    pub device_permits: [u8; MAX_DEVICES],
    pub parts: u8,
    /// Bit n is set once part n is accepted; part 0 is accepted with the message.
    pub parts_accepted: u16,
    pub answer_key: Option<u8>,
    pub reader_mask: u8,
    pub core: u32,
    /// The epoch of the latest permit; a reply must name it.
    pub answer_epoch: Option<Epoch>,
    /// The boot of the latest permit; a reply must name it too.
    pub answer_boot: Option<u8>,
    /// When each device's latest permit ends.
    pub device_deadlines: [u64; MAX_DEVICES],
    /// The digest of the committed reply.
    pub reply: Option<u8>,
}

impl Message {
    /// A newly accepted message. A reply is never carried.
    ///
    /// # Errors
    /// `BadTerms` for an attempt limit outside 1 to 8, more parts than the
    /// model carries, device readers with no reader, a carry of work that is
    /// not safe to repeat, or a message that outlives its capability.
    pub fn new(t: Terms) -> Result<Self, Refusal> {
        let device_ok = t.readers == Readers::Services
            || (t.reader_mask != 0 && usize::from(t.reader_mask) < (1 << MAX_DEVICES));
        let consistent = (t.safe_to_repeat || !t.carriable) && t.expiry <= t.capability_expiry;
        if !(1..=MAX_ATTEMPTS).contains(&t.attempt_limit)
            || t.parts > MAX_PARTS
            || !device_ok
            || !consistent
        {
            return Err(Refusal::BadTerms);
        }
        Ok(Self {
            kind: t.kind,
            supervision: t.supervision,
            readers: t.readers,
            recipient: t.recipient,
            safe_to_repeat: t.safe_to_repeat,
            carriable: t.carriable && t.kind != Kind::Reply,
            standby_enrolled: t.standby_enrolled,
            reply_allowed: t.reply_allowed && t.kind == Kind::Call,
            attempt_limit: t.attempt_limit,
            doubt_margin: t.doubt_margin,
            expiry: t.expiry,
            state: State::PendingNever,
            held: None,
            attempts: 0,
            handover_used: false,
            extension: Extension::Unused,
            lease: None,
            leases_issued: 0,
            lock: Lock::Held,
            locks_added: 0,
            device_permits: [0; MAX_DEVICES],
            parts: t.parts,
            parts_accepted: 1,
            answer_key: t.answer_key,
            reader_mask: t.reader_mask,
            core: t.core,
            answer_epoch: None,
            answer_boot: None,
            device_deadlines: [0; MAX_DEVICES],
            reply: None,
        })
    }

    /// Whether every part of the unit has been accepted.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.parts_accepted == (1u16 << (u32::from(self.parts) + 1)) - 1
    }

    fn is_finished(&self) -> bool {
        matches!(self.state, State::Finished(_))
    }

    fn supervision_services(&self) -> bool {
        self.supervision && self.readers == Readers::Services
    }

    /// A supervision message is attempted at most three times, whatever the
    /// capability says, unless its readers are devices.
    fn attempt_remains(&self, g: &Guards) -> bool {
        let limit = if g.supervision_cap && self.supervision_services() {
            self.attempt_limit.min(SUPERVISION_CAP)
        } else {
            self.attempt_limit
        };
        !g.attempt_limit || self.attempts < limit
    }

    fn expired_at(&self, now: u64) -> bool {
        now >= self.expiry
    }

    /// Whether a takeover could still carry the message: the carry gates hold,
    /// the handover is unused and a standby is enrolled.
    fn could_be_carried(&self) -> bool {
        self.carriable
            && self.parts == 0
            && !self.handover_used
            && self.standby_enrolled
            && !self.supervision_services()
    }

    /// Held with no attempt left, until a takeover carries it, a new boot
    /// enrolls or it expires.
    pub(crate) fn waits_for_takeover(&self, g: &Guards) -> bool {
        self.state == State::PendingHeld && !self.attempt_remains(g) && self.could_be_carried()
    }
}

/// What the receiving mailbox service reports about a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ack {
    Processed,
    RetryLater,
    Refused,
    StillWorking,
}

/// A request for a permit, as the authority sees it after the request itself
/// has been verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PermitRequest {
    pub epoch: Epoch,
    /// The requesting guest's boot.
    pub boot: u8,
    pub now: u64,
    /// When the permit would end; never after the message's expiry.
    pub deadline: u64,
    pub snapshot_stale: bool,
    /// An earlier sequence is open and its wait has not passed.
    pub sequence_gap_open: bool,
    pub device: Option<u8>,
    /// The roster version a device's request names.
    pub roster: u32,
}

impl PermitRequest {
    /// A plain request: fresh snapshot, no gap, no device.
    #[must_use]
    pub fn at(epoch: Epoch, now: u64, deadline: u64) -> Self {
        Self {
            epoch,
            boot: 0,
            now,
            deadline,
            snapshot_stale: false,
            sequence_gap_open: false,
            device: None,
            roster: 0,
        }
    }
}

/// Everything that can happen to one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event {
    Permit(PermitRequest),
    Acknowledge {
        lease: u32,
        now: u64,
        outcome: Ack,
    },
    /// The lease's deadline passed with no acknowledgement; acts once the
    /// doubt margin has also passed.
    Deadline {
        now: u64,
    },
    Expiry {
        now: u64,
    },
    /// The permission ended; whether the message had also expired is decided
    /// from `now`, not from the caller.
    PermissionStopped {
        now: u64,
    },
    /// The leased guest's boot ended (reboot or restore).
    BootEnd,
    /// The epoch moved to a promoted copy.
    Takeover,
    /// The replier's reply, naming the epoch and boot of the permit it
    /// answers and the digest of the reply core.
    CommittedReply {
        now: u64,
        epoch: Epoch,
        boot: u8,
        digest: u8,
    },
    /// A later part of a large result reached the authority.
    AcceptPart {
        number: u8,
        now: u64,
    },
    /// A device's answer, with the right its roster entry gives it.
    DeviceAnswer {
        device: u8,
        has_right: bool,
        now: u64,
        /// The digest of the answer.
        digest: u8,
    },
    LockMissing {
        sender_gone_without_keeper: bool,
    },
    LockAdded,
    /// A new boot enrolled for the same epoch.
    NewBoot,
}

/// A signed record the authority releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Release {
    pub epoch: Epoch,
    pub attempt: u8,
    pub deadline: u64,
    /// A second permit for the same attempt.
    pub extension: bool,
    pub device: Option<u8>,
}

/// What an audit entry says happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditKind {
    /// The message was accepted.
    Accepted,
    Permit {
        attempt: u8,
        extension: bool,
    },
    DevicePermit,
    Acknowledgement(Ack),
    NoAcknowledgement,
    BootEnd,
    Takeover,
    CommittedReply,
    PartAccepted,
    Expired,
    PermissionStopped,
    LockMissing,
    LockAdded,
    NewBoot,
    /// A reply offered after its call finished: one entry per reply digest.
    LateReply {
        digest: u8,
    },
    /// Written at restart for a journal record that had none.
    Replayed,
}

/// A signed record, other than a permit, the authority releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Record {
    Receipt,
    Disposition(Outcome),
}

/// One durable effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effect {
    Journal,
    Audit(AuditKind),
    Release(Release),
    Record(Record),
}

/// The effects of one transition, in the order they must happen: journal,
/// audit, then any release.
pub type Effects = Vec<Effect>;

/// Why an event was refused. A refusal changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    /// The design defines no transition for this pair.
    NotInTable,
    SnapshotStale,
    SequenceGap,
    WaitingForLock,
    WrongEpoch,
    WrongBoot,
    NoAttemptRemaining,
    HandoverUsed,
    PastExpiry,
    DeviceLimit,
    /// An acknowledgement for another lease, or after the margin.
    StaleAcknowledgement,
    /// The deadline or expiry has not yet come.
    NotDue,
    /// A reply or answer for a message that is live but not waiting for it.
    NotLive,
    /// A reply offered after its call finished.
    LateReply,
    /// The terms are outside what the model carries.
    BadTerms,
    /// The device is not one of the message's readers.
    NotAReader,
    /// The lock was already missing.
    AlreadyMissing,
    /// The message is finished: there is nothing to deliver.
    NoMessage,
    /// The epoch cannot move any further.
    EpochOverflow,
    /// The identifier is already used by a different core.
    DuplicateId,
    ReplyNotAllowed,
    /// The first request after a restart did not carry a fresh nonce.
    NoChallenge,
    /// The counter does not exceed the highest seen.
    StaleCounter,
    /// The epoch's promoted copy has not been told yet.
    NotPromoted,
    /// A large result is not complete: nothing is delivered yet.
    PartsMissing,
    /// A part number out of range, or already accepted.
    BadPart,
    /// The answering device holds no permit for the message.
    NoPermit,
    /// The answering device lacks the right in the current roster.
    NoRight,
    /// Another message with the same key is live or already answered.
    AnswerKeyInUse,
    /// A part was fetched three times under this permit.
    FetchLimit,
    /// The permit's deadline has passed.
    LeaseLapsed,
    /// The requesting boot has ended.
    BootEnded,
    /// The requester is not one a permit for this message may go to.
    Unauthorized,
    /// A device's request names another roster version.
    StaleRoster,
    /// The reader already holds that lock.
    AlreadyHeld,
}

mod faults {
    /// Switches that let the explorer remove one rule at a time and show that a
    /// property then fails. Production code uses [`Guards::ALL`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Guards {
        pub finished_blocks_permits: bool,
        pub takeover_ends_lease: bool,
        pub one_handover: bool,
        pub attempt_limit: bool,
        pub one_extension: bool,
        pub stale_snapshot: bool,
        pub current_lease_only: bool,
        pub carry_needs_gate: bool,
        pub device_limit: bool,
        /// Journal before audit before release.
        pub write_ahead: bool,
        /// A permit's audit entry is written at all.
        pub audit_permits: bool,
        pub ordering_gap: bool,
        pub lock_needed: bool,
        /// Restart writes the audit entry a journal record lacks before anything.
        pub recovery_completes_audit: bool,
        /// Restart finishes the takeover transitions the epoch record implies.
        pub recovery_completes_takeover: bool,
        /// The first request after a restart must carry a fresh nonce.
        pub fresh_nonce_after_restart: bool,
        /// A request's counter must exceed the highest seen.
        pub counter_monotonic: bool,
        /// Permits go only to the promoted copy of the current epoch.
        pub promoted_only: bool,
        /// Nothing is leased until every part is accepted.
        pub parts_complete: bool,
        /// A device answers only a message it holds a permit for.
        pub answer_needs_permit: bool,
        /// A device answers only with the right.
        pub answer_needs_right: bool,
        /// A reply names the epoch of the permit it answers.
        pub reply_epoch: bool,
        pub reply_boot: bool,
        /// One answer per key across messages.
        pub one_answer_per_key: bool,
        /// A part is fetched only under a live lease.
        pub fetch_needs_lease: bool,
        /// At most three fetches per permit and part.
        pub fetch_limit: bool,
        /// No extension once the lease has lapsed.
        pub lapsed_lease: bool,
        /// An extension goes to the boot that holds the lease.
        pub extension_boot: bool,
        /// No fetch at or after the deadline or an expiry.
        pub fetch_live: bool,
        /// Once the epoch moved, older permits are dead.
        pub old_permit_dead: bool,
        /// A reply to a finished call is late whatever epoch it names.
        pub finished_before_epoch: bool,
        /// A retry of the committed reply gets its disposition.
        pub reply_retry: bool,
        /// No acknowledgement at or after an expiry.
        pub ack_before_expiry: bool,
        /// An exact repeat matches the whole request.
        pub repeat_whole_request: bool,
        /// A repeat returns a permit only while it is current.
        pub repeat_current_only: bool,
        /// A counter is used up even when refused.
        pub counter_used_when_refused: bool,
        /// An ended boot draws nothing.
        pub ended_boot_refused: bool,
        /// Restart finishes recorded boot ends.
        pub recovery_completes_boot_end: bool,
        /// Restart restores the counter a journal record consumed.
        pub recovery_keeps_counter: bool,
        /// A restart does not repeat challenges.
        pub challenge_never_repeats: bool,
        /// A unit sent as result parts is never carried.
        pub parts_never_carried: bool,
        /// A promotion names the epoch it confirms.
        pub promote_names_epoch: bool,
        /// No permit at, or running past, an expiry.
        pub permit_before_expiry: bool,
        /// In doubt, only safe work is redelivered.
        pub repeat_needs_safe: bool,
        /// A deadline waits out the doubt margin.
        pub deadline_waits_margin: bool,
        /// A carried message is never delivered again.
        pub carried_once: bool,
        /// Expiry only once the time is reached.
        pub expiry_when_due: bool,
        /// Supervision is attempted at most three times.
        pub supervision_cap: bool,
        /// A held message goes only to the epoch holding it.
        pub held_epoch: bool,
        /// A reply only where the permit allows one.
        pub reply_allowed: bool,
        /// A permit goes only to the message's recipient or a listed device.
        pub recipient_only: bool,
        /// Once a boot end is recorded, that boot's permits are dead.
        pub ended_permit_dead: bool,
        /// Until its takeover applies, only expiry and a permission stop act.
        pub window_blocks_transitions: bool,
        /// Takeover and boot-end records apply in the order written.
        pub records_apply_in_order: bool,
        /// A message a takeover could carry waits rather than give up.
        pub hold_for_takeover: bool,
        /// A new boot in the same epoch gives up a waiting message.
        pub new_boot_gives_up_waiting: bool,
        /// Still working after a used extension is the second time.
        pub used_extension_is_second: bool,
        /// A repeat releases nothing at or after expiry.
        pub repeat_unexpired: bool,
    }

    impl Guards {
        /// Every rule in force.
        pub const ALL: Self = Self {
            finished_blocks_permits: true,
            takeover_ends_lease: true,
            one_handover: true,
            attempt_limit: true,
            one_extension: true,
            stale_snapshot: true,
            current_lease_only: true,
            carry_needs_gate: true,
            device_limit: true,
            write_ahead: true,
            audit_permits: true,
            ordering_gap: true,
            lock_needed: true,
            recovery_completes_audit: true,
            recovery_completes_takeover: true,
            fresh_nonce_after_restart: true,
            counter_monotonic: true,
            promoted_only: true,
            parts_complete: true,
            answer_needs_permit: true,
            answer_needs_right: true,
            reply_epoch: true,
            reply_boot: true,
            one_answer_per_key: true,
            fetch_needs_lease: true,
            fetch_limit: true,
            lapsed_lease: true,
            extension_boot: true,
            fetch_live: true,
            old_permit_dead: true,
            finished_before_epoch: true,
            reply_retry: true,
            ack_before_expiry: true,
            repeat_whole_request: true,
            repeat_current_only: true,
            counter_used_when_refused: true,
            ended_boot_refused: true,
            recovery_completes_boot_end: true,
            recovery_keeps_counter: true,
            challenge_never_repeats: true,
            parts_never_carried: true,
            promote_names_epoch: true,
            permit_before_expiry: true,
            repeat_needs_safe: true,
            deadline_waits_margin: true,
            carried_once: true,
            expiry_when_due: true,
            supervision_cap: true,
            held_epoch: true,
            reply_allowed: true,
            recipient_only: true,
            ended_permit_dead: true,
            window_blocks_transitions: true,
            records_apply_in_order: true,
            hold_for_takeover: true,
            new_boot_gives_up_waiting: true,
            used_extension_is_second: true,
            repeat_unexpired: true,
        };
    }
}

/// The rules in force. The type exists to inject faults in tests, so it can
/// be named outside this crate only when the `test-support` feature is on.
#[cfg(feature = "test-support")]
pub use faults::Guards;
#[cfg(not(feature = "test-support"))]
pub(crate) use faults::Guards;

type Step = Result<(Message, Effects), Refusal>;

/// Apply an event to a message.
pub fn step(m: &Message, e: &Event) -> Step {
    step_with(&Guards::ALL, m, e)
}

/// [`step`] with chosen rules in force.
pub(crate) fn step_with(g: &Guards, m: &Message, e: &Event) -> Step {
    if m.is_finished() {
        return finished(g, m, e);
    }
    match *e {
        Event::Permit(p) => permit(g, m, &p),
        Event::Acknowledge {
            lease,
            now,
            outcome,
        } => acknowledge(g, m, lease, now, outcome),
        Event::Deadline { now } => deadline(g, m, now),
        Event::Expiry { now } => {
            if g.expiry_when_due && now < m.expiry {
                return Err(Refusal::NotDue);
            }
            end(g, m, Outcome::Expired, AuditKind::Expired)
        }
        Event::PermissionStopped { now } => {
            if now >= m.expiry {
                end(g, m, Outcome::Expired, AuditKind::Expired)
            } else {
                end(
                    g,
                    m,
                    Outcome::PermissionStopped,
                    AuditKind::PermissionStopped,
                )
            }
        }
        Event::BootEnd => boot_end(g, m),
        Event::Takeover => takeover(g, m),
        Event::CommittedReply {
            now,
            epoch,
            boot,
            digest,
        } => committed_reply(g, m, now, epoch, boot, digest),
        Event::AcceptPart { number, now } => accept_part(g, m, number, now),
        Event::DeviceAnswer {
            device,
            has_right,
            now,
            digest,
        } => device_answer(g, m, device, has_right, now, digest),
        Event::NewBoot if m.waits_for_takeover(g) => {
            end(g, m, Outcome::GivenUp, AuditKind::NewBoot)
        }
        Event::NewBoot => Ok((*m, Vec::new())),
        Event::LockMissing {
            sender_gone_without_keeper,
        } => lock_missing(g, m, sender_gone_without_keeper),
        Event::LockAdded => match m.state {
            State::PendingNever | State::PendingHeld | State::Carried => {
                if m.lock == Lock::Held {
                    return Err(Refusal::AlreadyHeld);
                }
                let mut n = *m;
                n.lock = Lock::Held;
                n.locks_added = n.locks_added.saturating_add(1);
                changed(g, n, AuditKind::LockAdded, None)
            }
            _ => Err(Refusal::NotInTable),
        },
    }
}

/// The result of a transition that changes state: journal, audit, release.
fn changed(g: &Guards, n: Message, audit: AuditKind, release: Option<Effect>) -> Step {
    let mut fx = Vec::new();
    let audited = !matches!(audit, AuditKind::Permit { .. }) || g.audit_permits;
    match release {
        Some(r) if !g.write_ahead => {
            fx.push(r);
            fx.push(Effect::Journal);
            if audited {
                fx.push(Effect::Audit(audit));
            }
        }
        _ => {
            fx.push(Effect::Journal);
            if audited {
                fx.push(Effect::Audit(audit));
            }
            fx.extend(release);
        }
    }
    Ok((n, fx))
}

/// A lease ends: an unclaimed offer ends with it and uses nothing.
fn lease_over(n: &mut Message) {
    n.lease = None;
    if n.extension == Extension::Offered {
        n.extension = Extension::Unused;
    }
}

fn end(g: &Guards, m: &Message, outcome: Outcome, audit: AuditKind) -> Step {
    let mut n = *m;
    n.state = State::Finished(outcome);
    lease_over(&mut n);
    let disposition = Effect::Record(Record::Disposition(outcome));
    changed(g, n, audit, Some(disposition))
}

fn finished(g: &Guards, m: &Message, e: &Event) -> Step {
    match e {
        Event::Permit(p) if !g.finished_blocks_permits => {
            let mut n = *m;
            n.state = State::PendingNever;
            permit(g, &n, p)
        }
        Event::CommittedReply { digest, .. } if g.reply_retry && m.reply == Some(*digest) => {
            let same = Effect::Record(Record::Disposition(Outcome::Replied));
            Ok((*m, alloc::vec![same]))
        }
        Event::CommittedReply { .. } => Err(Refusal::LateReply),
        // A device's answer to a question is its reply.
        Event::DeviceAnswer { digest, .. } if m.readers == Readers::DeviceQuestion => {
            if g.reply_retry && m.reply == Some(*digest) {
                let same = Effect::Record(Record::Disposition(Outcome::Replied));
                Ok((*m, alloc::vec![same]))
            } else {
                Err(Refusal::LateReply)
            }
        }
        Event::DeviceAnswer { .. } => Err(Refusal::NotLive),
        Event::Acknowledge { .. } => Err(Refusal::StaleAcknowledgement),
        _ => Ok((*m, Vec::new())),
    }
}

fn permit(g: &Guards, m: &Message, p: &PermitRequest) -> Step {
    if g.stale_snapshot && p.snapshot_stale {
        return Err(Refusal::SnapshotStale);
    }
    let past = m.expired_at(p.now) || p.deadline > m.expiry;
    if p.deadline <= p.now || (g.permit_before_expiry && past) {
        return Err(Refusal::PastExpiry);
    }
    if g.parts_complete && !m.complete() {
        return Err(Refusal::PartsMissing);
    }
    let waiting = matches!(
        m.state,
        State::PendingNever | State::PendingHeld | State::Carried
    );
    if g.lock_needed && waiting && m.lock == Lock::Missing {
        return Err(Refusal::WaitingForLock);
    }
    if m.readers != Readers::Services {
        return device_permit(g, m, p);
    }
    if p.device.is_some() {
        return Err(Refusal::NotInTable);
    }
    match m.state {
        State::PendingNever => {
            // Only a first delivery waits for an earlier sequence.
            if g.ordering_gap && p.sequence_gap_open && m.leases_issued == 0 {
                return Err(Refusal::SequenceGap);
            }
            lease(g, m, p, false)
        }
        State::PendingHeld => {
            if g.held_epoch && m.held != Some(p.epoch) {
                return Err(Refusal::WrongEpoch);
            }
            lease(g, m, p, false)
        }
        State::Carried => {
            if g.one_handover && m.handover_used {
                return Err(Refusal::HandoverUsed);
            }
            lease(g, m, p, true)
        }
        State::Leased | State::LeasedCarried => extend(g, m, p),
        State::AwaitingReply | State::Finished(_) => Err(Refusal::NotInTable),
    }
}

fn lease(g: &Guards, m: &Message, p: &PermitRequest, handover: bool) -> Step {
    let mut n = *m;
    if handover {
        n.handover_used = true;
        n.state = State::LeasedCarried;
    } else {
        if !m.attempt_remains(g) {
            return Err(Refusal::NoAttemptRemaining);
        }
        n.attempts += 1;
        n.state = State::Leased;
    }
    let attempt = if handover {
        HANDOVER_ATTEMPT
    } else {
        n.attempts
    };
    n.leases_issued += 1;
    n.held = Some(p.epoch);
    n.answer_epoch = Some(p.epoch);
    n.answer_boot = Some(p.boot);
    n.lease = Some(Lease {
        epoch: p.epoch,
        number: n.leases_issued,
        attempt,
        deadline: p.deadline,
        extended_as: None,
    });
    changed(
        g,
        n,
        AuditKind::Permit {
            attempt,
            extension: false,
        },
        Some(Effect::Release(Release {
            epoch: p.epoch,
            attempt,
            deadline: p.deadline,
            extension: false,
            device: None,
        })),
    )
}

fn extend(g: &Guards, m: &Message, p: &PermitRequest) -> Step {
    let Some(l) = m.lease else {
        return Err(Refusal::NotInTable);
    };
    if m.extension != Extension::Offered || p.deadline <= l.deadline {
        return Err(Refusal::NotInTable);
    }
    if p.epoch != l.epoch {
        return Err(Refusal::WrongEpoch);
    }
    if g.extension_boot && m.answer_boot != Some(p.boot) {
        return Err(Refusal::WrongBoot);
    }
    if g.lapsed_lease && p.now >= l.deadline.saturating_add(m.doubt_margin) {
        return Err(Refusal::LeaseLapsed);
    }
    let mut n = *m;
    if g.one_extension {
        n.extension = Extension::Used;
    }
    n.leases_issued += 1;
    n.lease = Some(Lease {
        deadline: p.deadline,
        extended_as: Some(n.leases_issued),
        ..l
    });
    changed(
        g,
        n,
        AuditKind::Permit {
            attempt: l.attempt,
            extension: true,
        },
        Some(Effect::Release(Release {
            epoch: l.epoch,
            attempt: l.attempt,
            deadline: p.deadline,
            extension: true,
            device: None,
        })),
    )
}

fn device_permit(g: &Guards, m: &Message, p: &PermitRequest) -> Step {
    let Some(d) = p.device.map(usize::from).filter(|d| *d < MAX_DEVICES) else {
        return Err(Refusal::NotInTable);
    };
    if m.state != State::PendingNever {
        return Err(Refusal::NotInTable);
    }
    if m.reader_mask & (1 << d) == 0 {
        return Err(Refusal::NotAReader);
    }
    // A question's first delivery follows the ordering gap; a later permit and
    // an approval take no part in ordering.
    let first_question =
        m.readers == Readers::DeviceQuestion && m.device_permits.iter().all(|c| *c == 0);
    if g.ordering_gap && p.sequence_gap_open && first_question {
        return Err(Refusal::SequenceGap);
    }
    if g.device_limit && m.device_permits[d] >= DEVICE_PERMITS {
        return Err(Refusal::DeviceLimit);
    }
    // An approval is open for exactly as long as its core.
    let deadline = if m.readers == Readers::DeviceApproval {
        m.expiry
    } else {
        p.deadline
    };
    let mut n = *m;
    n.device_permits[d] = n.device_permits[d].saturating_add(1);
    n.device_deadlines[d] = deadline;
    changed(
        g,
        n,
        AuditKind::DevicePermit,
        Some(Effect::Release(Release {
            epoch: p.epoch,
            attempt: 1,
            deadline,
            extension: false,
            device: p.device,
        })),
    )
}

fn acknowledge(g: &Guards, m: &Message, number: u32, now: u64, outcome: Ack) -> Step {
    let leased = matches!(m.state, State::Leased | State::LeasedCarried);
    let Some(l) = m.lease.filter(|_| leased) else {
        return Err(Refusal::StaleAcknowledgement);
    };
    let names_extension = l.extended_as == Some(number);
    let current = number == l.number || names_extension;
    let late = now >= l.deadline.saturating_add(m.doubt_margin);
    if (g.current_lease_only && (!current || late)) || (g.ack_before_expiry && m.expired_at(now)) {
        return Err(Refusal::StaleAcknowledgement);
    }
    let audit = AuditKind::Acknowledgement(outcome);
    match outcome {
        Ack::Processed => {
            if m.kind == Kind::Call && m.reply_allowed {
                let mut n = *m;
                n.state = State::AwaitingReply;
                lease_over(&mut n);
                changed(g, n, audit, None)
            } else {
                end(g, m, Outcome::Processed, audit)
            }
        }
        Ack::Refused => end(g, m, Outcome::DeadLettered, audit),
        Ack::RetryLater => requeue(g, m, false, false, audit),
        Ack::StillWorking => {
            // A later lease's first still-working, with the extension spent, is
            // the second time too.
            let second = names_extension
                || (g.used_extension_is_second
                    && m.extension == Extension::Used
                    && l.extended_as.is_none());
            if !g.one_extension || (!second && m.extension == Extension::Unused) {
                let mut n = *m;
                n.extension = Extension::Offered;
                changed(g, n, audit, None)
            } else if second {
                requeue(g, m, true, true, audit)
            } else {
                // The same permit said so before.
                Ok((*m, Vec::new()))
            }
        }
    }
}

/// After a lease ends without a processed acknowledgement: held for another
/// attempt if one remains and repeating is allowed, otherwise given up. A
/// carried message has no attempt remaining. With `may_wait` (a lapse or a
/// boot end), a message a takeover could still carry is held instead.
fn requeue(g: &Guards, m: &Message, need_safe: bool, may_wait: bool, audit: AuditKind) -> Step {
    let may_repeat =
        !need_safe || !g.repeat_needs_safe || m.safe_to_repeat || m.supervision_services();
    let spent = g.carried_once && m.state == State::LeasedCarried;
    let waits = may_wait && g.hold_for_takeover && m.could_be_carried();
    if spent || !may_repeat || !(m.attempt_remains(g) || waits) {
        return end(g, m, Outcome::GivenUp, audit);
    }
    let mut n = *m;
    lease_over(&mut n);
    if m.supervision_services() {
        n.state = State::PendingNever;
        n.held = None;
    } else {
        n.state = State::PendingHeld;
    }
    changed(g, n, audit, None)
}

fn deadline(g: &Guards, m: &Message, now: u64) -> Step {
    let Some(l) = m.lease else {
        return Err(Refusal::NotInTable);
    };
    let margin = if g.deadline_waits_margin {
        m.doubt_margin
    } else {
        0
    };
    if now < l.deadline.saturating_add(margin) {
        return Err(Refusal::NotDue);
    }
    requeue(g, m, true, true, AuditKind::NoAcknowledgement)
}

fn boot_end(g: &Guards, m: &Message) -> Step {
    match m.state {
        State::Leased | State::LeasedCarried => requeue(g, m, true, true, AuditKind::BootEnd),
        State::AwaitingReply => Ok((*m, Vec::new())),
        _ => Err(Refusal::NotInTable),
    }
}

fn takeover(g: &Guards, m: &Message) -> Step {
    let eligible = |m: &Message| {
        m.carriable
            && !(g.parts_never_carried && m.parts > 0)
            && (!g.one_handover || !m.handover_used)
    };
    let carry = |m: &Message| {
        if g.carry_needs_gate && !eligible(m) {
            return end(g, m, Outcome::Unavailable, AuditKind::Takeover);
        }
        let mut n = *m;
        n.state = State::Carried;
        n.held = None;
        n.answer_epoch = None;
        n.answer_boot = None;
        lease_over(&mut n);
        changed(g, n, AuditKind::Takeover, None)
    };
    match m.state {
        State::PendingNever | State::Carried => Ok((*m, Vec::new())),
        State::PendingHeld | State::Leased => {
            if m.state == State::Leased && !g.takeover_ends_lease {
                return Ok((*m, Vec::new()));
            }
            if m.supervision_services() {
                return requeue(g, m, true, false, AuditKind::Takeover);
            }
            carry(m)
        }
        State::AwaitingReply => {
            // A supervision message takes no handover: it is handled as a leased one.
            if m.supervision_services() {
                return requeue(g, m, true, false, AuditKind::Takeover);
            }
            // Already carried once: a second takeover ends it, never carries it again.
            if g.one_handover && m.handover_used {
                end(g, m, Outcome::GivenUp, AuditKind::Takeover)
            } else {
                carry(m)
            }
        }
        State::LeasedCarried => end(g, m, Outcome::GivenUp, AuditKind::Takeover),
        State::Finished(_) => Ok((*m, Vec::new())),
    }
}

fn committed_reply(g: &Guards, m: &Message, now: u64, epoch: Epoch, boot: u8, digest: u8) -> Step {
    match (m.readers, m.state) {
        (Readers::Services, State::Carried) => return Err(Refusal::NotLive),
        (
            Readers::Services,
            State::Leased | State::LeasedCarried | State::PendingHeld | State::AwaitingReply,
        ) => {}
        // A supervision message returned to pending was still delivered.
        (Readers::Services, State::PendingNever) if m.answer_boot.is_some() => {}
        _ => return Err(Refusal::NotInTable),
    }
    if g.reply_allowed && !m.reply_allowed {
        return Err(Refusal::ReplyNotAllowed);
    }
    if now >= m.expiry {
        return Err(Refusal::NotLive);
    }
    if g.reply_epoch && m.answer_epoch != Some(epoch) {
        return Err(Refusal::WrongEpoch);
    }
    if g.reply_boot && m.answer_boot != Some(boot) {
        return Err(Refusal::WrongBoot);
    }
    let mut n = *m;
    n.reply = Some(digest);
    end(g, &n, Outcome::Replied, AuditKind::CommittedReply)
}

fn lock_missing(g: &Guards, m: &Message, sender_gone_without_keeper: bool) -> Step {
    if !matches!(
        m.state,
        State::PendingNever | State::PendingHeld | State::Carried
    ) {
        return Err(Refusal::NotInTable);
    }
    if sender_gone_without_keeper {
        return end(g, m, Outcome::Unavailable, AuditKind::LockMissing);
    }
    if m.lock == Lock::Missing {
        return Err(Refusal::AlreadyMissing);
    }
    if m.locks_added >= MAX_ADDED_LOCKS {
        return end(g, m, Outcome::Unavailable, AuditKind::LockMissing);
    }
    let mut n = *m;
    n.lock = Lock::Missing;
    changed(g, n, AuditKind::LockMissing, None)
}

fn accept_part(g: &Guards, m: &Message, number: u8, now: u64) -> Step {
    if m.state != State::PendingNever {
        return Err(Refusal::NotInTable);
    }
    if now >= m.expiry {
        return Err(Refusal::PastExpiry);
    }
    if number == 0 || number > m.parts || m.parts_accepted & (1 << number) != 0 {
        return Err(Refusal::BadPart);
    }
    let mut n = *m;
    n.parts_accepted |= 1 << number;
    changed(g, n, AuditKind::PartAccepted, None)
}

fn device_answer(
    g: &Guards,
    m: &Message,
    device: u8,
    has_right: bool,
    now: u64,
    digest: u8,
) -> Step {
    let outcome = match (m.readers, m.state) {
        (Readers::DeviceQuestion, State::PendingNever) => Outcome::Replied,
        (Readers::DeviceApproval, State::PendingNever) => Outcome::Answered,
        _ => return Err(Refusal::NotInTable),
    };
    if now >= m.expiry {
        return Err(Refusal::NotLive);
    }
    let live = m
        .device_deadlines
        .get(usize::from(device))
        .is_some_and(|d| now < *d);
    if g.answer_needs_permit && !live {
        return Err(Refusal::NoPermit);
    }
    if g.answer_needs_right && !has_right {
        return Err(Refusal::NoRight);
    }
    let mut n = *m;
    n.reply = Some(digest);
    end(g, &n, outcome, AuditKind::CommittedReply)
}
