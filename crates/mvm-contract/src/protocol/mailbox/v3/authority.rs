//! The authority around the state machine: the durable journal and audit
//! log, the order they are written in, and what a restart rebuilds.
//!
//! Production must derive and validate the authoritative epoch from the
//! canonical runtime gate, and order a permit's commit and release against
//! fencing or promotion; matching two cached or caller-provided epochs, as this
//! model does, is not runtime authorization.
//!
//! Whether a standby is enrolled is fixed when a message is accepted.
//!
//! Not modelled: the retirement of a device's permit, by the four-session
//! limit or by the device leaving the roster.
//!
//! The state-space search does not check these, which only unit tests cover:
//! the limit of added locks and a lock already held; a device request's roster
//! version and its replay after a restart; the ordering gap for devices; the
//! terms a message may not be accepted with; a duplicate identifier; the
//! fetch counts of an ended permit; a boot end forgetting the boot's
//! challenge; the counting of refusals and which refusal a reply to a carried
//! message gets; a disposition released again; and the table rows this
//! authority never applies, such as a boot end on a message awaiting its reply.
//! The search is also split by size: some rules only its scheduled scenarios
//! check. It enrolls a boot ahead of the old one's end only for the first
//! replacement, and follows that history only through time, restarts and
//! events on the messages: no takeover, receive request or boot end comes
//! after it. It never records an enrollment inside a takeover window and never
//! tries to enroll or promote an ended boot; unit tests cover those.
//!
//! Durable storage is a value here, not a file: the on-disk layout belongs to
//! the journal's owner. Nothing in this module does I/O or reads a clock.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Ordering;

use super::state::{
    AuditKind, Effect, Epoch, Event, FETCHES_PER_PART, Guards, Lease, MAX_DEVICES, Message,
    Outcome, PermitRequest, Readers, Record, Refusal, Release, State, Terms, step_with,
};

/// One journal record: a message's state after a transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRecord {
    pub seq: u64,
    pub id: u8,
    pub message: Message,
    /// What the audit entry must say, so a restart can write the real one.
    pub kind: AuditKind,
    /// The request counter a permit consumed.
    pub counter: Option<Counter>,
}

/// A request scope: principal, boot and epoch. A boot end or a takeover
/// starts a new one.
pub type Scope = (u8, u8, Epoch);

/// The counter a permit consumed, with the scope it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counter {
    pub scope: Scope,
    pub value: u64,
}

/// One audit entry. A permit's entry carries the request counter, so the
/// high-water mark survives a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// The journal record it covers; none for a refusal that creates no state.
    pub seq: Option<u64>,
    pub kind: AuditKind,
    pub counter: Option<Counter>,
}

/// Everything that survives a restart. The epoch is one durable record: each
/// message's takeover transition follows from it, and a restart finishes any
/// the journal does not yet show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Durable {
    pub journal: Vec<JournalRecord>,
    pub audit: Vec<AuditEntry>,
    pub epoch: Epoch,
    pub promoted: bool,
    /// The boot holding the recipient's active role, if any is known for the
    /// current epoch.
    pub active_boot: Option<u8>,
    /// Boots recorded as ended; each leased message's transition follows.
    pub ended_boots: Vec<u8>,
    pub challenges_issued: u64,
    /// The current roster version, which a device's request names.
    pub roster: u32,
}

/// Recovery refused inconsistent durable state, returned unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRefused(pub Durable);

/// The messages rebuilt from a journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    pub messages: BTreeMap<u8, Message>,
    pub last_seq: u64,
}

/// Replay a journal: the latest record of each message wins.
#[must_use]
pub fn rebuild(journal: &[JournalRecord]) -> Store {
    let mut store = Store {
        messages: BTreeMap::new(),
        last_seq: 0,
    };
    for r in journal {
        store.messages.insert(r.id, r.message);
        store.last_seq = store.last_seq.max(r.seq);
    }
    store
}

/// How far a transition got before a simulated crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Nothing was written.
    None,
    /// The journal record is durable.
    Journal,
    /// The audit entry is durable too; nothing was released.
    Audit,
    /// The whole transition completed.
    Release,
}

/// A receive request, after its signature and key have been checked.
///
/// A device's request is identified here by the permit request's device number
/// alone; this model does not tie a principal or boot to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receive {
    pub principal: u8,
    pub boot: u8,
    pub counter: u64,
    /// The digest of the secret from the challenge issued for this boot. The
    /// first request of a session, and its first after a restart, carries it.
    pub nonce: Option<u64>,
}

/// A record the authority let go of, and whether its journal record and
/// audit entry were durable first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Released {
    pub id: u8,
    pub release: Release,
    pub durable: bool,
}

/// A signed record other than a permit that the authority let go of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    pub id: u8,
    pub record: Record,
    pub durable: bool,
}

/// What makes two receive requests of one scope the same request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Asked {
    pub id: u8,
    pub counter: u64,
    pub nonce: Option<u64>,
    pub device: Option<u8>,
}

/// The latest request of a scope and the permit it drew, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Latest {
    pub asked: Asked,
    pub answer: Option<(Release, Option<Lease>)>,
}

impl Latest {
    fn for_device(&self) -> bool {
        self.asked.device.is_some()
    }
}

/// A fetch count's key: message, device, permit number, deadline and part.
pub type FetchKey = (u8, Option<u8>, u32, u64, u8);

/// The authority: durable state, plus what only memory holds.
///
/// The switches tests use to inject faults can be named only with the
/// `test-support` feature; without it this does not compile:
#[cfg_attr(not(feature = "test-support"), doc = "```compile_fail,E0603")]
#[cfg_attr(
    not(feature = "test-support"),
    doc = "use mvm_contract::protocol::mailbox::v3::state::Guards;"
)]
#[cfg_attr(not(feature = "test-support"), doc = "```")]
#[derive(Debug, Clone)]
pub struct Authority {
    guards: Guards,
    durable: Durable,
    store: Store,
    /// Highest counter per scope; rebuilt from the audit log.
    high: BTreeMap<Scope, u64>,
    /// Open sessions: volatile.
    sessions: BTreeSet<Scope>,
    /// The latest request and answer per scope: volatile.
    latest: BTreeMap<Scope, Latest>,
    /// The one outstanding challenge per principal and boot: volatile.
    challenges: BTreeMap<(u8, u8), u64>,
    /// Used only when the durable challenge count is switched off.
    volatile_challenges: u64,
    released: Vec<Released>,
    records: Vec<Recorded>,
    /// Fetches per permit and part: volatile.
    fetches: BTreeMap<FetchKey, u8>,
    /// Refusals counted in an aggregate instead of the chain: volatile.
    refusals: BTreeMap<Refusal, u32>,
    /// Reply digests that already have a late-reply chain entry.
    late_replies: BTreeSet<u8>,
}

impl Default for Authority {
    fn default() -> Self {
        Self::new()
    }
}

impl Authority {
    /// An empty authority in epoch 1, already promoted.
    #[must_use]
    pub fn new() -> Self {
        Self::build(Self::empty(), Guards::ALL)
    }

    /// Start from durable state, as after a restart: rebuild from the
    /// journal, give any journal record without an audit entry its entry,
    /// finish every takeover transition the epoch record implies and the
    /// journal does not show, and forget every request and session. All of it
    /// happens before any permit.
    ///
    /// # Errors
    /// [`RecoveryRefused`], with the durable state untouched, when the journal
    /// records a permit from an epoch after the durable one.
    pub fn open(durable: Durable) -> Result<Self, RecoveryRefused> {
        Self::recover(durable, Guards::ALL)
    }

    /// As [`Authority::new`] with chosen rules, to inject faults in tests.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn faulted(guards: Guards) -> Self {
        Self::build(Self::empty(), guards)
    }

    /// As [`Authority::open`] with chosen rules, to inject faults in tests.
    ///
    /// # Errors
    /// As [`Authority::open`].
    #[cfg(feature = "test-support")]
    pub fn restart_faulted(durable: Durable, guards: Guards) -> Result<Self, RecoveryRefused> {
        Self::recover(durable, guards)
    }

    fn recover(durable: Durable, guards: Guards) -> Result<Self, RecoveryRefused> {
        let future = durable
            .journal
            .iter()
            .any(|r| needs_takeover(&r.message, durable.epoch).is_err());
        if future {
            return Err(RecoveryRefused(durable));
        }
        Ok(Self::build(durable, guards))
    }

    fn empty() -> Durable {
        Durable {
            journal: Vec::new(),
            audit: Vec::new(),
            epoch: 1,
            promoted: true,
            active_boot: Some(0),
            ended_boots: Vec::new(),
            challenges_issued: 0,
            roster: 0,
        }
    }

    fn build(mut durable: Durable, guards: Guards) -> Self {
        let store = rebuild(&durable.journal);
        if guards.recovery_completes_audit {
            let missing: Vec<AuditEntry> = durable
                .journal
                .iter()
                .filter(|r| !durable.audit.iter().any(|a| a.seq == Some(r.seq)))
                .map(|r| AuditEntry {
                    seq: Some(r.seq),
                    kind: r.kind,
                    counter: r.counter.filter(|_| guards.recovery_keeps_counter),
                })
                .collect();
            durable.audit.extend(missing);
        }
        let mut high: BTreeMap<Scope, u64> = BTreeMap::new();
        for c in durable.audit.iter().filter_map(|a| a.counter) {
            let e = high.entry(c.scope).or_insert(0);
            *e = (*e).max(c.value);
        }
        let late_replies = durable
            .audit
            .iter()
            .filter_map(|a| match a.kind {
                AuditKind::LateReply { digest } => Some(digest),
                _ => None,
            })
            .collect();
        let mut a = Self {
            guards,
            durable,
            store,
            high,
            sessions: BTreeSet::new(),
            latest: BTreeMap::new(),
            challenges: BTreeMap::new(),
            volatile_challenges: 0,
            released: Vec::new(),
            records: Vec::new(),
            fetches: BTreeMap::new(),
            refusals: BTreeMap::new(),
            late_replies,
        };
        if guards.recovery_completes_takeover {
            a.finish_takeover(None);
        }
        if guards.recovery_completes_boot_end {
            a.finish_boot_ends(None);
            a.finish_enrollment();
        }
        a
    }

    /// Lose everything but what is durable.
    #[must_use]
    pub fn crash(self) -> Durable {
        self.durable
    }

    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn guards(&self) -> Guards {
        self.guards
    }

    #[must_use]
    pub fn durable(&self) -> &Durable {
        &self.durable
    }

    #[must_use]
    pub fn messages(&self) -> &BTreeMap<u8, Message> {
        &self.store.messages
    }

    #[must_use]
    pub fn released(&self) -> &[Released] {
        &self.released
    }

    #[must_use]
    pub fn records(&self) -> &[Recorded] {
        &self.records
    }

    /// Every scope's highest counter, for a search that tells worlds apart.
    #[must_use]
    pub fn high_waters(&self) -> &BTreeMap<Scope, u64> {
        &self.high
    }

    /// The latest request of each scope, for the same purpose.
    #[must_use]
    pub fn latest(&self) -> &BTreeMap<Scope, Latest> {
        &self.latest
    }

    /// Reply digests that have their late-reply chain entry.
    #[must_use]
    pub fn late_replies(&self) -> &BTreeSet<u8> {
        &self.late_replies
    }

    /// The highest counter used in a scope.
    #[must_use]
    pub fn high_water(&self, scope: Scope) -> u64 {
        self.high.get(&scope).copied().unwrap_or(0)
    }

    /// The highest counter in any scope.
    #[must_use]
    pub fn high_water_any(&self) -> u64 {
        self.high.values().copied().max().unwrap_or(0)
    }

    #[must_use]
    pub fn epoch(&self) -> Epoch {
        self.durable.epoch
    }

    #[must_use]
    pub fn promoted(&self) -> bool {
        self.durable.promoted
    }

    /// Whether a session is open for the scope.
    #[must_use]
    pub fn session_open(&self, scope: Scope) -> bool {
        self.sessions.contains(&scope)
    }

    /// The outstanding challenges.
    #[must_use]
    pub fn challenges(&self) -> Vec<((u8, u8), u64)> {
        self.challenges.iter().map(|(k, v)| (*k, *v)).collect()
    }

    /// Refusals counted in an aggregate rather than the chain.
    #[must_use]
    pub fn refusal_counts(&self) -> &BTreeMap<Refusal, u32> {
        &self.refusals
    }

    /// Whether every journal record has its audit entry.
    #[must_use]
    pub fn fully_audited(&self) -> bool {
        self.durable
            .journal
            .iter()
            .all(|r| self.durable.audit.iter().any(|a| a.seq == Some(r.seq)))
    }

    /// Issue the challenge for a principal's boot, replacing any outstanding
    /// one: one is outstanding per slot, and it is used once.
    pub fn challenge(&mut self, principal: u8, boot: u8) -> u64 {
        let n = if self.guards.challenge_never_repeats {
            self.durable.challenges_issued += 1;
            self.durable.challenges_issued
        } else {
            self.volatile_challenges += 1;
            self.volatile_challenges
        };
        self.challenges.insert((principal, boot), n);
        n
    }

    /// Accept a message: journal it, audit it, then release the receipt. The
    /// same identifier with the same core is the same acceptance and gets the
    /// receipt again; with another core it is refused, and nothing is
    /// overwritten. A message that shares an answer key with one that is live,
    /// or already answered, is refused.
    pub fn accept(&mut self, id: u8, terms: Terms) -> Result<(), Refusal> {
        self.accept_until(id, terms, Stage::Release)
    }

    /// As [`Authority::accept`], stopping where a crash would.
    pub fn accept_until(&mut self, id: u8, terms: Terms, stage: Stage) -> Result<(), Refusal> {
        self.tallied(|a| a.try_accept(id, terms, stage))
    }

    fn try_accept(&mut self, id: u8, terms: Terms, stage: Stage) -> Result<(), Refusal> {
        let m = Message::new(terms)?;
        if let Some(old) = self.store.messages.get(&id) {
            if old.core != m.core {
                return Err(Refusal::DuplicateId);
            }
            if stage >= Stage::Release {
                let durable = self.fully_audited();
                self.records.push(Recorded {
                    id,
                    record: Record::Receipt,
                    durable,
                });
            }
            return Ok(());
        }
        if self.guards.one_answer_per_key
            && let Some(k) = terms.answer_key
            && self.store.messages.values().any(|o| {
                o.answer_key == Some(k)
                    && match o.state {
                        State::Finished(out) => {
                            matches!(out, Outcome::Answered | Outcome::Replied)
                        }
                        _ => true,
                    }
            })
        {
            return Err(Refusal::AnswerKeyInUse);
        }
        let effects = [
            Effect::Journal,
            Effect::Audit(AuditKind::Accepted),
            Effect::Record(Record::Receipt),
        ];
        self.commit(id, m, &effects, stage, None);
        Ok(())
    }

    /// A guest, or a device reader, fetches a later part of a large result
    /// under its permit for part 0. It changes no durable state and writes no
    /// audit entry; a refusal is counted. The count is per permit: an extension
    /// is a new permit.
    pub fn fetch(&mut self, id: u8, part: u8, now: u64, device: Option<u8>) -> Result<(), Refusal> {
        self.tallied(|a| a.try_fetch(id, part, now, device))
    }

    fn try_fetch(&mut self, id: u8, part: u8, now: u64, device: Option<u8>) -> Result<(), Refusal> {
        let g = self.guards;
        let Some(m) = self.store.messages.get(&id) else {
            return Err(Refusal::NotInTable);
        };
        if g.old_permit_dead && matches!(needs_takeover(m, self.durable.epoch), Ok(true)) {
            return Err(Refusal::WrongEpoch);
        }
        if device.is_none() && g.ended_permit_dead && self.leased_to_ended_boot(m) {
            return Err(Refusal::BootEnded);
        }
        let permit = permit_held(m, device);
        if permit.is_none() && g.fetch_needs_lease {
            return Err(Refusal::NotInTable);
        }
        let past = |deadline| now >= deadline || now >= m.expiry;
        if g.fetch_live && permit.is_some_and(|(_, deadline)| past(deadline)) {
            return Err(Refusal::LeaseLapsed);
        }
        if part == 0 || part > m.parts {
            return Err(Refusal::BadPart);
        }
        let (number, deadline) = permit.unwrap_or((0, 0));
        let count = self
            .fetches
            .entry((id, device, number, deadline, part))
            .or_insert(0);
        if g.fetch_limit && *count >= FETCHES_PER_PART {
            return Err(Refusal::FetchLimit);
        }
        *count = count.saturating_add(1);
        Ok(())
    }

    /// Fetches counted so far.
    #[must_use]
    pub fn fetch_counts(&self) -> &BTreeMap<FetchKey, u8> {
        &self.fetches
    }

    /// A guest boot ended (reboot or restore): one durable record, after which
    /// each message leased to it follows. The boot draws nothing again. A
    /// device's sessions are not the guest's, whatever number they name.
    pub fn end_boot(&mut self, boot: u8) {
        self.begin_end_boot(boot);
        self.finish_boot_ends(None);
    }

    /// Write the boot-end record and stop: what a crash right after it leaves.
    pub fn begin_end_boot(&mut self, boot: u8) {
        if !self.durable.ended_boots.contains(&boot) {
            self.durable.ended_boots.push(boot);
        }
        if self.guards.ended_boot_refused {
            let latest = &self.latest;
            self.sessions
                .retain(|s| s.1 != boot || latest.get(s).is_some_and(Latest::for_device));
            self.latest.retain(|s, l| s.1 != boot || l.for_device());
            self.challenges.retain(|k, _| k.1 != boot);
        }
    }

    /// Apply the boot-end transition to messages still leased to an ended
    /// boot, at most `limit` of them (all when none).
    pub fn finish_boot_ends(&mut self, limit: Option<usize>) {
        let pending: Vec<u8> = self
            .store
            .messages
            .iter()
            .filter(|(_, m)| self.leased_to_ended_boot(m) && !self.takeover_pending(m))
            .map(|(id, _)| *id)
            .take(limit.unwrap_or(usize::MAX))
            .collect();
        for id in pending {
            self.run(id, Event::BootEnd, Stage::Release, None)
                .expect("a boot end is defined for a leased message");
        }
        // The new boot may have enrolled before this message started waiting.
        self.finish_enrollment();
    }

    /// The gate moves the epoch: one durable record, after which each
    /// message's takeover transition follows. Old permits die and the new
    /// copy is not yet told.
    pub fn takeover(&mut self) -> Result<(), Refusal> {
        self.begin_takeover()?;
        self.finish_takeover(None);
        Ok(())
    }

    /// Write the epoch record and stop: what a crash right after it leaves.
    pub fn begin_takeover(&mut self) -> Result<(), Refusal> {
        let next = self
            .durable
            .epoch
            .checked_add(1)
            .ok_or(Refusal::EpochOverflow)?;
        // A boot end already recorded applies before the epoch record exists,
        // so the two keep their order across a crash.
        if self.guards.records_apply_in_order {
            self.finish_boot_ends(None);
            self.finish_enrollment();
        }
        self.durable.epoch = next;
        self.durable.promoted = false;
        // Nobody holds the active role until the promotion names a boot.
        self.durable.active_boot = None;
        Ok(())
    }

    /// Apply the takeover transition to messages the journal does not yet show
    /// it for, at most `limit` of them (all when none).
    pub fn finish_takeover(&mut self, limit: Option<usize>) {
        let epoch = self.durable.epoch;
        let pending: Vec<u8> = self
            .store
            .messages
            .iter()
            .filter(|(_, m)| matches!(needs_takeover(m, epoch), Ok(true)))
            .map(|(id, _)| *id)
            .take(limit.unwrap_or(usize::MAX))
            .collect();
        for id in pending {
            self.run(id, Event::Takeover, Stage::Release, None)
                .expect("a takeover is defined for every state");
        }
    }

    /// The copy booted as `boot` has been told it is active in `epoch`. A
    /// confirmation for another epoch, or of an ended boot, changes nothing.
    ///
    /// The input confirms a promotion already committed elsewhere and grants
    /// no authority: a real adapter takes it from the gate's own transition,
    /// never from a caller.
    pub fn promote(&mut self, epoch: Epoch, boot: u8) -> Result<(), Refusal> {
        self.tallied(|a| {
            if a.guards.promote_names_epoch && epoch != a.durable.epoch {
                return Err(Refusal::WrongEpoch);
            }
            if a.durable.ended_boots.contains(&boot) {
                return Err(Refusal::BootEnded);
            }
            // An epoch is promoted once: a later boot enrolls instead.
            if !a.durable.promoted {
                a.durable.promoted = true;
                a.durable.active_boot = Some(boot);
            }
            Ok(())
        })
    }

    /// The owner published a new roster.
    pub fn set_roster(&mut self, version: u32) {
        self.durable.roster = version;
    }

    /// Release a finished message's disposition again, as after a crash
    /// between its audit entry and its release.
    pub fn resend_disposition(&mut self, id: u8) -> Result<(), Refusal> {
        self.tallied(|a| {
            let Some(State::Finished(outcome)) = a.store.messages.get(&id).map(|m| m.state) else {
                return Err(Refusal::NotDue);
            };
            let durable = a.fully_audited();
            a.records.push(Recorded {
                id,
                record: Record::Disposition(outcome),
                durable,
            });
            Ok(())
        })
    }

    /// Write the enrollment record and stop: what a crash right after it leaves.
    ///
    /// # Errors
    /// [`Refusal::BootEnded`] for a boot whose end is recorded.
    pub fn begin_enroll(&mut self, boot: u8) -> Result<(), Refusal> {
        self.tallied(|a| {
            if a.durable.ended_boots.contains(&boot) {
                return Err(Refusal::BootEnded);
            }
            a.durable.active_boot = Some(boot);
            Ok(())
        })
    }

    /// A new boot enrolled into the active role, as after a reboot or restore.
    /// The old boot's end is its own record, [`Authority::end_boot`]. Messages
    /// waiting for a takeover that did not come are given up.
    ///
    /// # Errors
    /// As [`Authority::begin_enroll`].
    pub fn enroll(&mut self, boot: u8) -> Result<(), Refusal> {
        self.begin_enroll(boot)?;
        self.finish_enrollment();
        Ok(())
    }

    fn finish_enrollment(&mut self) {
        let g = self.guards;
        let Some(boot) = self.durable.active_boot else {
            return;
        };
        if !g.new_boot_gives_up_waiting {
            return;
        }
        let waiting: Vec<u8> = self
            .store
            .messages
            .iter()
            .filter(|(_, m)| {
                m.waits_for_takeover(&g) && m.answer_boot != Some(boot) && !self.takeover_pending(m)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            self.run(id, Event::NewBoot, Stage::Release, None)
                .expect("a new boot is defined for a held message");
        }
    }

    /// From an epoch record until the message's takeover is applied, only
    /// expiry and a permission stop act on it.
    fn takeover_pending(&self, m: &Message) -> bool {
        self.guards.window_blocks_transitions
            && matches!(needs_takeover(m, self.durable.epoch), Ok(true))
    }

    /// Apply an event. Permits come only from requests, and takeovers and boot
    /// ends only from their durable records, so those three are refused here.
    pub fn apply(&mut self, id: u8, event: Event) -> Result<Vec<Release>, Refusal> {
        self.apply_until(id, event, Stage::Release)
    }

    /// As [`Authority::apply`], stopping where a crash would.
    pub fn apply_until(
        &mut self,
        id: u8,
        event: Event,
        stage: Stage,
    ) -> Result<Vec<Release>, Refusal> {
        self.tallied(|a| {
            if matches!(
                event,
                Event::Permit(_) | Event::Takeover | Event::BootEnd | Event::NewBoot
            ) {
                return Err(Refusal::NotInTable);
            }
            let g = a.guards;
            let Some(m) = a.store.messages.get(&id).copied() else {
                return Err(Refusal::NotInTable);
            };
            // A finished call's reply is late (or a retry) whatever epoch it names,
            // and a carried one is simply not live.
            let by_state = (g.finished_before_epoch && matches!(m.state, State::Finished(_)))
                || m.state == State::Carried;
            if let Event::CommittedReply { epoch, .. } = event
                && g.reply_epoch
                && !by_state
                && epoch != a.durable.epoch
            {
                return Err(Refusal::WrongEpoch);
            }
            if matches!(event, Event::Acknowledge { .. })
                && g.old_permit_dead
                && matches!(needs_takeover(&m, a.durable.epoch), Ok(true))
            {
                return Err(Refusal::StaleAcknowledgement);
            }
            let acts_first = matches!(
                event,
                Event::Expiry { .. }
                    | Event::PermissionStopped { .. }
                    | Event::CommittedReply { .. }
                    | Event::Acknowledge { .. }
            );
            if !acts_first && a.takeover_pending(&m) {
                return Err(Refusal::WrongEpoch);
            }
            // Its signed reply is still accepted; nothing else of its lease is.
            if matches!(event, Event::Acknowledge { .. })
                && g.ended_permit_dead
                && a.leased_to_ended_boot(&m)
            {
                return Err(Refusal::StaleAcknowledgement);
            }
            let out = a.run(id, event, stage, None)?;
            // The event may leave it waiting behind an enrollment already made.
            if stage == Stage::Release {
                a.finish_enrollment();
            }
            Ok(out)
        })
    }

    /// Answer a receive request for one message.
    pub fn request(
        &mut self,
        id: u8,
        rx: Receive,
        p: PermitRequest,
    ) -> Result<Vec<Release>, Refusal> {
        self.request_until(id, rx, p, Stage::Release)
    }

    /// As [`Authority::request`], stopping where a crash would.
    pub fn request_until(
        &mut self,
        id: u8,
        rx: Receive,
        p: PermitRequest,
        stage: Stage,
    ) -> Result<Vec<Release>, Refusal> {
        self.tallied(|a| {
            let g = a.guards;
            // The boot is the authenticated request's, not a second claim.
            let p = PermitRequest { boot: rx.boot, ..p };
            // A device knows no execution epochs: it needs no promotion, and a
            // takeover starts no new session for it.
            let to_devices = a
                .store
                .messages
                .get(&id)
                .is_some_and(|m| m.readers != Readers::Services);
            let scope = (rx.principal, rx.boot, if to_devices { 0 } else { p.epoch });
            if g.promoted_only && !to_devices {
                if p.epoch != a.durable.epoch {
                    return Err(Refusal::WrongEpoch);
                }
                if !a.durable.promoted {
                    return Err(Refusal::NotPromoted);
                }
            }
            if g.ended_boot_refused && !to_devices && a.durable.ended_boots.contains(&rx.boot) {
                return Err(Refusal::BootEnded);
            }
            // Anyone else is turned away before anything is remembered.
            if g.recipient_only
                && let Some(m) = a.store.messages.get(&id)
                && !a.may_receive(m, rx, p.device)
            {
                return Err(Refusal::Unauthorized);
            }
            if to_devices && p.roster != a.durable.roster {
                return Err(Refusal::StaleRoster);
            }
            let asked = Asked {
                id,
                counter: rx.counter,
                nonce: rx.nonce,
                device: p.device,
            };
            if let Some(l) = a.latest.get(&scope).copied()
                && (l.asked == asked || (!g.repeat_whole_request && l.asked.counter == rx.counter))
            {
                return a.repeat(l, p.now);
            }
            let open = a.sessions.contains(&scope);
            if !open
                && g.fresh_nonce_after_restart
                && (rx.nonce.is_none()
                    || a.challenges.get(&(rx.principal, rx.boot)) != rx.nonce.as_ref())
            {
                return Err(Refusal::NoChallenge);
            }
            if g.counter_monotonic && rx.counter <= a.high_water(scope) {
                return Err(Refusal::StaleCounter);
            }
            let unanswered = Latest {
                asked,
                answer: None,
            };
            if g.counter_used_when_refused {
                a.used(scope, rx.counter);
                a.latest.insert(scope, unanswered);
            }
            // A finished message has nothing to deliver, and asking does not
            // open a session.
            if g.finished_blocks_permits
                && a.store
                    .messages
                    .get(&id)
                    .is_some_and(|m| matches!(m.state, State::Finished(_)))
            {
                return Err(Refusal::NoMessage);
            }
            let counter = Counter {
                scope,
                value: rx.counter,
            };
            let out = a.run(id, Event::Permit(p), stage, Some(counter))?;
            if stage == Stage::Release {
                if !open {
                    a.challenges.remove(&(rx.principal, rx.boot));
                }
                a.sessions.insert(scope);
                let lease = a.store.messages.get(&id).and_then(|m| m.lease);
                let answer = out.first().map(|r| (*r, lease));
                if answer.is_some() {
                    a.used(scope, rx.counter);
                    a.latest.insert(scope, Latest { asked, answer });
                }
            }
            Ok(out)
        })
    }

    /// A permit goes to the recipient principal, in the boot holding its
    /// active role, or for a message to devices to a device the core lists.
    fn may_receive(&self, m: &Message, rx: Receive, device: Option<u8>) -> bool {
        match m.readers {
            Readers::Services => {
                device.is_none()
                    && rx.principal == m.recipient
                    && self.durable.active_boot == Some(rx.boot)
            }
            Readers::DeviceQuestion | Readers::DeviceApproval => device
                .is_some_and(|d| usize::from(d) < MAX_DEVICES && m.reader_mask & (1 << d) != 0),
        }
    }

    /// Whether the message's permit is out to a boot recorded as ended.
    fn leased_to_ended_boot(&self, m: &Message) -> bool {
        m.lease.is_some()
            && m.answer_boot
                .is_some_and(|b| self.durable.ended_boots.contains(&b))
    }

    fn used(&mut self, scope: Scope, counter: u64) {
        let h = self.high.entry(scope).or_insert(0);
        *h = (*h).max(counter);
    }

    /// An exact repeat: the same permit while it is the current one of an
    /// unfinished message, otherwise "no message".
    fn repeat(&mut self, l: Latest, now: u64) -> Result<Vec<Release>, Refusal> {
        let Some((release, lease)) = l.answer else {
            return Err(Refusal::NoMessage);
        };
        let id = l.asked.id;
        let current = self.store.messages.get(&id).is_some_and(|m| {
            !matches!(m.state, State::Finished(_))
                && match release.device {
                    None => m.lease == lease,
                    Some(d) => permit_held(m, Some(d)).is_some_and(|(_, t)| t == release.deadline),
                }
        });
        let expired = self.guards.repeat_unexpired
            && self
                .store
                .messages
                .get(&id)
                .is_some_and(|m| now >= m.expiry);
        if (self.guards.repeat_current_only && !current) || expired {
            return Err(Refusal::NoMessage);
        }
        self.released.push(Released {
            id,
            release,
            durable: true,
        });
        Ok(alloc::vec![release])
    }

    fn next_seq(&self) -> u64 {
        self.durable.journal.last().map_or(1, |r| r.seq + 1)
    }

    /// Run one operation and count its refusal in an aggregate, unless the
    /// refusal wrote a chain entry of its own.
    fn tallied<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let chain = self.durable.audit.len();
        let out = op(self);
        if let Err(r) = &out
            && self.durable.audit.len() == chain
        {
            let c = self.refusals.entry(*r).or_insert(0);
            *c = c.saturating_add(1);
        }
        out
    }

    fn run(
        &mut self,
        id: u8,
        event: Event,
        stage: Stage,
        counter: Option<Counter>,
    ) -> Result<Vec<Release>, Refusal> {
        let Some(m) = self.store.messages.get(&id).copied() else {
            return Err(Refusal::NotInTable);
        };
        let (next, effects) = match step_with(&self.guards, &m, &event) {
            Ok(t) => t,
            Err(r) => {
                return Err(self.refused(event, r));
            }
        };
        Ok(self.commit(id, next, &effects, stage, counter))
    }

    /// Carry out one transition's effects in order, up to `stage`.
    fn commit(
        &mut self,
        id: u8,
        next: Message,
        effects: &[Effect],
        stage: Stage,
        counter: Option<Counter>,
    ) -> Vec<Release> {
        let kind = effects
            .iter()
            .find_map(|e| match e {
                Effect::Audit(kind) => Some(*kind),
                _ => None,
            })
            .unwrap_or(AuditKind::Replayed);
        let counter =
            counter.filter(|_| matches!(kind, AuditKind::Permit { .. } | AuditKind::DevicePermit));
        // A repeated record has no transition of its own to wait for.
        let journals = effects.contains(&Effect::Journal);
        let mut out = Vec::new();
        let mut wrote_journal = false;
        for effect in effects {
            match *effect {
                Effect::Journal if stage >= Stage::Journal => {
                    let seq = self.next_seq();
                    self.durable.journal.push(JournalRecord {
                        seq,
                        id,
                        message: next,
                        kind,
                        counter,
                    });
                    self.store.messages.insert(id, next);
                    self.store.last_seq = seq;
                    wrote_journal = true;
                    // A permit that ended takes its fetch counts with it.
                    self.fetches.retain(|(i, device, n, d, _), _| {
                        *i != id || permit_held(&next, *device) == Some((*n, *d))
                    });
                }
                Effect::Audit(kind) if stage >= Stage::Audit => {
                    let seq = self.durable.journal.last().map(|r| r.seq);
                    self.durable.audit.push(AuditEntry { seq, kind, counter });
                }
                Effect::Release(release) if stage >= Stage::Release => {
                    let durable = wrote_journal && self.fully_audited();
                    self.released.push(Released {
                        id,
                        release,
                        durable,
                    });
                    out.push(release);
                }
                Effect::Record(record) if stage >= Stage::Release => {
                    let durable = (wrote_journal || !journals) && self.fully_audited();
                    self.records.push(Recorded {
                        id,
                        record,
                        durable,
                    });
                }
                _ => break,
            }
        }
        out
    }

    /// What a refusal writes: a late reply gets one chain entry per reply
    /// digest. Everything else is only counted.
    fn refused(&mut self, event: Event, r: Refusal) -> Refusal {
        if let (
            Refusal::LateReply,
            Event::CommittedReply { digest, .. } | Event::DeviceAnswer { digest, .. },
        ) = (r, event)
            && self.late_replies.insert(digest)
        {
            self.durable.audit.push(AuditEntry {
                seq: None,
                kind: AuditKind::LateReply { digest },
                counter: None,
            });
        }
        r
    }
}

/// The permit a guest (`None`) or a device holds on an unfinished message:
/// its number and deadline.
fn permit_held(m: &Message, device: Option<u8>) -> Option<(u32, u64)> {
    if matches!(m.state, State::Finished(_)) {
        return None;
    }
    match device {
        None => match (m.state, m.lease) {
            (State::Leased | State::LeasedCarried, Some(l)) => {
                Some((l.extended_as.unwrap_or(l.number), l.deadline))
            }
            _ => None,
        },
        Some(d) if m.readers != Readers::Services => {
            let d = usize::from(d);
            let count = *m.device_permits.get(d)?;
            (count > 0).then(|| (u32::from(count), m.device_deadlines[d]))
        }
        Some(_) => None,
    }
}

/// A message records a permit from an epoch the authority has not reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FuturePermit;

/// Whether a message's takeover transition is still owed for `epoch`: it is
/// in a state a takeover changes, and its latest permit belongs to an older
/// epoch. A newer one is inconsistent state.
fn needs_takeover(m: &Message, epoch: Epoch) -> Result<bool, FuturePermit> {
    let Some(permit_epoch) = m.answer_epoch else {
        return Ok(false);
    };
    match permit_epoch.cmp(&epoch) {
        Ordering::Less => Ok(matches!(
            m.state,
            State::PendingHeld | State::Leased | State::AwaitingReply | State::LeasedCarried
        )),
        Ordering::Equal => Ok(false),
        Ordering::Greater => Err(FuturePermit),
    }
}
