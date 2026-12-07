//! V3 mailbox: an exhaustive search of the delivery state space.
//!
//! Every reachable world of a bounded scenario is visited once; the four
//! properties of the checked-model bar and a few that follow from the rules
//! are asserted on every state and every transition. With the `test-support`
//! feature a second test removes each rule in turn and requires the search to
//! find a violation, so the properties are known to bite.

use std::collections::{BTreeMap, HashSet, VecDeque};

use mvm_contract::protocol::mailbox::v3::authority::{
    Authority, Durable, Receive, Scope, Stage, rebuild,
};
use mvm_contract::protocol::mailbox::v3::core::Kind;
use mvm_contract::protocol::mailbox::v3::state::{
    Ack, AuditKind, Event, Extension, HANDOVER_ATTEMPT, Lock, Message, Outcome, PermitRequest,
    Readers, Record, Refusal, State, Terms, step,
};

/// The rules the explorer runs under: every rule in force, or, with the
/// `test-support` feature, one switched off.
#[cfg(feature = "test-support")]
type Rules = mvm_contract::protocol::mailbox::v3::state::Guards;
#[cfg(not(feature = "test-support"))]
#[derive(Clone, Copy)]
struct Rules;

#[cfg(feature = "test-support")]
fn all_rules() -> Rules {
    Rules::ALL
}
#[cfg(not(feature = "test-support"))]
fn all_rules() -> Rules {
    Rules
}

#[cfg(feature = "test-support")]
fn authority(r: Rules) -> Authority {
    Authority::faulted(r)
}
#[cfg(not(feature = "test-support"))]
fn authority(_: Rules) -> Authority {
    Authority::new()
}

#[cfg(feature = "test-support")]
fn reopen(d: Durable, r: Rules) -> Authority {
    Authority::restart_faulted(d, r).expect("no future permit")
}
#[cfg(not(feature = "test-support"))]
fn reopen(d: Durable, _: Rules) -> Authority {
    Authority::open(d).expect("no future permit")
}

/// What one search generates. The product of everything at once is too large to
/// finish, so each search takes the part its rules need.
#[derive(Clone, Copy)]
struct Bounds {
    /// Replays, bad nonces, old and reused counters, stale epochs, ended boots.
    probes: bool,
    /// Another principal's requests, and deadlines two ticks away.
    others: bool,
    /// A takeover whose transitions are applied later, with the authority live.
    window: bool,
    /// Crashes inside events, not only inside requests.
    crash_events: bool,
    boots: u8,
}

const DELIVERY: Bounds = Bounds {
    probes: false,
    others: false,
    window: true,
    crash_events: true,
    boots: 1,
};

/// A delivery search without the takeover window, for scenarios whose rules do
/// not depend on it.
const SETTLED: Bounds = Bounds {
    window: false,
    ..DELIVERY
};

/// Two messages: how they affect each other. Everything one message can do
/// alone is covered by the single-message searches.
const PAIR: Bounds = Bounds {
    window: false,
    boots: 1,
    ..DELIVERY
};

const OTHERS: Bounds = Bounds {
    probes: false,
    others: true,
    window: false,
    crash_events: false,
    boots: 0,
};

const REQUESTS: Bounds = Bounds {
    others: false,
    probes: true,
    window: false,
    crash_events: false,
    boots: 1,
};

/// Everything at once: only for removed rules, where the search stops at the
/// first violation.
#[cfg(feature = "test-support")]
const ALL_BOUNDS: Bounds = Bounds {
    others: true,
    probes: true,
    window: true,
    crash_events: true,
    boots: 2,
};
const EXPIRY: u64 = 4;
const LEASE: u64 = 1;
/// A nonce no challenge ever has.
const NO_SUCH_NONCE: u64 = u64::MAX;

/// A world: the authority, the clock, how many boots have ended, and ghost
/// state the properties read. The ghosts record what was released and
/// accepted, so a rule removed from the machine cannot hide from them.
#[derive(Clone)]
struct World {
    a: Authority,
    now: u64,
    boots: u8,
    /// The highest counter a permit was released for, per scope.
    last: BTreeMap<Scope, u64>,
    handovers: Vec<u8>,
    extensions: Vec<u8>,
    /// The lease an accepted still-working acknowledgement offered an
    /// extension for, per message.
    offers: Vec<u32>,
    max_epoch: u8,
    rules: Rules,
    /// Messages from `late_from` on are issued by an action.
    issued: Vec<bool>,
    scenario: Vec<Terms>,
    /// Crash stages apply to the first this many messages.
    crash_ids: usize,
    light: bool,
    bounds: Bounds,
    /// The epoch moved and the transitions have not been applied.
    window: bool,
    /// A boot ended and its messages have not followed yet.
    boot_window: bool,
    /// Whether the current epoch's copy was confirmed, and the scopes that drew
    /// a permit since the last restart: kept here, not read back from the model.
    promoted: bool,
    open: std::collections::BTreeSet<Scope>,
    /// The highest counter of a request that was answered, per scope.
    used: BTreeMap<Scope, u64>,
    /// The nonce of the latest first request that drew a permit.
    captured: Option<u64>,
    /// Work that may have run and must not be delivered again.
    doubtful: Vec<bool>,
}

/// Counters matter only by their order within a scope, and challenges only by
/// whether they match, so the key keeps ranks and matches: refused requests use
/// up counters, and absolute values would never repeat.
#[derive(Hash, PartialEq, Eq)]
struct Key {
    messages: Vec<Message>,
    epoch: u8,
    promoted: bool,
    active_boot: Option<u8>,
    window: bool,
    boot_window: bool,
    sessions: Vec<Scope>,
    challenges: Vec<(u8, u8)>,
    captured: Option<bool>,
    now: u64,
    boots: u8,
    ended: Vec<u8>,
    audited: bool,
    ghost_promoted: bool,
    ghost_open: Vec<Scope>,
    /// Late-reply entries on the durable chain.
    chain_late: Vec<u8>,
    handovers: Vec<u8>,
    extensions: Vec<u8>,
    offers: Vec<u32>,
    doubtful: Vec<bool>,
    issued: Vec<bool>,
    fetches: Vec<(mvm_contract::protocol::mailbox::v3::authority::FetchKey, u8)>,
    late_replies: Vec<u8>,
    /// Per scope: the ranks of the high-water, the durable counter, the
    /// latest permit's and answered request's counters, and the latest request.
    counters: Vec<(Scope, [Option<usize>; 5])>,
    #[allow(clippy::type_complexity)]
    latest: Vec<(Scope, u8, u8, Option<u8>, Option<String>)>,
}

impl World {
    fn new(rules: Rules, scenario: &[Terms], late_from: usize, max_epoch: u8) -> Self {
        let mut a = authority(rules);
        for (i, t) in scenario.iter().enumerate().take(late_from) {
            a.accept(u8::try_from(i).unwrap(), *t).unwrap();
        }
        Self {
            a,
            now: 0,
            boots: 0,
            last: BTreeMap::new(),
            handovers: vec![0; scenario.len()],
            extensions: vec![0; scenario.len()],
            offers: vec![0; scenario.len()],
            max_epoch,
            rules,
            issued: (0..scenario.len()).map(|i| i < late_from).collect(),
            scenario: scenario.to_vec(),
            crash_ids: 1,
            light: scenario.len() > 1,
            bounds: DELIVERY,
            window: false,
            boot_window: false,
            promoted: true,
            open: std::collections::BTreeSet::new(),
            used: BTreeMap::new(),
            captured: None,
            doubtful: vec![false; scenario.len()],
        }
    }

    /// The outstanding challenge's nonce class: none sent, the outstanding
    /// one, or another.
    fn nonce_class(&self, boot: (u8, u8), nonce: Option<u64>) -> u8 {
        match nonce {
            None => 0,
            Some(_) if self.challenge_for(boot) == nonce => 1,
            Some(_) => 2,
        }
    }

    fn challenge_for(&self, slot: (u8, u8)) -> Option<u64> {
        self.a
            .challenges()
            .iter()
            .find(|(k, _)| *k == slot)
            .map(|(_, v)| *v)
    }

    /// An ended boot or a past epoch is refused whatever it remembers.
    fn can_still_ask(&self, s: Scope) -> bool {
        // A device's scope names no epoch.
        s.2 == 0 || (s.1 >= self.boots && s.2 == self.a.epoch())
    }

    fn counter_ranks(&self) -> Vec<(Scope, [Option<usize>; 5])> {
        let mut durable: BTreeMap<Scope, u64> = BTreeMap::new();
        for c in self.a.durable().audit.iter().filter_map(|a| a.counter) {
            let e = durable.entry(c.scope).or_insert(0);
            *e = (*e).max(c.value);
        }
        let scopes: std::collections::BTreeSet<Scope> = self
            .a
            .high_waters()
            .keys()
            .chain(durable.keys())
            .chain(self.last.keys())
            .chain(self.used.keys())
            .chain(self.a.latest().keys())
            .copied()
            .collect();
        scopes
            .into_iter()
            .filter(|s| self.can_still_ask(*s))
            .map(|s| {
                let values = [
                    self.a.high_waters().get(&s).copied(),
                    durable.get(&s).copied(),
                    self.last.get(&s).copied(),
                    self.used.get(&s).copied(),
                    self.a
                        .latest()
                        .get(&s)
                        .filter(|l| l.answer.is_some())
                        .map(|l| l.asked.counter),
                ];
                let mut order: Vec<u64> = values.iter().flatten().copied().collect();
                order.sort_unstable();
                order.dedup();
                (
                    s,
                    values.map(|v| v.map(|v| order.binary_search(&v).unwrap())),
                )
            })
            .collect()
    }

    fn key(&self) -> Key {
        Key {
            messages: self.a.messages().values().copied().collect(),
            epoch: self.a.epoch(),
            promoted: self.a.promoted(),
            active_boot: self.a.durable().active_boot,
            window: self.window,
            boot_window: self.boot_window,
            sessions: self
                .a
                .latest()
                .keys()
                .filter(|s| self.a.session_open(**s))
                .copied()
                .collect(),
            challenges: self.a.challenges().iter().map(|(k, _)| *k).collect(),
            captured: self
                .captured
                .map(|n| self.a.challenges().iter().any(|(_, c)| *c == n)),
            now: self.now,
            boots: self.boots,
            ended: self.a.durable().ended_boots.clone(),
            audited: self.a.fully_audited(),
            ghost_promoted: self.promoted,
            ghost_open: self
                .open
                .iter()
                .filter(|s| self.can_still_ask(**s))
                .copied()
                .collect(),
            chain_late: {
                let mut late: Vec<u8> = self
                    .a
                    .durable()
                    .audit
                    .iter()
                    .filter_map(|e| match e.kind {
                        AuditKind::LateReply { digest } => Some(digest),
                        _ => None,
                    })
                    .collect();
                late.sort_unstable();
                late
            },
            handovers: self.handovers.clone(),
            extensions: self.extensions.clone(),
            offers: self.offers.clone(),
            doubtful: self.doubtful.clone(),
            issued: self.issued.clone(),
            fetches: self
                .a
                .fetch_counts()
                .iter()
                .map(|(k, v)| (*k, *v))
                .collect(),
            late_replies: self.a.late_replies().iter().copied().collect(),
            counters: self.counter_ranks(),
            latest: self
                .a
                .latest()
                .iter()
                .filter(|(s, l)| self.can_still_ask(**s) && l.answer.is_some())
                .map(|(s, l)| {
                    (
                        *s,
                        l.asked.id,
                        self.nonce_class((s.0, s.1), l.asked.nonce),
                        l.asked.device,
                        l.answer.map(|a| format!("{a:?}")),
                    )
                })
                .collect(),
        }
    }

    fn outstanding_challenge(&self) -> Option<u64> {
        self.challenge_for((0, self.boots))
    }

    /// A restart forgets every request that drew nothing.
    fn restarted(&mut self, durable: Durable) {
        self.a = reopen(durable, self.rules);
        self.window = false;
        self.boot_window = false;
        self.open.clear();
        self.used = self.last.clone();
    }
}

#[derive(Clone, Copy, Debug)]
enum TakeoverKind {
    /// The epoch record and every transition.
    Full,
    /// The epoch record, then a crash.
    EpochOnly,
    /// The epoch record and the first transitions, then a crash.
    First(usize),
    /// The epoch record; the authority runs on before the transitions.
    Window,
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Tick,
    Promote,
    /// A confirmation of the previous epoch's promotion arrives late.
    StalePromote,
    FinishTakeover,
    /// The current boot ends; or its record is written and the authority
    /// crashes before the messages follow.
    EndBoot {
        crash: bool,
    },
    /// The same record, with the authority running on before the messages
    /// follow.
    EndBootWindow,
    FinishBootEnds,
    /// The current boot enrolls into the active role; or its record is
    /// written and the authority crashes.
    Enroll {
        crash: bool,
    },
    Restart,
    /// The authority issues the challenge for the current boot.
    Challenge,
    Takeover(TakeoverKind),
    Request {
        id: u8,
        flavour: Flavour,
        device: Option<u8>,
        stage: Stage,
    },
    Event {
        id: u8,
        event: Event,
        stage: Stage,
    },
    /// A guest fetches a later part under the permit for part 0.
    Fetch {
        id: u8,
        part: u8,
        device: Option<u8>,
    },
    /// A later message is issued.
    Issue {
        id: u8,
        stage: Stage,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flavour {
    Plain,
    StaleSnapshot,
    GapOpen,
    /// Names the epoch before the current one.
    StaleEpoch,
    /// Sends the latest counter again.
    Replay,
    /// Sends a counter that does not exceed the highest.
    OldCounter,
    WrongNonce,
    NoNonce,
    /// Another request under the latest answered counter.
    SameCounter,
    /// A captured first request's nonce.
    OldNonce,
    /// Another principal, in the boot that holds the role.
    Other,
    /// The recipient, in a boot that does not hold the role.
    NotActive,
    /// The boot that ended.
    EndedBoot,
    /// A deadline two ticks away.
    LongDeadline,
}

fn actions(w: &World) -> Vec<Action> {
    let n = w.scenario.len();
    let mut out = vec![
        Action::Promote,
        Action::Restart,
        Action::Takeover(TakeoverKind::Full),
        Action::Takeover(TakeoverKind::EpochOnly),
    ];
    if w.window {
        out.push(Action::FinishTakeover);
    } else if w.bounds.window && !w.light {
        out.push(Action::Takeover(TakeoverKind::Window));
    }
    if w.a.epoch() > 1 {
        out.push(Action::StalePromote);
    }
    if w.boot_window {
        out.push(Action::FinishBootEnds);
    }
    // A new boot enrolls once the old one's end is recorded (until then the
    // ended boot is still named active), or before it is, while the old one
    // holds a lease and can still speak.
    let unended = w.bounds.boots > 0
        && w.boots == 0
        && !w.window
        && w.a.durable().active_boot == Some(0)
        && w.a.messages().values().any(|m| m.lease.is_some());
    if unended || w.a.durable().active_boot.is_some_and(|b| b < w.boots) {
        out.push(Action::Enroll { crash: false });
        out.push(Action::Enroll { crash: true });
    }
    if w.boots < w.bounds.boots {
        out.push(Action::EndBoot { crash: false });
        out.push(Action::EndBoot { crash: true });
        if w.bounds.window && !w.light {
            out.push(Action::EndBootWindow);
        }
    }
    if n > 1 {
        out.push(Action::Takeover(TakeoverKind::First(1)));
    }
    if w.outstanding_challenge().is_none() {
        out.push(Action::Challenge);
    }
    let last_tick = w.scenario.iter().map(|t| t.expiry).max().unwrap_or(EXPIRY);
    if w.now < last_tick {
        out.push(Action::Tick);
    }
    let stages: &[Stage] = if w.light && w.crash_ids <= 1 {
        &[Stage::Release]
    } else {
        &[Stage::Release, Stage::Journal, Stage::Audit]
    };
    let epoch = w.a.epoch();
    for id in 0..u8::try_from(n).unwrap() {
        if !w.issued[usize::from(id)] {
            for &stage in stages {
                out.push(Action::Issue { id, stage });
            }
            continue;
        }
        let m = w.a.messages()[&id];
        let crashy = usize::from(id) < w.crash_ids;
        let devices: Vec<Option<u8>> = if m.readers == Readers::Services {
            vec![None]
        } else {
            if w.light {
                vec![Some(0)]
            } else {
                vec![Some(0), Some(1)]
            }
        };
        for device in devices {
            for flavour in [
                Flavour::Plain,
                Flavour::StaleSnapshot,
                Flavour::GapOpen,
                Flavour::StaleEpoch,
                Flavour::Replay,
                Flavour::OldCounter,
                Flavour::WrongNonce,
                Flavour::NoNonce,
                Flavour::SameCounter,
                Flavour::OldNonce,
                Flavour::Other,
                Flavour::NotActive,
                Flavour::EndedBoot,
                Flavour::LongDeadline,
            ] {
                let session_level = !matches!(
                    flavour,
                    Flavour::Plain | Flavour::StaleSnapshot | Flavour::GapOpen
                );
                let enabled = match flavour {
                    Flavour::Other | Flavour::NotActive | Flavour::LongDeadline => w.bounds.others,
                    _ => w.bounds.probes,
                };
                if (session_level && (id != 0 || !enabled))
                    || (w.light && flavour != Flavour::Plain)
                {
                    continue;
                }
                if (flavour == Flavour::StaleEpoch && epoch == 1)
                    || (flavour == Flavour::EndedBoot && w.boots == 0)
                    || (flavour == Flavour::OldNonce && w.captured.is_none())
                {
                    continue;
                }
                for &stage in stages {
                    if stage != Stage::Release && (flavour != Flavour::Plain || !crashy) {
                        continue;
                    }
                    out.push(Action::Request {
                        id,
                        flavour,
                        device,
                        stage,
                    });
                }
            }
        }
        let lease = m.lease.map_or(0, |l| l.number);
        let leased = m.lease.is_some();
        let waiting = matches!(
            m.state,
            State::PendingNever | State::PendingHeld | State::Carried
        );
        let finished = matches!(m.state, State::Finished(_));
        let mut events = vec![
            Event::Expiry { now: w.now },
            Event::PermissionStopped { now: w.now },
        ];
        if let Some(extension) = m.lease.and_then(|l| l.extended_as) {
            for outcome in [Ack::Processed, Ack::StillWorking] {
                events.push(Event::Acknowledge {
                    lease: extension,
                    now: w.now,
                    outcome,
                });
            }
        }
        for digest in if finished { 1..=2 } else { 1..=1 } {
            events.push(Event::CommittedReply {
                now: w.now,
                epoch,
                boot: w.boots,
                digest,
            });
            if w.boots > 0 {
                events.push(Event::CommittedReply {
                    now: w.now,
                    epoch,
                    boot: w.boots - 1,
                    digest,
                });
            }
            if epoch > 1 {
                events.push(Event::CommittedReply {
                    now: w.now,
                    epoch: epoch - 1,
                    boot: w.boots,
                    digest,
                });
            }
        }
        if leased {
            events.push(Event::Deadline { now: w.now });
        }
        for number in 1..=m.parts {
            events.push(Event::AcceptPart { number, now: w.now });
        }
        if m.parts > 0 {
            let holder = (m.readers != Readers::Services).then_some(0);
            for part in 1..=m.parts + 1 {
                out.push(Action::Fetch {
                    id,
                    part,
                    device: holder,
                });
            }
        }
        if m.readers != Readers::Services {
            if finished {
                events.push(Event::DeviceAnswer {
                    device: 0,
                    has_right: true,
                    now: w.now,
                    digest: 2,
                });
            }
            for device in 0..2 {
                for has_right in [true, false] {
                    events.push(Event::DeviceAnswer {
                        device,
                        has_right,
                        now: w.now,
                        digest: 1,
                    });
                }
            }
        }
        // One added lock is enough here; the limit has its own tests.
        if waiting && !w.light && m.locks_added == 0 {
            events.push(Event::LockMissing {
                sender_gone_without_keeper: false,
            });
            events.push(Event::LockMissing {
                sender_gone_without_keeper: true,
            });
            events.push(Event::LockAdded);
        }
        if leased {
            for outcome in [
                Ack::Processed,
                Ack::RetryLater,
                Ack::Refused,
                Ack::StillWorking,
            ] {
                events.push(Event::Acknowledge {
                    lease,
                    now: w.now,
                    outcome,
                });
            }
        }
        // Acknowledgements for leases that are not current.
        events.push(Event::Acknowledge {
            lease: lease + 1,
            now: w.now,
            outcome: Ack::Processed,
        });
        if lease > 1 {
            events.push(Event::Acknowledge {
                lease: lease - 1,
                now: w.now,
                outcome: Ack::Processed,
            });
        }
        if w.light && m.readers == Readers::Services {
            events.retain(|e| {
                !matches!(
                    e,
                    Event::PermissionStopped { .. }
                        | Event::Acknowledge {
                            outcome: Ack::Refused | Ack::StillWorking,
                            ..
                        }
                ) && !matches!(e, Event::Acknowledge { lease: l, .. } if *l != lease)
            });
        }
        for event in events {
            for &stage in stages {
                if stage != Stage::Release && !(crashy && w.bounds.crash_events) {
                    continue;
                }
                out.push(Action::Event { id, event, stage });
            }
        }
    }
    if w.a.durable().active_boot.is_some_and(|b| b > w.boots) {
        out.retain(|a| matches!(a, Action::Tick | Action::Restart | Action::Event { .. }));
    }
    out
}

/// A property that failed, and where.
#[derive(Debug)]
struct Violation(String);

fn violation<T>(s: impl Into<String>) -> Result<T, Violation> {
    Err(Violation(s.into()))
}

fn check_state(w: &World) -> Result<(), Violation> {
    let epoch = w.a.epoch();
    if w.a.records().iter().any(|r| !r.durable) {
        return violation("P4 a receipt or disposition was released before its journal and audit");
    }
    if let Some(c) = w.a.fetch_counts().values().find(|c| **c > 3) {
        return violation(format!("a part fetched {c} times under one permit"));
    }
    // A restart finishes every takeover the epoch record implies.
    // The journal replays to exactly the messages in memory.
    if rebuild(&w.a.durable().journal).messages != *w.a.messages() {
        return violation("the journal does not replay to the messages in memory");
    }
    // Chain entries without a journal record are late replies, one per digest.
    let mut digests = HashSet::new();
    for e in w.a.durable().audit.iter().filter(|e| e.seq.is_none()) {
        match e.kind {
            AuditKind::LateReply { digest } if digests.insert(digest) => {}
            other => return violation(format!("an unexpected chain entry {other:?}")),
        }
    }
    for (id, m) in w.a.messages() {
        if m.lease.is_some() && !m.complete() {
            return violation(format!(
                "message {id}: leased before every part was accepted"
            ));
        }
        if matches!(
            m.state,
            State::PendingHeld | State::Leased | State::AwaitingReply | State::LeasedCarried
        ) && !w.window
            && m.answer_epoch.is_some_and(|e| e < epoch)
        {
            return violation(format!(
                "message {id}: the takeover to epoch {epoch} was never applied"
            ));
        }
        if let Some(k) = m.answer_key {
            let blocking = |o: &Message| match o.state {
                State::Finished(out) => matches!(out, Outcome::Answered | Outcome::Replied),
                _ => true,
            };
            let n =
                w.a.messages()
                    .values()
                    .filter(|o| o.answer_key == Some(k) && blocking(o))
                    .count();
            if n > 1 {
                return violation(format!("key {k}: {n} messages live or answered"));
            }
        }
        // One current copy: a lease belongs to the current epoch; a held
        // message was delivered to no later epoch.
        if let Some(l) = m.lease
            && ((!w.window && l.epoch != epoch)
                || !matches!(m.state, State::Leased | State::LeasedCarried))
        {
            return violation(format!(
                "P1 message {id}: lease {l:?} outside epoch {epoch}"
            ));
        }
        if matches!(m.state, State::Leased | State::LeasedCarried) != m.lease.is_some() {
            return violation(format!("P1 message {id}: lease and state disagree"));
        }
        if m.held.is_some_and(|h| h > epoch) {
            return violation(format!("P1 message {id}: held by a future epoch"));
        }
        if m.attempts > m.attempt_limit {
            return violation(format!(
                "attempts {} over limit {}",
                m.attempts, m.attempt_limit
            ));
        }
        // A boot end does not act on a message a takeover still owes.
        if !w.boot_window
            && !(w.window && owed(m, epoch))
            && m.lease.is_some()
            && m.answer_boot
                .is_some_and(|b| w.a.durable().ended_boots.contains(&b))
        {
            return violation(format!("message {id}: still leased to an ended boot"));
        }
        if !w.window
            && !w.boot_window
            && m.state == State::PendingHeld
            && m.attempts >= m.attempt_limit
            && m.answer_epoch == Some(epoch)
            && w.a
                .durable()
                .active_boot
                .is_some_and(|b| m.answer_boot != Some(b))
        {
            return violation(format!(
                "message {id}: still waiting after a new boot enrolled"
            ));
        }
        if m.supervision && m.readers == Readers::Services && m.attempts > 3 {
            return violation(format!("message {id}: supervision over three attempts"));
        }
        if m.parts > 0 && matches!(m.state, State::Carried | State::LeasedCarried) {
            return violation(format!("message {id}: a unit of result parts was carried"));
        }
        // Nothing is stuck: its expiry always finishes it.
        if !matches!(m.state, State::Finished(_))
            && !step(m, &Event::Expiry { now: m.expiry })
                .is_ok_and(|(n, _)| matches!(n.state, State::Finished(_)))
        {
            return violation(format!("message {id}: expiry cannot finish it"));
        }
        if m.device_permits.iter().any(|c| *c > 2) {
            return violation(format!("message {id}: more than two permits for a device"));
        }
        if matches!(m.state, State::Carried | State::LeasedCarried) && !m.carriable {
            return violation(format!("message {id}: carried though not eligible"));
        }
        if m.kind == Kind::Reply && matches!(m.state, State::Carried | State::LeasedCarried) {
            return violation(format!("message {id}: a reply was carried"));
        }
        if m.supervision
            && m.readers == Readers::Services
            && (m.handover_used || matches!(m.state, State::Carried | State::LeasedCarried))
        {
            return violation(format!(
                "message {id}: a supervision message took a handover"
            ));
        }
    }
    for (i, h) in w.handovers.iter().enumerate() {
        if *h > 1 {
            return violation(format!("P3 message {i}: {h} handover permits"));
        }
    }
    for (i, e) in w.extensions.iter().enumerate() {
        if *e > 1 {
            return violation(format!("message {i}: {e} extension permits"));
        }
    }
    if w.a.released().iter().any(|r| !r.durable) {
        return violation("P4 a record was released before its journal record and audit entry");
    }
    Ok(())
}

/// What a request does under a flavour: who asks, with which counter and
/// nonce, and the epoch it names.
fn request_for(w: &World, flavour: Flavour, id: u8) -> (Receive, u8, u8) {
    let epoch = if flavour == Flavour::StaleEpoch {
        w.a.epoch() - 1
    } else {
        w.a.epoch()
    };
    let (principal, boot) = match flavour {
        Flavour::Other => (1, w.boots),
        Flavour::NotActive => (0, w.boots + 1),
        Flavour::EndedBoot => (0, w.boots - 1),
        _ => (0, w.boots),
    };
    let devices = w.a.messages()[&id].readers != Readers::Services;
    let scope = (principal, boot, if devices { 0 } else { epoch });
    let used = w.used.get(&scope).copied().unwrap_or(0);
    let base = w.a.high_water(scope).max(used);
    let open = w.a.session_open(scope);
    let outstanding = w.challenge_for((principal, boot));
    let mut rx = Receive {
        principal,
        boot,
        counter: base + 1,
        nonce: if open { None } else { outstanding },
    };
    let mut asked_id = id;
    match flavour {
        Flavour::Replay => {
            if let Some(l) = w.a.latest().get(&scope) {
                rx.counter = l.asked.counter;
                rx.nonce = l.asked.nonce;
                asked_id = l.asked.id;
            } else {
                rx.counter = base;
                rx.nonce = None;
            }
        }
        Flavour::SameCounter => {
            rx.counter = used;
            if open {
                rx.nonce = Some(NO_SUCH_NONCE);
            }
            // It must not be an exact repeat.
            if w.a.latest().get(&scope).is_some_and(|l| {
                (l.asked.id, l.asked.counter, l.asked.nonce) == (id, rx.counter, rx.nonce)
            }) {
                rx.nonce = rx.nonce.map_or(Some(NO_SUCH_NONCE), |_| None);
            }
        }
        Flavour::OldCounter => rx.counter = base.saturating_sub(1),
        Flavour::WrongNonce => rx.nonce = Some(NO_SUCH_NONCE),
        Flavour::NoNonce => rx.nonce = None,
        Flavour::OldNonce => rx.nonce = w.captured,
        _ => {}
    }
    (rx, epoch, asked_id)
}

/// Whether the message's latest permit went to a boot recorded as ended.
fn ended_boot(w: &World, m: &Message) -> bool {
    m.answer_boot
        .is_some_and(|b| w.a.durable().ended_boots.contains(&b))
}

/// Whether a takeover still owes this message its transition.
fn owed(m: &Message, epoch: u8) -> bool {
    matches!(
        m.state,
        State::PendingHeld | State::Leased | State::AwaitingReply | State::LeasedCarried
    ) && m.answer_epoch.is_some_and(|e| e < epoch)
}

/// Whether a takeover could still carry it, as the table words it.
fn carriable_by_takeover(m: &Message) -> bool {
    m.carriable && m.parts == 0 && !m.handover_used
}

/// What the table requires of a takeover, stated here independently.
fn after_takeover(m: &Message, after: &Message) -> bool {
    let supervision = m.supervision && m.readers == Readers::Services;
    match m.state {
        State::PendingNever | State::Carried | State::Finished(_) => after == m,
        _ if supervision => matches!(
            after.state,
            State::PendingNever | State::Finished(Outcome::GivenUp)
        ),
        State::LeasedCarried => after.state == State::Finished(Outcome::GivenUp),
        _ if carriable_by_takeover(m) => after.state == State::Carried,
        State::AwaitingReply if m.handover_used => after.state == State::Finished(Outcome::GivenUp),
        _ => after.state == State::Finished(Outcome::Unavailable),
    }
}

/// Outcomes the rules require, checked on the transition just taken.
fn required(
    w: &World,
    n: &World,
    action: Action,
    before: &BTreeMap<u8, Message>,
) -> Result<(), Violation> {
    let epoch = w.a.epoch();
    let crashed = matches!(
        action,
        Action::Restart
            | Action::EndBoot { crash: true }
            | Action::Enroll { crash: true }
            | Action::Takeover(TakeoverKind::EpochOnly | TakeoverKind::First(_))
    ) || matches!(
        action,
        Action::Event { stage, .. } | Action::Request { stage, .. } | Action::Issue { stage, .. }
            if stage != Stage::Release
    );
    for (id, m) in before {
        let after = n.a.messages()[id];
        let finished = matches!(m.state, State::Finished(_));
        // Every finish releases its disposition, unless a crash lost it.
        if let State::Finished(outcome) = after.state
            && !finished
            && !crashed
            && !n.a.records()[w.a.records().len()..]
                .iter()
                .any(|r| r.id == *id && r.record == Record::Disposition(outcome))
        {
            return violation("a finished message released no disposition");
        }
        let boot_ended = m.lease.is_some() && ended_boot(n, m);
        // Between the epoch record and its transition only expiry and a
        // permission stop act.
        let may_act = matches!(
            action,
            Action::FinishTakeover
                | Action::Restart
                | Action::Takeover(_)
                | Action::Event {
                    event: Event::Expiry { .. }
                        | Event::PermissionStopped { .. }
                        | Event::CommittedReply { .. },
                    ..
                }
        ) || crashed;
        if w.window && owed(m, epoch) && !may_act && after != *m {
            return violation("a message changed between the epoch record and its takeover");
        }
        // A takeover leaves exactly what the table says, after any boot end
        // recorded before it.
        if matches!(
            action,
            Action::Takeover(TakeoverKind::Full | TakeoverKind::EpochOnly)
        ) && n.a.epoch() != epoch
            && !w.window
        {
            let mut first = if boot_ended {
                step(m, &Event::BootEnd).map_or(*m, |(m, _)| m)
            } else {
                *m
            };
            // So does an enrollment: it was written before the epoch record.
            if w.a
                .durable()
                .active_boot
                .is_some_and(|b| m.answer_boot != Some(b))
            {
                first = step(&first, &Event::NewBoot).map_or(first, |(m, _)| m);
            }
            if !after_takeover(&first, &after) {
                return violation(format!(
                    "message {id}: a takeover left {:?} from {:?}",
                    after.state, first.state
                ));
            }
        }
        // A lapse, a boot end or a second still-working does not give up what a
        // takeover could carry.
        let lapse = matches!(
            action,
            Action::Event {
                event: Event::Deadline { .. }
                    | Event::Acknowledge {
                        outcome: Ack::StillWorking,
                        ..
                    },
                ..
            } | Action::EndBoot { .. }
                | Action::FinishBootEnds
        );
        if lapse
            && m.state == State::Leased
            && carriable_by_takeover(m)
            && m.standby_enrolled
            && !m.supervision
            && n.a.epoch() == epoch
            && n.a.durable().active_boot == m.answer_boot
            && after.state == State::Finished(Outcome::GivenUp)
        {
            return violation("a message a takeover could carry was given up");
        }
        // A boot end leaves a message awaiting its reply.
        // (A crash inside a takeover window also applies the owed takeover.)
        if matches!(action, Action::EndBoot { .. } | Action::FinishBootEnds)
            && !(w.window && owed(m, epoch))
            && m.state == State::AwaitingReply
            && after.state != State::AwaitingReply
        {
            return violation("a boot end changed a message awaiting its reply");
        }
    }
    if let Action::Event {
        id,
        event,
        stage: Stage::Release,
    } = action
    {
        let m = before[&id];
        let after = n.a.messages()[&id];
        let out_of_reach = (w.window && owed(&m, epoch)) || ended_boot(w, &m);
        match event {
            Event::Acknowledge {
                lease,
                now,
                outcome,
            } if m.lease.is_some_and(|l| {
                (l.number == lease || l.extended_as == Some(lease))
                    && now < l.deadline + m.doubt_margin
            }) && now < m.expiry
                && !out_of_reach =>
            {
                let l = m.lease.unwrap();
                let call = m.kind == Kind::Call && m.reply_allowed;
                let ok = match outcome {
                    Ack::Processed if call => after.state == State::AwaitingReply,
                    Ack::Processed => after.state == State::Finished(Outcome::Processed),
                    Ack::Refused => after.state == State::Finished(Outcome::DeadLettered),
                    Ack::RetryLater => {
                        let spent = m.state == State::LeasedCarried
                            || m.attempts >= m.attempt_limit
                            || (m.supervision && m.readers == Readers::Services && m.attempts >= 3);
                        spent == (after.state == State::Finished(Outcome::GivenUp))
                    }
                    // Naming the extension, or with it spent, is the second time.
                    Ack::StillWorking => {
                        let second = l.extended_as == Some(lease)
                            || (m.extension == Extension::Used && l.extended_as.is_none());
                        !second || after != m
                    }
                };
                if !ok {
                    return violation(format!(
                        "an acknowledgement {outcome:?} left {:?} from {:?}",
                        after.state, m.state
                    ));
                }
            }
            Event::CommittedReply {
                now,
                epoch: e,
                boot,
                ..
            } if m.readers == Readers::Services
                && m.reply_allowed
                && m.answer_epoch == Some(e)
                && e == epoch
                && m.answer_boot == Some(boot)
                && now < m.expiry
                && matches!(
                    m.state,
                    State::Leased
                        | State::LeasedCarried
                        | State::PendingHeld
                        | State::AwaitingReply
                )
                && after.state != State::Finished(Outcome::Replied) =>
            {
                return violation("a reply the table accepts was refused");
            }
            Event::LockMissing {
                sender_gone_without_keeper: true,
            } if !matches!(m.state, State::Finished(_))
                && !(w.window && owed(&m, epoch))
                && matches!(
                    m.state,
                    State::PendingNever | State::PendingHeld | State::Carried
                )
                && after.state != State::Finished(Outcome::Unavailable) =>
            {
                return violation("a missing lock with the sender gone did not end it");
            }
            _ => {}
        }
    }
    Ok(())
}

fn apply(w: &World, action: Action) -> Result<World, Violation> {
    let mut n = w.clone();
    let epoch = w.a.epoch();
    let before: BTreeMap<u8, Message> = w.a.messages().clone();
    let released_before = w.a.released().len();
    match action {
        Action::Tick => n.now += 1,
        Action::Promote => {
            n.a.promote(epoch, w.boots).unwrap();
            n.promoted = true;
        }
        Action::StalePromote => {
            if n.a.promote(epoch - 1, w.boots).is_ok() && !w.a.promoted() {
                return violation("a stale confirmation promoted a newer epoch");
            }
        }
        Action::FinishTakeover => {
            n.a.finish_takeover(None);
            n.window = false;
        }
        Action::Enroll { crash } => {
            let boot = if w.a.durable().active_boot == Some(w.boots) {
                w.boots + 1
            } else {
                w.boots
            };
            if crash {
                n.a.begin_enroll(boot).unwrap();
                let durable = n.a.clone().crash();
                n.restarted(durable);
            } else {
                n.a.enroll(boot).unwrap();
            }
        }
        Action::FinishBootEnds => {
            n.a.finish_boot_ends(None);
            n.boot_window = false;
        }
        Action::EndBoot { .. } | Action::EndBootWindow => {
            match action {
                Action::EndBoot { crash: true } => {
                    n.a.begin_end_boot(w.boots);
                    let durable = n.a.clone().crash();
                    n.restarted(durable);
                }
                Action::EndBootWindow => {
                    n.a.begin_end_boot(w.boots);
                    n.boot_window = true;
                }
                _ => {
                    n.a.end_boot(w.boots);
                    n.boot_window = false;
                }
            }
            n.boots += 1;
            n.open.retain(|s| s.1 != w.boots || s.2 == 0);
        }
        Action::Restart => n.restarted(w.a.clone().crash()),
        Action::Challenge => {
            n.a.challenge(0, w.boots);
        }
        Action::Takeover(kind) => {
            if epoch < w.max_epoch {
                match kind {
                    TakeoverKind::Full => {
                        n.a.takeover().unwrap();
                        n.window = false;
                    }
                    TakeoverKind::EpochOnly => {
                        n.a.begin_takeover().unwrap();
                        let durable = n.a.clone().crash();
                        n.restarted(durable);
                    }
                    TakeoverKind::First(k) => {
                        n.a.begin_takeover().unwrap();
                        n.a.finish_takeover(Some(k));
                        let durable = n.a.clone().crash();
                        n.restarted(durable);
                    }
                    TakeoverKind::Window => {
                        n.a.begin_takeover().unwrap();
                        n.window = true;
                    }
                }
            }
        }
        Action::Issue { id, stage } => {
            // Refused while another message holds the same answer key.
            let accepted =
                n.a.accept_until(id, w.scenario[usize::from(id)], stage)
                    .is_ok();
            if accepted && stage >= Stage::Journal {
                n.issued[usize::from(id)] = true;
            }
        }
        Action::Fetch { id, part, device } => {
            let m = w.a.messages()[&id];
            if n.a.fetch(id, part, w.now, device).is_ok() {
                let deadline = match device {
                    None => m.lease.map(|l| l.deadline),
                    Some(d) => Some(m.device_deadlines[usize::from(d)]),
                };
                let live = !matches!(m.state, State::Finished(_))
                    && deadline.is_some_and(|d| w.now < d)
                    && w.now < m.expiry;
                if !live || part == 0 || part > m.parts {
                    return violation("a part was fetched without a live permit or out of range");
                }
                if w.window && m.answer_epoch.is_some_and(|e| e < epoch) {
                    return violation("a part was fetched under a permit of an old epoch");
                }
                if device.is_none() && ended_boot(w, &m) {
                    return violation("a part was fetched by a boot that ended");
                }
            }
        }
        Action::Request {
            id,
            flavour,
            device,
            stage,
        } => {
            let (mut rx, req_epoch, id) = request_for(w, flavour, id);
            let devices = w.a.messages()[&id].readers != Readers::Services;
            let scope = (rx.principal, rx.boot, if devices { 0 } else { req_epoch });
            let was_open = w.open.contains(&scope);
            let outstanding = w.challenge_for((rx.principal, rx.boot));
            let m = w.a.messages()[&id];
            let length = if flavour == Flavour::LongDeadline {
                2 * LEASE
            } else {
                LEASE
            };
            let mut p = PermitRequest::at(req_epoch, w.now, w.now + length);
            p.snapshot_stale = flavour == Flavour::StaleSnapshot;
            p.sequence_gap_open = flavour == Flavour::GapOpen;
            p.device = device;
            if flavour == Flavour::Replay
                && let Some(l) = w.a.latest().get(&scope)
            {
                p.device = l.asked.device;
            }
            // Someone the message is not for, holding a challenge of its own so
            // that only the recipient rule stands in the way. A device is known
            // by its device number alone, so neither makes it someone else.
            if matches!(flavour, Flavour::Other | Flavour::NotActive) && !devices {
                rx.nonce = Some(n.a.challenge(rx.principal, rx.boot));
                let seen = |a: &Authority| {
                    (
                        a.durable().clone(),
                        a.high_waters().clone(),
                        a.latest().clone(),
                        a.challenges(),
                    )
                };
                let before_request = seen(&n.a);
                if n.a
                    .request_until(id, rx, p, stage)
                    .is_ok_and(|o| !o.is_empty())
                {
                    return violation("a permit went to someone the message is not for");
                }
                if seen(&n.a) != before_request {
                    return violation("a request from someone else changed state");
                }
                return Ok(w.clone());
            }
            let result = n.a.request_until(id, rx, p, stage);
            let answered = !matches!(
                result,
                Err(Refusal::WrongEpoch
                    | Refusal::NotPromoted
                    | Refusal::BootEnded
                    | Refusal::Unauthorized
                    | Refusal::NoChallenge
                    | Refusal::StaleCounter)
            );
            if answered && stage == Stage::Release {
                let e = n.used.entry(scope).or_insert(0);
                *e = (*e).max(rx.counter);
            }
            let replay = flavour == Flavour::Replay;
            // A journaled permit has consumed its counter, released or not.
            if result.is_ok() && stage != Stage::Release {
                n.last.insert(scope, rx.counter);
            }
            if let Ok(out) = result {
                for r in &out {
                    let i = usize::from(id);
                    if flavour == Flavour::StaleSnapshot {
                        return violation("a permit was issued on a stale snapshot");
                    }
                    if !devices
                        && (flavour == Flavour::StaleEpoch || r.epoch != epoch || !w.promoted)
                    {
                        return violation(
                            "P1 a permit went to a copy that is not current and promoted",
                        );
                    }
                    if r.device.is_none()
                        && (rx.principal != m.recipient
                            || w.a.durable().active_boot != Some(rx.boot))
                    {
                        return violation("a permit went to someone the message is not for");
                    }
                    if flavour == Flavour::EndedBoot && !devices {
                        return violation("a permit to a boot that ended");
                    }
                    if flavour == Flavour::SameCounter {
                        return violation("a permit for a counter already used");
                    }
                    if replay {
                        let current = !matches!(m.state, State::Finished(_))
                            && (r.device.is_some()
                                || m.lease.is_some_and(|l| l.deadline == r.deadline));
                        if !current {
                            return violation("a repeat returned a permit that is not current");
                        }
                        if w.now >= m.expiry {
                            return violation("a repeat released a permit at or after the expiry");
                        }
                        continue;
                    }
                    if !was_open && (rx.nonce.is_none() || rx.nonce != outstanding) {
                        return violation("a permit after a restart without the challenge");
                    }
                    if flavour == Flavour::OldNonce && !was_open {
                        return violation("a captured first request drew a permit");
                    }
                    if rx.counter <= w.used.get(&scope).copied().unwrap_or(0) {
                        return violation("a permit for a counter that did not exceed the highest");
                    }
                    if w.now >= m.expiry || r.deadline > m.expiry {
                        return violation("a permit at or past the expiry");
                    }
                    if flavour == Flavour::GapOpen && m.leases_issued == 0 && r.device.is_none() {
                        return violation("a permit while an earlier sequence was open");
                    }
                    let waiting = matches!(
                        m.state,
                        State::PendingNever | State::PendingHeld | State::Carried
                    );
                    if waiting && m.lock == Lock::Missing {
                        return violation("a permit while the lock was missing");
                    }
                    if let Some(d) = r.device {
                        if m.reader_mask & (1 << d) == 0 {
                            return violation("a permit to a device that is not a reader");
                        }
                        if m.readers == Readers::DeviceApproval && r.deadline != m.expiry {
                            return violation("an approval permit that ends before its core");
                        }
                    } else if r.extension {
                        n.extensions[i] += 1;
                        if m.lease.map(|l| l.number) != Some(w.offers[i]) {
                            return violation(
                                "an extension without a still-working acknowledgement on this lease",
                            );
                        }
                        if m.answer_boot != Some(rx.boot) {
                            return violation("an extension went to another boot");
                        }
                        if m.lease
                            .is_some_and(|l| w.now >= l.deadline + m.doubt_margin)
                        {
                            return violation("an extension after the lease lapsed");
                        }
                    } else {
                        if m.held.is_some_and(|h| h != epoch) {
                            return violation("a held message was permitted to another epoch");
                        }
                        if w.doubtful[i] {
                            return violation("work that is not safe to repeat was redelivered");
                        }
                        if w.handovers[i] > 0 {
                            return violation("a carried message was delivered again");
                        }
                        if r.attempt == HANDOVER_ATTEMPT {
                            n.handovers[i] += 1;
                        }
                    }
                    if !was_open {
                        n.captured = rx.nonce;
                    }
                    n.last.insert(scope, rx.counter);
                    n.open.insert(scope);
                }
            }
        }
        Action::Event { id, event, stage } => {
            let m = w.a.messages()[&id];
            let out = n.a.apply_until(id, event, stage);
            let accepted = out.is_ok() && stage == Stage::Release;
            let after = n.a.messages()[&id];
            let finished = matches!(m.state, State::Finished(_));
            let stale = w.window && m.answer_epoch.is_some_and(|e| e < epoch);
            match event {
                Event::Acknowledge { lease, now, .. } if accepted && after != m => {
                    let current = m.lease.is_some_and(|l| {
                        (l.number == lease || l.extended_as == Some(lease))
                            && now < l.deadline + m.doubt_margin
                    });
                    if !current {
                        return violation(
                            "an acknowledgement was accepted for a lease that is not current",
                        );
                    }
                    if now >= m.expiry {
                        return violation("an acknowledgement won at or after the expiry");
                    }
                    if stale {
                        return violation("an acknowledgement under a permit of an old epoch");
                    }
                    if ended_boot(w, &m) {
                        return violation("an acknowledgement from a boot that ended");
                    }
                }
                Event::Deadline { now } if accepted && after != m => {
                    if m.lease.is_some_and(|l| now < l.deadline + m.doubt_margin) {
                        return violation("a deadline acted before the doubt margin passed");
                    }
                }
                Event::Expiry { now } if accepted && !finished && now < m.expiry => {
                    return violation("a message expired before its time");
                }
                Event::CommittedReply {
                    now,
                    epoch: e,
                    boot,
                    digest,
                } if stage == Stage::Release => {
                    if finished {
                        if m.reply == Some(digest) {
                            if out.is_err() {
                                return violation("a retry of the committed reply was refused");
                            }
                        } else if out != Err(Refusal::LateReply)
                            || !n.a.late_replies().contains(&digest)
                        {
                            return violation("a late reply was not refused and audited");
                        }
                    } else if accepted && after != m {
                        if !m.reply_allowed {
                            return violation("a reply was accepted where none is allowed");
                        }
                        if m.answer_boot != Some(boot) {
                            return violation("a reply for a permit of another boot was accepted");
                        }
                        if m.answer_epoch != Some(e) || e != epoch {
                            return violation("a reply for a permit of another epoch was accepted");
                        }
                        if now >= m.expiry || m.state == State::Carried {
                            return violation(
                                "a reply was accepted that the message could not take",
                            );
                        }
                    }
                }
                Event::DeviceAnswer {
                    device,
                    has_right,
                    now,
                    ..
                } if accepted && after != m => {
                    let live = m.device_deadlines[usize::from(device)] > now;
                    if !has_right || !live || now >= m.expiry {
                        return violation("a device answered without a live permit or the right");
                    }
                }
                Event::AcceptPart { now, .. } if accepted && after != m && now >= m.expiry => {
                    return violation("a part was accepted at or after expiry");
                }
                Event::PermissionStopped { now } if accepted && !finished => {
                    let want = if now >= m.expiry {
                        Outcome::Expired
                    } else {
                        Outcome::PermissionStopped
                    };
                    if after.state != State::Finished(want) {
                        return violation(
                            "permission stopped was decided from a flag, not the time",
                        );
                    }
                }
                _ => {}
            }
            // A lease that ended with the work possibly done.
            let may_have_run = matches!(
                event,
                Event::Deadline { .. }
                    | Event::Acknowledge {
                        outcome: Ack::StillWorking,
                        ..
                    }
            );
            if may_have_run
                && m.lease.is_some()
                && after.lease.is_none()
                && !m.safe_to_repeat
                && !m.supervision
            {
                n.doubtful[usize::from(id)] = true;
            }
            // An offer made durable, even by a transition that then crashed.
            if let (
                Some(l),
                Event::Acknowledge {
                    outcome: Ack::StillWorking,
                    ..
                },
            ) = (m.lease, event)
                && m.extension != Extension::Offered
                && after.extension == Extension::Offered
            {
                n.offers[usize::from(id)] = l.number;
            }
        }
    }
    // A transition that stopped part-way is a crash: the authority restarts.
    if let Action::Request { stage, .. } | Action::Event { stage, .. } | Action::Issue { stage, .. } =
        action
        && stage != Stage::Release
    {
        let durable = n.a.clone().crash();
        n.restarted(durable);
    }
    if n.a.epoch() != epoch {
        n.promoted = false;
    }
    if n.a.promoted() != n.promoted {
        return violation("promotion does not follow from the history");
    }
    required(w, &n, action, &before)?;
    // A boot-end transition, whenever it runs, leaves work that may have run.
    if !matches!(action, Action::Event { .. }) {
        for (id, m) in &before {
            let followed = m.lease.is_some()
                && n.a.messages()[id].lease.is_none()
                && m.answer_boot
                    .is_some_and(|b| n.a.durable().ended_boots.contains(&b));
            if followed && !m.safe_to_repeat && !m.supervision {
                n.doubtful[usize::from(*id)] = true;
            }
        }
    }
    // P2: a finished message never changes and never gets a permit.
    for (i, m) in &before {
        if matches!(m.state, State::Finished(_)) && n.a.messages().get(i) != Some(m) {
            return violation(format!("P2 message {i}: a finished message changed"));
        }
    }
    // A replayed request returns the permit already issued; it is not a new one.
    let replay = matches!(
        action,
        Action::Request {
            flavour: Flavour::Replay,
            ..
        }
    );
    if !replay
        && n.a.released().len() > released_before
        && n.a.released()[released_before..].iter().any(|r| {
            before
                .get(&r.id)
                .is_some_and(|m| matches!(m.state, State::Finished(_)))
        })
    {
        return violation("P2 a permit was released for a finished message");
    }
    Ok(n)
}

fn explore(rules: Rules, scenario: &[Terms], max_epoch: u8) -> Result<usize, Violation> {
    explore_with(rules, scenario, scenario.len(), max_epoch, 1, DELIVERY)
}

/// As `explore`, with messages from `late_from` on issued by an action and
/// crash stages for the first `crash_ids` messages.
fn explore_with(
    rules: Rules,
    scenario: &[Terms],
    late_from: usize,
    max_epoch: u8,
    crash_ids: usize,
    bounds: Bounds,
) -> Result<usize, Violation> {
    let (states, found) = search(
        rules,
        scenario,
        late_from,
        max_epoch,
        crash_ids,
        bounds,
        usize::MAX,
    );
    found.map_or(Ok(states), Err)
}

/// The breadth-first search, stopping at the first violation or once `cap`
/// states are known. Returns how many were, and the violation.
fn search(
    rules: Rules,
    scenario: &[Terms],
    late_from: usize,
    max_epoch: u8,
    crash_ids: usize,
    bounds: Bounds,
    cap: usize,
) -> (usize, Option<Violation>) {
    let mut start = World::new(rules, scenario, late_from, max_epoch);
    start.crash_ids = crash_ids;
    start.bounds = bounds;
    let mut seen: HashSet<Key> = HashSet::new();
    let mut queue = VecDeque::new();
    if let Err(v) = check_state(&start) {
        return (0, Some(v));
    }
    seen.insert(start.key());
    queue.push_back(start);
    while let Some(w) = queue.pop_front() {
        for action in actions(&w) {
            // Every state is checked as it is produced, not only when first seen.
            let next = match apply(&w, action).and_then(|n| check_state(&n).map(|()| n)) {
                Ok(next) => next,
                Err(v) => return (seen.len(), Some(v)),
            };
            if seen.insert(next.key()) {
                queue.push_back(next);
            }
        }
        if seen.len() >= cap {
            break;
        }
    }
    (seen.len(), None)
}

fn call() -> Terms {
    Terms {
        expiry: EXPIRY,
        attempt_limit: 3,
        ..Terms::call()
    }
}

fn cast() -> Terms {
    Terms {
        kind: Kind::Cast,
        reply_allowed: false,
        ..call()
    }
}

fn unsafe_call() -> Terms {
    Terms {
        safe_to_repeat: false,
        carriable: false,
        ..call()
    }
}

fn supervision() -> Terms {
    Terms {
        supervision: true,
        ..cast()
    }
}

fn reply() -> Terms {
    Terms {
        kind: Kind::Reply,
        reply_allowed: false,
        ..call()
    }
}

fn device(approval: bool) -> Terms {
    Terms {
        readers: if approval {
            Readers::DeviceApproval
        } else {
            Readers::DeviceQuestion
        },
        ..call()
    }
}

fn unit(parts: u8) -> Terms {
    Terms {
        parts,
        attempt_limit: 2,
        ..call()
    }
}

fn keyed() -> Terms {
    Terms {
        kind: Kind::Cast,
        supervision: true,
        reply_allowed: false,
        readers: Readers::DeviceApproval,
        answer_key: Some(1),
        ..call()
    }
}

fn scenarios() -> Vec<Vec<Terms>> {
    // All but the first run to a shorter expiry, so the clock has fewer ticks.
    let short = |t: Terms| Terms {
        expiry: 3,
        attempt_limit: t.attempt_limit.min(2),
        ..t
    };
    vec![
        vec![Terms {
            attempt_limit: 2,
            ..call()
        }],
        vec![short(cast())],
        vec![short(unsafe_call())],
        // A limit above the supervision cap.
        vec![Terms {
            attempt_limit: 4,
            ..short(supervision())
        }],
        vec![short(Terms {
            supervision: true,
            attempt_limit: 2,
            ..call()
        })],
        vec![short(reply())],
        vec![short(device(false))],
        vec![short(device(true))],
        vec![short(Terms {
            attempt_limit: 1,
            ..call()
        })],
        vec![short(unit(1))],
        vec![short(keyed())],
    ]
}

/// Scenarios that need a third epoch, and a message issued during the run.
fn takeover_twice() -> Vec<Terms> {
    vec![Terms {
        expiry: 3,
        attempt_limit: 1,
        ..call()
    }]
}

fn pairs() -> Vec<Vec<Terms>> {
    let two = |t: Terms| Terms {
        attempt_limit: 1,
        expiry: 2,
        capability_expiry: 2,
        ..t
    };
    vec![
        vec![two(call()), two(supervision())],
        vec![two(cast()), two(reply())],
    ]
}

/// Indexes into `scenarios()` of the searches left out of every change: all but
/// the unsafe call, the call with one attempt and the unit of parts.
const LARGE: [usize; 8] = [0, 1, 3, 4, 5, 6, 7, 10];

fn the_scenarios_hold(large: bool) {
    let mut total = 0;
    for (i, s) in scenarios().into_iter().enumerate() {
        if LARGE.contains(&i) != large {
            continue;
        }
        // The first call and the unit of parts also run the takeover window.
        let bounds = if i == 0 || s[0].parts > 0 {
            DELIVERY
        } else {
            SETTLED
        };
        match explore_with(all_rules(), &s, s.len(), 2, 1, bounds) {
            Ok(n) => {
                println!(
                    "states explored: {n:>7}  scenario {i}: {:?}",
                    s.iter()
                        .map(|t| (t.kind, t.supervision, t.readers))
                        .collect::<Vec<_>>()
                );
                total += n;
            }
            Err(v) => panic!("violation: {}", v.0),
        }
    }
    println!("states explored in total: {total}");
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release only: too slow unoptimised")]
fn the_properties_hold_in_the_small_scenarios() {
    the_scenarios_hold(false);
}

#[test]
#[ignore = "slow: run by the scheduled security job with --ignored"]
fn the_properties_hold_in_the_large_scenarios() {
    the_scenarios_hold(true);
}

fn hold(name: &str, scenario: &[Terms], late_from: usize, epochs: u8, bounds: Bounds) {
    let n = explore_with(all_rules(), scenario, late_from, epochs, 1, bounds)
        .unwrap_or_else(|v| panic!("violation: {}", v.0));
    println!("states explored: {n:>7}  scenario: {name}");
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release only: too slow unoptimised")]
fn the_request_rules_hold_under_every_probe() {
    let probed = Terms {
        expiry: 3,
        attempt_limit: 2,
        ..call()
    };
    hold("request probes", &[probed], 1, 2, REQUESTS);
    hold("another principal, long deadlines", &[probed], 1, 2, OTHERS);
}

#[test]
#[ignore = "slow: run by the scheduled security job with --ignored"]
fn the_request_rules_hold_for_a_device() {
    // A device shares no boot numbering with the guest.
    let to_device = Terms {
        expiry: 2,
        capability_expiry: 2,
        attempt_limit: 1,
        ..device(false)
    };
    hold("device probes", &[to_device], 1, 1, REQUESTS);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release only: too slow unoptimised")]
fn the_properties_hold_across_two_takeovers_and_a_late_issue() {
    hold("two takeovers", &takeover_twice(), 1, 3, SETTLED);
    hold("issued late", &takeover_twice(), 0, 2, SETTLED);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release only: too slow unoptimised")]
fn one_answer_per_key_holds_across_two_approvals() {
    let two = Terms {
        expiry: 2,
        capability_expiry: 2,
        ..keyed()
    };
    let n = explore_with(all_rules(), &[two, two], 1, 2, 2, PAIR)
        .unwrap_or_else(|v| panic!("violation: {}", v.0));
    println!("states explored: {n:>7}  scenario: two approvals, one key");
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release only: too slow unoptimised")]
fn the_properties_hold_with_two_messages_in_one_mailbox() {
    for s in pairs() {
        // Crash stages for both messages: a crash during the second one's
        // transition is a different history from a crash during the first's.
        let n = explore_with(all_rules(), &s, s.len(), 2, 2, PAIR)
            .unwrap_or_else(|v| panic!("violation: {}", v.0));
        println!(
            "states explored: {n:>7}  scenario: 2 messages {:?}",
            s.iter()
                .map(|t| (t.kind, t.supervision))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
#[ignore = "slow: run by the scheduled security job with --ignored"]
fn the_properties_hold_across_three_epochs() {
    let call = Terms {
        expiry: 3,
        attempt_limit: 2,
        ..call()
    };
    let n = explore(all_rules(), &[call], 3).unwrap_or_else(|v| panic!("violation: {}", v.0));
    println!("states explored: {n:>7}  scenario: call, three epochs");
}

/// Each rule removed in turn, and a scenario that exercises it.
#[cfg(feature = "test-support")]
fn mutations() -> Vec<(&'static str, Rules, Vec<Terms>, u8)> {
    let all = Rules::ALL;
    macro_rules! off {
        ($name:literal, $field:ident, $scenario:expr, $epochs:expr) => {
            (
                $name,
                Rules {
                    $field: false,
                    ..all
                },
                $scenario,
                $epochs,
            )
        };
    }
    vec![
        off!(
            "finished_blocks_permits",
            finished_blocks_permits,
            vec![cast()],
            2
        ),
        off!("takeover_ends_lease", takeover_ends_lease, vec![call()], 2),
        off!("one_handover", one_handover, vec![call()], 3),
        off!("attempt_limit", attempt_limit, vec![call()], 2),
        off!("one_extension", one_extension, vec![call()], 2),
        off!("stale_snapshot", stale_snapshot, vec![call()], 2),
        off!("current_lease_only", current_lease_only, vec![call()], 2),
        off!("carry_needs_gate", carry_needs_gate, vec![unsafe_call()], 2),
        off!(
            "carry_needs_gate (reply)",
            carry_needs_gate,
            vec![reply()],
            2
        ),
        off!("device_limit", device_limit, vec![device(false)], 2),
        off!("write_ahead", write_ahead, vec![call()], 2),
        off!("audit_permits", audit_permits, vec![call()], 2),
        off!("ordering_gap", ordering_gap, vec![call()], 2),
        off!("lock_needed", lock_needed, vec![call()], 2),
        off!(
            "recovery_completes_audit",
            recovery_completes_audit,
            vec![call()],
            2
        ),
        off!(
            "recovery_completes_takeover",
            recovery_completes_takeover,
            vec![call()],
            2
        ),
        off!(
            "fresh_nonce_after_restart",
            fresh_nonce_after_restart,
            vec![call()],
            2
        ),
        off!("counter_monotonic", counter_monotonic, vec![call()], 2),
        off!("promoted_only", promoted_only, vec![call()], 2),
        off!("parts_complete", parts_complete, vec![unit(1)], 2),
        off!("answer_needs_permit", answer_needs_permit, vec![keyed()], 2),
        off!("answer_needs_right", answer_needs_right, vec![keyed()], 2),
        off!("reply_epoch", reply_epoch, vec![call()], 2),
        off!("reply_boot", reply_boot, vec![call()], 2),
        off!(
            "one_answer_per_key",
            one_answer_per_key,
            vec![keyed(), keyed()],
            2
        ),
        off!("fetch_needs_lease", fetch_needs_lease, vec![unit(1)], 2),
        off!("fetch_limit", fetch_limit, vec![unit(1)], 2),
        off!("lapsed_lease", lapsed_lease, vec![call()], 2),
        off!("extension_boot", extension_boot, vec![call()], 2),
        off!("fetch_live", fetch_live, vec![unit(1)], 2),
        off!("old_permit_dead", old_permit_dead, vec![call()], 2),
        off!(
            "finished_before_epoch",
            finished_before_epoch,
            vec![call()],
            2
        ),
        off!("reply_retry", reply_retry, vec![call()], 2),
        off!("ack_before_expiry", ack_before_expiry, vec![call()], 2),
        off!(
            "repeat_whole_request",
            repeat_whole_request,
            vec![call()],
            2
        ),
        off!("repeat_current_only", repeat_current_only, vec![call()], 2),
        off!(
            "counter_used_when_refused",
            counter_used_when_refused,
            vec![call()],
            2
        ),
        off!("ended_boot_refused", ended_boot_refused, vec![call()], 2),
        off!(
            "recovery_completes_boot_end",
            recovery_completes_boot_end,
            vec![call()],
            2
        ),
        off!(
            "recovery_keeps_counter",
            recovery_keeps_counter,
            vec![call()],
            2
        ),
        off!(
            "challenge_never_repeats",
            challenge_never_repeats,
            vec![call()],
            2
        ),
        off!("parts_never_carried", parts_never_carried, vec![unit(1)], 2),
        off!("promote_names_epoch", promote_names_epoch, vec![call()], 3),
        off!(
            "permit_before_expiry",
            permit_before_expiry,
            vec![call()],
            2
        ),
        off!(
            "repeat_needs_safe",
            repeat_needs_safe,
            vec![unsafe_call()],
            2
        ),
        off!(
            "deadline_waits_margin",
            deadline_waits_margin,
            vec![call()],
            2
        ),
        off!("carried_once", carried_once, vec![call()], 2),
        off!("expiry_when_due", expiry_when_due, vec![call()], 2),
        off!(
            "supervision_cap",
            supervision_cap,
            vec![Terms {
                attempt_limit: 8,
                ..supervision()
            }],
            2
        ),
        off!("held_epoch", held_epoch, vec![call()], 2),
        off!("reply_allowed", reply_allowed, vec![cast()], 2),
        off!("recipient_only", recipient_only, vec![call()], 2),
        off!("ended_permit_dead", ended_permit_dead, vec![call()], 2),
        off!(
            "window_blocks_transitions",
            window_blocks_transitions,
            vec![call()],
            2
        ),
        off!(
            "records_apply_in_order",
            records_apply_in_order,
            vec![unsafe_call()],
            2
        ),
        off!("hold_for_takeover", hold_for_takeover, vec![call()], 2),
        off!(
            "new_boot_gives_up_waiting",
            new_boot_gives_up_waiting,
            vec![Terms {
                attempt_limit: 1,
                ..call()
            }],
            2
        ),
        off!(
            "used_extension_is_second",
            used_extension_is_second,
            vec![call()],
            2
        ),
        off!("repeat_unexpired", repeat_unexpired, vec![call()], 2),
    ]
}

/// The delivery scenarios themselves, not a scenario chosen for the rule, must
/// notice each of these.
#[cfg(feature = "test-support")]
#[test]
#[ignore = "slow: run by the scheduled security job with --ignored"]
fn the_default_scenarios_catch_the_delivery_rules() {
    let named = [
        "permit_before_expiry",
        "repeat_needs_safe",
        "deadline_waits_margin",
        "carried_once",
        "expiry_when_due",
        "supervision_cap",
        "held_epoch",
        "reply_allowed",
    ];
    let mut missed = Vec::new();
    for (name, g, ..) in mutations() {
        if !named.contains(&name) {
            continue;
        }
        let found = scenarios().into_iter().enumerate().find_map(|(i, s)| {
            explore_with(g, &s, s.len(), 2, 1, DELIVERY)
                .err()
                .map(|v| (i, v.0))
        });
        match found {
            Some((i, v)) => println!("default scenario {i:>2} caught {name:<24} {v}"),
            None => missed.push(name),
        }
    }
    assert!(missed.is_empty(), "the default search misses {missed:?}");
}

#[cfg(feature = "test-support")]
const CONTROL_STATES: usize = 20_000;

#[cfg(feature = "test-support")]
#[test]
#[cfg_attr(debug_assertions, ignore = "release only: too slow unoptimised")]
fn removing_any_rule_lets_the_search_find_a_violation() {
    let mut missed = Vec::new();
    // One control per distinct search, as far as its furthest catch.
    #[allow(clippy::type_complexity)]
    let mut controls: Vec<(Vec<Terms>, usize, u8, usize, Vec<&str>)> = Vec::new();
    for (name, g, scenario, epochs) in mutations() {
        let late = if name == "one_answer_per_key" {
            1
        } else {
            scenario.len()
        };
        let run = |rules, cap| search(rules, &scenario, late, epochs, 1, ALL_BOUNDS, cap);
        match run(g, usize::MAX) {
            (states, Some(v)) => {
                println!("caught  {name:<28} {}", v.0);
                let same = controls
                    .iter_mut()
                    .find(|c| c.0 == scenario && c.1 == late && c.2 == epochs);
                match same {
                    Some(c) => {
                        c.3 = c.3.max(states);
                        c.4.push(name);
                    }
                    None => controls.push((scenario.clone(), late, epochs, states, vec![name])),
                }
            }
            (n, None) => {
                println!("MISSED  {name:<28} {n} states, no violation");
                missed.push(name);
            }
        }
    }
    // With every rule on, the same search as far as that, and some way past
    // it, finds nothing: otherwise the catch was not the removed rule's.
    for (scenario, late, epochs, states, names) in controls {
        let cap = states.max(CONTROL_STATES);
        let (_, found) = search(all_rules(), &scenario, late, epochs, 1, ALL_BOUNDS, cap);
        assert!(
            found.is_none(),
            "caught for something the rule does not cause: {names:?}: {}",
            found.unwrap().0
        );
    }
    assert!(
        missed.is_empty(),
        "rules the search does not need: {missed:?}"
    );
}

/// A rule added to `Guards` without a mutation fails to compile here: the
/// destructuring names every field, and each name must have a mutation.
#[cfg(feature = "test-support")]
#[test]
fn every_rule_has_a_mutation() {
    let Rules {
        finished_blocks_permits: _,
        takeover_ends_lease: _,
        one_handover: _,
        attempt_limit: _,
        one_extension: _,
        stale_snapshot: _,
        current_lease_only: _,
        carry_needs_gate: _,
        device_limit: _,
        write_ahead: _,
        audit_permits: _,
        ordering_gap: _,
        lock_needed: _,
        recovery_completes_audit: _,
        recovery_completes_takeover: _,
        fresh_nonce_after_restart: _,
        counter_monotonic: _,
        promoted_only: _,
        parts_complete: _,
        answer_needs_permit: _,
        answer_needs_right: _,
        reply_epoch: _,
        reply_boot: _,
        one_answer_per_key: _,
        fetch_needs_lease: _,
        fetch_limit: _,
        lapsed_lease: _,
        extension_boot: _,
        fetch_live: _,
        old_permit_dead: _,
        finished_before_epoch: _,
        reply_retry: _,
        ack_before_expiry: _,
        repeat_whole_request: _,
        repeat_current_only: _,
        counter_used_when_refused: _,
        ended_boot_refused: _,
        recovery_completes_boot_end: _,
        recovery_keeps_counter: _,
        challenge_never_repeats: _,
        parts_never_carried: _,
        promote_names_epoch: _,
        permit_before_expiry: _,
        repeat_needs_safe: _,
        deadline_waits_margin: _,
        carried_once: _,
        expiry_when_due: _,
        supervision_cap: _,
        held_epoch: _,
        reply_allowed: _,
        recipient_only: _,
        ended_permit_dead: _,
        window_blocks_transitions: _,
        records_apply_in_order: _,
        hold_for_takeover: _,
        new_boot_gives_up_waiting: _,
        used_extension_is_second: _,
        repeat_unexpired: _,
    } = Rules::ALL;
    let names = [
        "finished_blocks_permits",
        "takeover_ends_lease",
        "one_handover",
        "attempt_limit",
        "one_extension",
        "stale_snapshot",
        "current_lease_only",
        "carry_needs_gate",
        "device_limit",
        "write_ahead",
        "audit_permits",
        "ordering_gap",
        "lock_needed",
        "recovery_completes_audit",
        "recovery_completes_takeover",
        "fresh_nonce_after_restart",
        "counter_monotonic",
        "promoted_only",
        "parts_complete",
        "answer_needs_permit",
        "answer_needs_right",
        "reply_epoch",
        "reply_boot",
        "one_answer_per_key",
        "fetch_needs_lease",
        "fetch_limit",
        "lapsed_lease",
        "extension_boot",
        "fetch_live",
        "old_permit_dead",
        "finished_before_epoch",
        "reply_retry",
        "ack_before_expiry",
        "repeat_whole_request",
        "repeat_current_only",
        "counter_used_when_refused",
        "ended_boot_refused",
        "recovery_completes_boot_end",
        "recovery_keeps_counter",
        "challenge_never_repeats",
        "parts_never_carried",
        "promote_names_epoch",
        "permit_before_expiry",
        "repeat_needs_safe",
        "deadline_waits_margin",
        "carried_once",
        "expiry_when_due",
        "supervision_cap",
        "held_epoch",
        "reply_allowed",
        "recipient_only",
        "ended_permit_dead",
        "window_blocks_transitions",
        "records_apply_in_order",
        "hold_for_takeover",
        "new_boot_gives_up_waiting",
        "used_extension_is_second",
        "repeat_unexpired",
    ];
    let covered: Vec<&str> = mutations()
        .iter()
        .map(|(n, ..)| n.split(' ').next().unwrap())
        .collect();
    for n in names {
        assert!(covered.contains(&n), "no mutation for {n}");
    }
}
