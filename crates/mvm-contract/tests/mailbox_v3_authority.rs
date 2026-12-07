//! V3 mailbox: the authority's durable order and its restart.

use mvm_contract::protocol::mailbox::v3::authority::{
    Authority, Counter, Receive, Released, Stage, rebuild,
};
use mvm_contract::protocol::mailbox::v3::core::Kind;
use mvm_contract::protocol::mailbox::v3::state::{
    Ack, AuditKind, Event, Message, Outcome, PermitRequest, Readers, Record, Refusal, State, Terms,
};

const ID: u8 = 1;

/// The first request of a session: it carries the challenge's digest.
fn fresh(a: &mut Authority, counter: u64) -> Receive {
    let nonce = Some(a.challenge(0, 0));
    Receive {
        principal: 0,
        boot: 0,
        counter,
        nonce,
    }
}

/// A later request of an open session.
fn plain(counter: u64) -> Receive {
    Receive {
        principal: 0,
        boot: 0,
        counter,
        nonce: None,
    }
}

fn ask(now: u64) -> PermitRequest {
    PermitRequest::at(1, now, now + 10)
}

fn authority() -> Authority {
    let mut a = Authority::new();
    a.accept(ID, Terms::call()).unwrap();
    a
}

fn restart(a: Authority) -> Authority {
    Authority::open(a.crash()).unwrap()
}

fn reply(now: u64, epoch: u8, digest: u8) -> Event {
    Event::CommittedReply {
        now,
        epoch,
        boot: 0,
        digest,
    }
}

fn refuse(lease: u32, now: u64) -> Event {
    Event::Acknowledge {
        lease,
        now,
        outcome: Ack::Refused,
    }
}

#[test]
fn a_permit_is_journaled_then_audited_before_it_is_released() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    let out = a.request(ID, rx, ask(0)).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(
        a.released(),
        &[Released {
            id: ID,
            release: out[0],
            durable: true
        }]
    );
    assert!(a.fully_audited());
    let last = a.durable().journal.last().unwrap();
    assert_eq!(last.message.state, State::Leased);
    let entry = a.durable().audit.last().unwrap();
    assert_eq!(entry.seq, Some(last.seq));
    assert_eq!(
        entry.counter,
        Some(Counter {
            scope: (0, 0, 1),
            value: 1
        })
    );
}

#[test]
fn the_same_request_again_returns_the_same_permit_and_writes_nothing() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    let first = a.request(ID, rx, ask(0)).unwrap();
    let (j, au) = (a.durable().journal.len(), a.durable().audit.len());
    assert_eq!(a.request(ID, rx, ask(0)).unwrap(), first);
    assert_eq!(
        (a.durable().journal.len(), a.durable().audit.len()),
        (j, au)
    );
}

#[test]
fn a_counter_that_does_not_exceed_the_highest_is_refused() {
    let mut a = authority();
    let rx = fresh(&mut a, 5);
    a.request(ID, rx, ask(0)).unwrap();
    assert_eq!(a.request(ID, plain(4), ask(0)), Err(Refusal::StaleCounter));
}

#[test]
fn the_first_request_of_a_session_needs_the_challenge_digest() {
    let mut a = authority();
    assert_eq!(a.request(ID, plain(1), ask(0)), Err(Refusal::NoChallenge));
    let n = a.challenge(0, 0);
    let wrong = Receive {
        nonce: Some(n.wrapping_add(1)),
        ..plain(1)
    };
    assert_eq!(a.request(ID, wrong, ask(0)), Err(Refusal::NoChallenge));
    assert_eq!(
        a.durable().journal.len(),
        1,
        "only the acceptance is journaled"
    );
}

#[test]
fn a_challenge_is_used_once_and_only_one_is_outstanding_per_slot() {
    let mut a = authority();
    let old = a.challenge(0, 0);
    let new = a.challenge(0, 0);
    let stale = Receive {
        nonce: Some(old),
        ..plain(1)
    };
    assert_eq!(a.request(ID, stale, ask(0)), Err(Refusal::NoChallenge));
    let ok = Receive {
        nonce: Some(new),
        ..plain(1)
    };
    a.request(ID, ok, ask(0)).unwrap();
    assert!(a.challenges().is_empty());
}

#[test]
fn counters_and_sessions_are_kept_per_principal_and_boot() {
    let mut a = authority();
    let rx = fresh(&mut a, 7);
    a.request(ID, rx, ask(0)).unwrap();
    // Another boot is a new scope: it needs its own challenge and starts at zero.
    a.enroll(1).unwrap();
    let n = a.challenge(0, 1);
    let other = Receive {
        principal: 0,
        boot: 1,
        counter: 1,
        nonce: Some(n),
    };
    assert_eq!(a.request(ID, other, ask(1)), Err(Refusal::NotInTable));
    // A refused counter is used up too.
    assert_eq!(a.high_water((0, 1, 1)), 1);
    assert_eq!(a.high_water((0, 0, 1)), 7);
}

#[test]
fn a_request_that_names_another_epoch_is_refused() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    assert_eq!(
        a.request(ID, rx, PermitRequest::at(2, 0, 10)),
        Err(Refusal::WrongEpoch)
    );
}

#[test]
fn rebuild_keeps_the_latest_record_of_each_message() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.apply(
        ID,
        Event::Acknowledge {
            lease: 1,
            now: 1,
            outcome: Ack::RetryLater,
        },
    )
    .unwrap();
    let store = rebuild(&a.durable().journal);
    assert_eq!(store.messages[&ID].state, State::PendingHeld);
    assert_eq!(&store.messages, a.messages());
    assert_eq!(store.last_seq, a.durable().journal.last().unwrap().seq);
}

#[test]
fn a_crash_after_the_journal_record_is_completed_before_anything_else() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    let out = a.request_until(ID, rx, ask(0), Stage::Journal).unwrap();
    assert!(out.is_empty(), "nothing was released");
    assert!(!a.fully_audited());
    let b = restart(a);
    assert!(b.fully_audited());
    assert_eq!(b.messages()[&ID].state, State::Leased);
    let entry = b.durable().audit.last().unwrap();
    assert!(matches!(entry.kind, AuditKind::Permit { .. }));
    assert_eq!(b.high_water((0, 0, 1)), 1);
    assert!(b.released().is_empty());
}

#[test]
fn a_crash_after_the_audit_entry_releases_nothing_and_needs_no_completion() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request_until(ID, rx, ask(0), Stage::Audit).unwrap();
    let audits = a.durable().audit.len();
    let b = restart(a);
    assert_eq!(b.durable().audit.len(), audits);
    assert_eq!(b.messages()[&ID].state, State::Leased);
    assert_eq!(b.high_water((0, 0, 1)), 1);
}

#[test]
fn a_crash_before_the_journal_record_leaves_the_message_as_it_was() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request_until(ID, rx, ask(0), Stage::None).unwrap();
    let b = restart(a);
    assert_eq!(b.messages()[&ID].state, State::PendingNever);
    assert_eq!(b.high_water((0, 0, 1)), 0);
}

#[test]
fn a_replayed_request_cannot_draw_a_permit_after_a_restart() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    let mut b = restart(a);
    assert_eq!(b.request(ID, plain(1), ask(0)), Err(Refusal::NoChallenge));
    let rx = fresh(&mut b, 1);
    assert_eq!(b.request(ID, rx, ask(0)), Err(Refusal::StaleCounter));
    assert!(b.released().is_empty());
}

#[test]
fn after_a_restart_a_leased_message_gets_no_second_permit_until_its_lease_ends() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    let mut b = restart(a);
    let rx = fresh(&mut b, 2);
    assert_eq!(b.request(ID, rx, ask(1)), Err(Refusal::NotInTable));
    b.apply(ID, Event::Deadline { now: 11 }).unwrap();
    assert_eq!(b.messages()[&ID].state, State::PendingHeld);
    let rx = fresh(&mut b, 3);
    assert_eq!(b.request(ID, rx, ask(12)).unwrap().len(), 1);
}

#[test]
fn a_restart_never_revives_a_finished_message() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.apply(ID, refuse(1, 1)).unwrap();
    let mut b = restart(a);
    assert_eq!(
        b.messages()[&ID].state,
        State::Finished(Outcome::DeadLettered)
    );
    let rx = fresh(&mut b, 2);
    assert_eq!(b.request(ID, rx, ask(2)), Err(Refusal::NoMessage));
}

#[test]
fn asking_for_a_finished_message_does_not_open_a_session() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.apply(ID, refuse(1, 1)).unwrap();
    let mut b = restart(a);
    let rx = fresh(&mut b, 2);
    assert_eq!(b.request(ID, rx, ask(2)), Err(Refusal::NoMessage));
    assert!(!b.session_open((0, 0, 1)));
    assert_eq!(b.challenges().len(), 1, "the challenge is not spent");
}

#[test]
fn a_restart_never_grants_a_second_handover() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.takeover().unwrap();
    a.promote(2, 0).unwrap();
    let rx = fresh(&mut a, 1);
    let p = PermitRequest::at(2, 20, 30);
    assert_eq!(a.request(ID, rx, p).unwrap()[0].attempt, 9);
    let mut b = restart(a);
    assert!(b.messages()[&ID].handover_used);
    b.apply(ID, Event::Deadline { now: 31 }).unwrap();
    assert_eq!(b.messages()[&ID].state, State::Finished(Outcome::GivenUp));
}

#[test]
fn a_permit_goes_only_to_the_promoted_copy_of_the_current_epoch() {
    let mut a = authority();
    a.takeover().unwrap();
    let rx = fresh(&mut a, 1);
    assert_eq!(
        a.request(ID, rx, PermitRequest::at(2, 0, 10)),
        Err(Refusal::NotPromoted)
    );
    a.promote(2, 0).unwrap();
    let rx = fresh(&mut a, 1);
    assert_eq!(
        a.request(ID, rx, PermitRequest::at(1, 0, 10)),
        Err(Refusal::WrongEpoch)
    );
    let rx = fresh(&mut a, 1);
    assert_eq!(
        a.request(ID, rx, PermitRequest::at(2, 0, 10))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_late_reply_gets_one_chain_entry_per_reply_digest_then_is_counted() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.apply(ID, refuse(1, 1)).unwrap();
    let journal = a.durable().journal.len();
    assert_eq!(a.apply(ID, reply(2, 1, 5)), Err(Refusal::LateReply));
    let chain = a.durable().audit.len();
    assert_eq!(
        a.durable().audit.last().unwrap().kind,
        AuditKind::LateReply { digest: 5 }
    );
    for _ in 0..4 {
        assert_eq!(a.apply(ID, reply(2, 1, 5)), Err(Refusal::LateReply));
    }
    assert_eq!(a.durable().audit.len(), chain, "no further chain entry");
    assert_eq!(a.refusal_counts()[&Refusal::LateReply], 4);
    assert_eq!(a.apply(ID, reply(2, 1, 6)), Err(Refusal::LateReply));
    assert_eq!(
        a.durable().audit.len(),
        chain + 1,
        "a different digest has its own entry"
    );
    assert_eq!(a.durable().journal.len(), journal, "no journal record");
    // The set of digests survives a restart.
    let mut b = restart(a);
    let chain = b.durable().audit.len();
    assert_eq!(b.apply(ID, reply(2, 1, 5)), Err(Refusal::LateReply));
    assert_eq!(b.durable().audit.len(), chain);
}

#[test]
fn a_reply_on_a_live_message_and_a_late_acknowledgement_leave_no_chain_entry() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.takeover().unwrap();
    a.promote(2, 0).unwrap();
    assert_eq!(a.messages()[&ID].state, State::Carried);
    let chain = a.durable().audit.len();
    assert_eq!(a.apply(ID, reply(0, 2, 1)), Err(Refusal::NotLive));
    assert_eq!(
        a.apply(
            ID,
            Event::Acknowledge {
                lease: 9,
                now: 0,
                outcome: Ack::Processed
            }
        ),
        Err(Refusal::StaleAcknowledgement)
    );
    assert_eq!(a.durable().audit.len(), chain);
    assert_eq!(a.refusal_counts()[&Refusal::NotLive], 1);
    assert_eq!(a.refusal_counts()[&Refusal::StaleAcknowledgement], 1);
}

#[test]
fn a_reply_must_name_the_current_epoch() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    assert_eq!(a.apply(ID, reply(0, 2, 1)), Err(Refusal::WrongEpoch));
    a.apply(ID, reply(0, 1, 1)).unwrap();
    assert_eq!(a.messages()[&ID].state, State::Finished(Outcome::Replied));
}

#[test]
fn a_repeated_lock_missing_is_counted_and_leaves_no_chain_entry() {
    let mut a = authority();
    let missing = Event::LockMissing {
        sender_gone_without_keeper: false,
    };
    a.apply(ID, missing).unwrap();
    let (j, au) = (a.durable().journal.len(), a.durable().audit.len());
    for _ in 0..3 {
        assert_eq!(a.apply(ID, missing), Err(Refusal::AlreadyMissing));
    }
    assert_eq!(
        (a.durable().journal.len(), a.durable().audit.len()),
        (j, au)
    );
    assert_eq!(a.refusal_counts()[&Refusal::AlreadyMissing], 3);
}

#[test]
fn a_duplicate_identifier_with_the_same_core_changes_nothing_and_another_core_is_refused() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.apply(ID, refuse(1, 1)).unwrap();
    let before = a.durable().clone();
    assert_eq!(a.accept(ID, Terms::call()), Ok(()));
    assert_eq!(a.durable(), &before);
    let other = Terms {
        core: 9,
        ..Terms::call()
    };
    assert_eq!(a.accept(ID, other), Err(Refusal::DuplicateId));
    assert_eq!(a.durable(), &before);
    assert_eq!(
        a.messages()[&ID].state,
        State::Finished(Outcome::DeadLettered)
    );
}

#[test]
fn every_crash_point_of_every_event_recovers_to_the_journaled_state() {
    let events = [
        Event::Acknowledge {
            lease: 1,
            now: 1,
            outcome: Ack::Processed,
        },
        Event::Deadline { now: 11 },
        Event::Expiry { now: 100 },
    ];
    for e in events {
        for stage in [Stage::None, Stage::Journal, Stage::Audit] {
            let mut a = authority();
            let rx = fresh(&mut a, 1);
            a.request(ID, rx, ask(0)).unwrap();
            let before: Message = a.messages()[&ID];
            a.apply_until(ID, e, stage).unwrap();
            let b = restart(a);
            assert!(b.fully_audited(), "{e:?} {stage:?}");
            let expect_changed = stage != Stage::None;
            assert_eq!(
                b.messages()[&ID] != before,
                expect_changed,
                "{e:?} {stage:?}"
            );
        }
    }
}

#[test]
fn a_device_permit_carries_the_counter_so_a_replay_after_restart_is_refused() {
    let mut a = Authority::new();
    a.accept(
        ID,
        Terms {
            readers: Readers::DeviceQuestion,
            ..Terms::call()
        },
    )
    .unwrap();
    let p = PermitRequest {
        device: Some(0),
        ..ask(0)
    };
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, p).unwrap();
    assert_eq!(
        a.durable().audit.last().unwrap().counter,
        Some(Counter {
            // A device session carries no execution epoch.
            scope: (0, 0, 0),
            value: 1
        })
    );
    let mut b = restart(a);
    let rx = fresh(&mut b, 1);
    assert_eq!(b.request(ID, rx, p), Err(Refusal::StaleCounter));
}

fn unit(parts: u8) -> Terms {
    Terms {
        parts,
        ..Terms::call()
    }
}

fn leased_unit() -> Authority {
    let mut a = Authority::new();
    a.accept(ID, unit(2)).unwrap();
    for number in [1, 2] {
        a.apply(ID, Event::AcceptPart { number, now: 0 }).unwrap();
    }
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a
}

#[test]
fn a_part_is_fetched_three_times_under_one_permit_then_refused() {
    let mut a = leased_unit();
    let (j, au) = (a.durable().journal.len(), a.durable().audit.len());
    for _ in 0..3 {
        a.fetch(ID, 1, 0, None).unwrap();
    }
    assert_eq!(a.fetch(ID, 1, 0, None), Err(Refusal::FetchLimit));
    a.fetch(ID, 2, 0, None).unwrap();
    assert_eq!(
        (a.durable().journal.len(), a.durable().audit.len()),
        (j, au)
    );
}

#[test]
fn an_extension_is_a_new_permit_and_has_its_own_fetch_count() {
    let mut a = leased_unit();
    for _ in 0..3 {
        a.fetch(ID, 1, 0, None).unwrap();
    }
    a.apply(
        ID,
        Event::Acknowledge {
            lease: 1,
            now: 1,
            outcome: Ack::StillWorking,
        },
    )
    .unwrap();
    a.request(ID, plain(2), PermitRequest::at(1, 2, 20))
        .unwrap();
    a.fetch(ID, 1, 0, None).unwrap();
}

#[test]
fn a_fetch_counter_is_volatile_and_a_restart_resets_it() {
    let mut a = leased_unit();
    for _ in 0..3 {
        a.fetch(ID, 1, 0, None).unwrap();
    }
    let mut b = restart(a);
    assert!(b.fetch_counts().is_empty());
    b.fetch(ID, 1, 0, None).unwrap();
}

#[test]
fn the_fetch_counts_of_an_ended_permit_are_purged() {
    let mut a = leased_unit();
    a.fetch(ID, 1, 0, None).unwrap();
    assert_eq!(a.fetch_counts().len(), 1);
    a.apply(
        ID,
        Event::Acknowledge {
            lease: 1,
            now: 1,
            outcome: Ack::RetryLater,
        },
    )
    .unwrap();
    assert!(a.fetch_counts().is_empty());
    assert_eq!(a.fetch(ID, 1, 0, None), Err(Refusal::NotInTable));
    a.request(ID, plain(2), PermitRequest::at(1, 2, 12))
        .unwrap();
    a.fetch(ID, 1, 0, None).unwrap();
}

#[test]
fn a_fetch_needs_a_live_permit_and_a_part_in_range() {
    let mut a = authority();
    assert_eq!(a.fetch(ID, 1, 0, None), Err(Refusal::NotInTable));
    let mut a = leased_unit();
    assert_eq!(a.fetch(ID, 0, 0, None), Err(Refusal::BadPart));
    assert_eq!(a.fetch(ID, 3, 0, None), Err(Refusal::BadPart));
    a.apply(ID, refuse(1, 1)).unwrap();
    assert_eq!(a.fetch(ID, 1, 0, None), Err(Refusal::NotInTable));
}

fn keyed() -> Terms {
    Terms {
        kind: Kind::Cast,
        supervision: true,
        readers: Readers::DeviceApproval,
        reply_allowed: false,
        answer_key: Some(7),
        ..Terms::call()
    }
}

fn answer(device: u8, now: u64) -> Event {
    Event::DeviceAnswer {
        device,
        has_right: true,
        now,
        digest: 1,
    }
}

#[test]
fn one_approval_core_per_key_while_one_is_live() {
    let mut a = Authority::new();
    a.accept(1, keyed()).unwrap();
    let other = Terms { core: 2, ..keyed() };
    assert_eq!(a.accept(2, other), Err(Refusal::AnswerKeyInUse));
    a.accept(
        3,
        Terms {
            answer_key: Some(8),
            core: 3,
            ..keyed()
        },
    )
    .unwrap();
}

#[test]
fn a_key_is_free_again_after_an_unanswered_expiry() {
    let mut a = Authority::new();
    a.accept(1, keyed()).unwrap();
    a.apply(1, Event::Expiry { now: 100 }).unwrap();
    a.accept(2, Terms { core: 2, ..keyed() }).unwrap();
}

#[test]
fn an_answered_key_stays_answered_across_a_restart() {
    let mut a = Authority::new();
    a.accept(1, keyed()).unwrap();
    let rx = fresh(&mut a, 1);
    a.request(
        1,
        rx,
        PermitRequest {
            device: Some(0),
            ..ask(0)
        },
    )
    .unwrap();
    a.apply(1, answer(0, 1)).unwrap();
    assert_eq!(a.messages()[&1].state, State::Finished(Outcome::Answered));
    let mut b = restart(a);
    let other = Terms { core: 2, ..keyed() };
    assert_eq!(b.accept(2, other), Err(Refusal::AnswerKeyInUse));
    assert_eq!(b.apply(1, answer(0, 2)), Err(Refusal::NotLive));
}

// A takeover is one durable epoch record; each message's transition follows
// from it, and a restart finishes what the journal does not show.

#[test]
fn a_crash_right_after_the_epoch_record_is_finished_at_restart_before_any_permit() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.begin_takeover().unwrap();
    assert_eq!(
        a.messages()[&ID].state,
        State::Leased,
        "not yet transitioned"
    );
    let mut b = restart(a);
    assert_eq!(b.epoch(), 2);
    assert_eq!(b.messages()[&ID].state, State::Carried);
    assert_eq!(b.messages()[&ID].lease, None);
    // The old lease's acknowledgement cannot be accepted any more.
    assert_eq!(
        b.apply(
            ID,
            Event::Acknowledge {
                lease: 1,
                now: 0,
                outcome: Ack::Processed
            }
        ),
        Err(Refusal::StaleAcknowledgement)
    );
    assert!(b.fully_audited());
}

#[test]
fn a_crash_part_way_through_the_transitions_leaves_none_for_later() {
    let mut a = Authority::new();
    for id in 0..3 {
        a.accept(id, Terms::call()).unwrap();
        let rx = fresh(&mut a, u64::from(id) + 1);
        a.request(id, rx, ask(0)).unwrap();
    }
    a.begin_takeover().unwrap();
    a.finish_takeover(Some(1));
    let states: Vec<State> = a.messages().values().map(|m| m.state).collect();
    assert_eq!(
        states.iter().filter(|s| **s == State::Carried).count(),
        1,
        "{states:?}"
    );
    let b = restart(a);
    assert!(b.messages().values().all(|m| m.state == State::Carried));
    assert_eq!(rebuild(&b.durable().journal).messages, *b.messages());
}

#[test]
fn a_takeover_that_cannot_advance_the_epoch_is_refused() {
    let mut a = authority();
    for _ in 1..255 {
        a.begin_takeover().unwrap();
    }
    assert_eq!(a.epoch(), 255);
    assert_eq!(a.takeover(), Err(Refusal::EpochOverflow));
    assert_eq!(a.epoch(), 255);
}

#[test]
fn terms_outside_the_model_are_not_accepted() {
    let mut a = Authority::new();
    let bad = Terms {
        attempt_limit: 12,
        ..Terms::call()
    };
    assert_eq!(a.accept(ID, bad), Err(Refusal::BadTerms));
    assert!(a.messages().is_empty());
}

#[test]
fn recovery_refuses_a_permit_from_a_future_epoch_and_changes_nothing() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    let mut durable = a.crash();
    durable.epoch -= 1;
    // An audit entry recovery would otherwise complete.
    durable.audit.pop();
    let before = durable.clone();
    let refused = Authority::open(durable).err().unwrap();
    assert_eq!(refused.0, before);
}

// Records other than permits are released only after the journal and audit.

fn disposition(a: &Authority) -> Record {
    let last = a.records().last().unwrap();
    assert!(last.durable);
    last.record
}

#[test]
fn a_receipt_follows_the_journal_and_audit_and_a_repeat_returns_it() {
    for stage in [Stage::None, Stage::Journal, Stage::Audit] {
        let mut a = Authority::new();
        a.accept_until(ID, Terms::call(), stage).unwrap();
        assert!(a.records().is_empty(), "{stage:?}");
        let mut b = restart(a);
        assert!(b.fully_audited());
        b.accept(ID, Terms::call()).unwrap();
        assert_eq!(disposition(&b), Record::Receipt);
        assert_eq!(b.durable().journal.len(), 1);
    }
}

#[test]
fn a_committed_reply_survives_a_crash_before_its_disposition_is_released() {
    for stage in [Stage::Journal, Stage::Audit] {
        let mut a = authority();
        let rx = fresh(&mut a, 1);
        a.request(ID, rx, ask(0)).unwrap();
        a.apply_until(ID, reply(1, 1, 7), stage).unwrap();
        let mut b = restart(a);
        let journal = b.durable().journal.len();
        b.apply(ID, reply(2, 1, 7)).unwrap();
        assert_eq!(disposition(&b), Record::Disposition(Outcome::Replied));
        assert_eq!(b.durable().journal.len(), journal);
        assert_eq!(b.apply(ID, reply(2, 1, 8)), Err(Refusal::LateReply));
    }
}

#[test]
fn a_fetch_is_refused_at_the_deadline_and_counted() {
    let mut a = leased_unit();
    a.fetch(ID, 1, 9, None).unwrap();
    assert_eq!(a.fetch(ID, 1, 10, None), Err(Refusal::LeaseLapsed));
    assert_eq!(a.refusal_counts()[&Refusal::LeaseLapsed], 1);
}

#[test]
fn between_the_epoch_record_and_the_transitions_old_permits_are_dead() {
    let mut a = leased_unit();
    a.begin_takeover().unwrap();
    assert_eq!(a.fetch(ID, 1, 1, None), Err(Refusal::WrongEpoch));
    let ack = Event::Acknowledge {
        lease: 1,
        now: 1,
        outcome: Ack::Processed,
    };
    assert_eq!(a.apply(ID, ack), Err(Refusal::StaleAcknowledgement));
    assert_eq!(a.apply(ID, reply(1, 1, 1)), Err(Refusal::WrongEpoch));
    assert_eq!(a.messages()[&ID].state, State::Leased);
}

#[test]
fn permits_takeovers_and_boot_ends_cannot_be_applied_as_plain_events() {
    let mut a = authority();
    let before = a.durable().clone();
    for e in [Event::Permit(ask(0)), Event::Takeover, Event::BootEnd] {
        assert_eq!(a.apply(ID, e), Err(Refusal::NotInTable), "{e:?}");
    }
    assert_eq!(a.durable(), &before);
}

#[test]
fn an_ended_boot_draws_nothing_even_with_its_old_session() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.end_boot(0);
    assert!(!a.session_open((0, 0, 1)));
    assert_eq!(a.messages()[&ID].state, State::PendingHeld);
    assert_eq!(a.request(ID, plain(2), ask(1)), Err(Refusal::BootEnded));
    let rx = fresh(&mut a, 3);
    assert_eq!(a.request(ID, rx, ask(1)), Err(Refusal::BootEnded));
    assert_eq!(
        restart(a).request(ID, plain(4), ask(1)),
        Err(Refusal::BootEnded)
    );
}

#[test]
fn a_crash_part_way_through_a_boot_end_leaves_no_message_leased_to_it() {
    let mut a = Authority::new();
    for id in 0..3 {
        a.accept(id, Terms::call()).unwrap();
        let rx = fresh(&mut a, u64::from(id) + 1);
        a.request(id, rx, ask(0)).unwrap();
    }
    a.begin_end_boot(0);
    a.finish_boot_ends(Some(1));
    assert_eq!(
        a.messages().values().filter(|m| m.lease.is_some()).count(),
        2
    );
    let b = restart(a);
    assert!(b.messages().values().all(|m| m.lease.is_none()));
}

#[test]
fn an_exact_repeat_matches_the_whole_request() {
    let mut a = authority();
    a.accept(
        2,
        Terms {
            core: 2,
            ..Terms::call()
        },
    )
    .unwrap();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    assert_eq!(a.request(2, rx, ask(0)), Err(Refusal::StaleCounter));
    assert_eq!(a.messages()[&2].state, State::PendingNever);
}

#[test]
fn a_repeat_returns_no_message_once_its_permit_is_not_current() {
    for end in [refuse(1, 1), Event::Deadline { now: 11 }] {
        let mut a = authority();
        let rx = fresh(&mut a, 1);
        a.request(ID, rx, ask(0)).unwrap();
        a.apply(ID, end).unwrap();
        assert_eq!(
            a.request(ID, rx, ask(0)),
            Err(Refusal::NoMessage),
            "{end:?}"
        );
    }
}

#[test]
fn a_counter_that_drew_nothing_cannot_be_used_again() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    let busy = a.request(ID, plain(2), ask(1));
    assert_eq!(busy, Err(Refusal::NotInTable));
    assert_eq!(a.request(ID, plain(2), ask(1)), Err(Refusal::NoMessage));
    a.apply(ID, Event::Deadline { now: 11 }).unwrap();
    assert_eq!(a.request(ID, plain(2), ask(12)), Err(Refusal::NoMessage));
    assert_eq!(a.request(2, plain(2), ask(12)), Err(Refusal::StaleCounter));
    a.request(ID, plain(3), ask(12)).unwrap();
}

#[test]
fn a_late_reply_from_before_a_takeover_is_late_and_gets_its_chain_entry() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.apply(ID, refuse(1, 1)).unwrap();
    a.takeover().unwrap();
    assert_eq!(a.apply(ID, reply(2, 1, 5)), Err(Refusal::LateReply));
    assert_eq!(
        a.durable().audit.last().unwrap().kind,
        AuditKind::LateReply { digest: 5 }
    );
}

#[test]
fn an_old_epoch_reply_for_a_carried_message_is_not_live() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a.takeover().unwrap();
    assert_eq!(a.apply(ID, reply(1, 1, 1)), Err(Refusal::NotLive));
}

#[test]
fn a_restart_does_not_repeat_a_challenge() {
    let mut a = authority();
    let first = a.challenge(0, 0);
    let mut b = restart(a);
    assert_ne!(b.challenge(0, 0), first);
}

#[test]
fn a_device_fetches_parts_under_its_own_permit() {
    let mut a = Authority::new();
    let t = Terms {
        readers: Readers::DeviceQuestion,
        ..unit(1)
    };
    a.accept(ID, t).unwrap();
    a.apply(ID, Event::AcceptPart { number: 1, now: 0 })
        .unwrap();
    let p = PermitRequest {
        device: Some(0),
        ..ask(0)
    };
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, p).unwrap();
    for _ in 0..3 {
        a.fetch(ID, 1, 1, Some(0)).unwrap();
    }
    assert_eq!(a.fetch(ID, 1, 1, Some(0)), Err(Refusal::FetchLimit));
    assert_eq!(a.fetch(ID, 1, 1, Some(1)), Err(Refusal::NotInTable));
    assert_eq!(a.fetch(ID, 1, 1, None), Err(Refusal::NotInTable));
    assert_eq!(a.fetch(ID, 1, 10, Some(0)), Err(Refusal::LeaseLapsed));
    assert_eq!(a.refusal_counts()[&Refusal::NotInTable], 2);
}

#[test]
fn a_mismatched_promotion_confirmation_leaves_the_model_unchanged() {
    let mut a = authority();
    a.takeover().unwrap();
    a.takeover().unwrap();
    let before = a.durable().clone();
    let messages = a.messages().clone();
    for epoch in [2, 4] {
        assert_eq!(a.promote(epoch, 0), Err(Refusal::WrongEpoch));
    }
    assert_eq!(a.durable(), &before);
    assert_eq!(a.messages(), &messages);
    assert!(!a.promoted());
    a.promote(3, 0).unwrap();
}

// A permit goes only to the recipient, in the boot holding its active role, or
// to a listed device. Anyone else is unauthorized and nothing changes.

fn unchanged_by(mut a: Authority, rx: Receive, p: PermitRequest) {
    let before = a.durable().clone();
    let challenges = a.challenges();
    assert_eq!(a.request(ID, rx, p), Err(Refusal::Unauthorized));
    assert_eq!(a.durable(), &before);
    assert_eq!(a.challenges(), challenges);
    assert!(a.high_waters().is_empty());
    assert!(a.latest().is_empty());
    assert!(a.released().is_empty());
}

#[test]
fn another_principal_is_unauthorized() {
    let mut a = authority();
    let nonce = Some(a.challenge(1, 0));
    let rx = Receive {
        principal: 1,
        boot: 0,
        counter: 1,
        nonce,
    };
    unchanged_by(a, rx, ask(0));
}

#[test]
fn a_boot_that_does_not_hold_the_active_role_is_unauthorized() {
    let mut a = authority();
    let nonce = Some(a.challenge(0, 1));
    let rx = Receive {
        principal: 0,
        boot: 1,
        counter: 1,
        nonce,
    };
    unchanged_by(a, rx, ask(0));
}

#[test]
fn after_a_takeover_only_the_promoted_boot_draws_a_permit() {
    let mut a = authority();
    a.takeover().unwrap();
    a.promote(2, 1).unwrap();
    let rx = fresh(&mut a, 1);
    unchanged_by(a, rx, PermitRequest::at(2, 0, 10));
}

#[test]
fn a_device_the_core_does_not_list_is_unauthorized() {
    let mut a = Authority::new();
    let t = Terms {
        readers: Readers::DeviceQuestion,
        ..Terms::call()
    };
    a.accept(ID, t).unwrap();
    let rx = fresh(&mut a, 1);
    for device in [Some(2), None] {
        unchanged_by(a.clone(), rx, PermitRequest { device, ..ask(0) });
    }
}

#[test]
fn a_service_message_is_not_for_a_device() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    unchanged_by(
        a,
        rx,
        PermitRequest {
            device: Some(0),
            ..ask(0)
        },
    );
}

#[test]
fn between_a_boot_end_record_and_the_transitions_its_permit_is_dead() {
    let mut a = leased_unit();
    a.apply(
        ID,
        Event::Acknowledge {
            lease: 1,
            now: 1,
            outcome: Ack::StillWorking,
        },
    )
    .unwrap();
    a.begin_end_boot(0);
    let before = a.durable().clone();
    assert_eq!(a.fetch(ID, 1, 1, None), Err(Refusal::BootEnded));
    for outcome in [Ack::Processed, Ack::RetryLater, Ack::Refused] {
        let ack = Event::Acknowledge {
            lease: 1,
            now: 1,
            outcome,
        };
        assert_eq!(
            a.apply(ID, ack),
            Err(Refusal::StaleAcknowledgement),
            "{outcome:?}"
        );
    }
    let extend = PermitRequest::at(1, 2, 20);
    assert_eq!(a.request(ID, plain(2), extend), Err(Refusal::BootEnded));
    assert_eq!(a.durable(), &before);
    // The reply it signed is still accepted.
    a.apply(ID, reply(1, 1, 1)).unwrap();
    assert_eq!(a.messages()[&ID].state, State::Finished(Outcome::Replied));
}

fn one_attempt(safe: bool) -> Terms {
    Terms {
        attempt_limit: 1,
        safe_to_repeat: safe,
        carriable: safe,
        ..Terms::call()
    }
}

fn leased_with(t: Terms) -> Authority {
    let mut a = Authority::new();
    a.accept(ID, t).unwrap();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    a
}

fn state(a: &Authority) -> State {
    a.messages()[&ID].state
}

#[test]
fn inside_the_takeover_window_a_deadline_or_boot_end_does_not_act() {
    for safe in [true, false] {
        let mut plain_takeover = leased_with(one_attempt(safe));
        plain_takeover.takeover().unwrap();
        let wanted = state(&plain_takeover);

        let mut a = leased_with(one_attempt(safe));
        a.begin_takeover().unwrap();
        assert_eq!(
            a.apply(ID, Event::Deadline { now: 11 }),
            Err(Refusal::WrongEpoch)
        );
        a.end_boot(0);
        assert_eq!(state(&a), State::Leased);
        a.finish_takeover(None);
        assert_eq!(state(&a), wanted, "safe={safe}");
    }
}

#[test]
fn expiry_and_a_permission_stop_do_act_inside_the_takeover_window() {
    for (e, outcome) in [
        (Event::Expiry { now: 100 }, Outcome::Expired),
        (
            Event::PermissionStopped { now: 1 },
            Outcome::PermissionStopped,
        ),
    ] {
        let mut a = leased_with(Terms::call());
        a.begin_takeover().unwrap();
        a.apply(ID, e).unwrap();
        assert_eq!(state(&a), State::Finished(outcome));
    }
}

#[test]
fn a_boot_end_recorded_before_a_takeover_applies_first_live_or_after_a_crash() {
    let mut outcomes = Vec::new();
    for crash in [false, true] {
        let mut a = leased_with(one_attempt(false));
        a.begin_end_boot(0);
        if !crash {
            a.finish_boot_ends(None);
        }
        a.begin_takeover().unwrap();
        let a = if crash {
            restart(a)
        } else {
            a.finish_takeover(None);
            a
        };
        outcomes.push(state(&a));
    }
    assert_eq!(outcomes, [State::Finished(Outcome::GivenUp); 2]);
}

fn device_question() -> Terms {
    Terms {
        readers: Readers::DeviceQuestion,
        ..Terms::call()
    }
}

fn device_ask(now: u64, epoch: u8) -> PermitRequest {
    PermitRequest {
        device: Some(0),
        ..PermitRequest::at(epoch, now, now + 10)
    }
}

#[test]
fn a_device_request_names_the_roster_version() {
    let mut a = Authority::new();
    a.accept(ID, device_question()).unwrap();
    a.set_roster(3);
    let rx = fresh(&mut a, 1);
    assert_eq!(
        a.request(ID, rx, device_ask(0, 1)),
        Err(Refusal::StaleRoster)
    );
    let current = PermitRequest {
        roster: 3,
        ..device_ask(0, 1)
    };
    let rx = fresh(&mut a, 2);
    assert_eq!(a.request(ID, rx, current).unwrap().len(), 1);
}

#[test]
fn a_device_needs_no_promotion_and_a_takeover_retires_nothing_of_its() {
    let mut a = Authority::new();
    let t = Terms {
        parts: 1,
        ..device_question()
    };
    a.accept(ID, t).unwrap();
    a.apply(ID, Event::AcceptPart { number: 1, now: 0 })
        .unwrap();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, device_ask(0, 1)).unwrap();
    a.takeover().unwrap();
    assert!(!a.promoted());
    a.fetch(ID, 1, 1, Some(0)).unwrap();
    // A second permit, in the same session, from a device that knows no epochs.
    assert_eq!(a.request(ID, plain(2), device_ask(1, 1)).unwrap().len(), 1);
    a.apply(ID, answer(0, 2)).unwrap();
    assert_eq!(state(&a), State::Finished(Outcome::Replied));
}

#[test]
fn at_most_eight_locks_are_added_then_the_message_is_unavailable() {
    let mut a = authority();
    let missing = Event::LockMissing {
        sender_gone_without_keeper: false,
    };
    assert_eq!(a.apply(ID, Event::LockAdded), Err(Refusal::AlreadyHeld));
    for _ in 0..8 {
        a.apply(ID, missing).unwrap();
        a.apply(ID, Event::LockAdded).unwrap();
        assert_eq!(a.apply(ID, Event::LockAdded), Err(Refusal::AlreadyHeld));
    }
    a.apply(ID, missing).unwrap();
    assert_eq!(state(&a), State::Finished(Outcome::Unavailable));
}

#[test]
fn terms_that_contradict_themselves_are_refused() {
    let mut a = Authority::new();
    for bad in [
        Terms {
            safe_to_repeat: false,
            carriable: true,
            ..Terms::call()
        },
        Terms {
            expiry: 101,
            ..Terms::call()
        },
    ] {
        assert_eq!(a.accept(ID, bad), Err(Refusal::BadTerms));
    }
    assert!(a.messages().is_empty());
}

#[test]
fn every_refusal_that_is_not_a_late_reply_entry_is_counted() {
    let mut a = authority();
    assert_eq!(a.request(ID, plain(1), ask(0)), Err(Refusal::NoChallenge));
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    let wrong_boot = Event::CommittedReply {
        now: 1,
        epoch: 1,
        boot: 9,
        digest: 1,
    };
    assert_eq!(a.apply(ID, wrong_boot), Err(Refusal::WrongBoot));
    assert_eq!(a.request(ID, plain(1), ask(0)), Err(Refusal::StaleCounter));
    assert_eq!(a.request(ID, plain(2), ask(1)), Err(Refusal::NotInTable));
    let counts = a.refusal_counts();
    for r in [
        Refusal::NoChallenge,
        Refusal::WrongBoot,
        Refusal::StaleCounter,
        Refusal::NotInTable,
    ] {
        assert_eq!(counts.get(&r), Some(&1), "{r:?}");
    }
    let cast = Terms {
        kind: Kind::Cast,
        reply_allowed: false,
        ..Terms::call()
    };
    let mut a = leased_with(cast);
    assert_eq!(a.apply(ID, reply(1, 1, 1)), Err(Refusal::ReplyNotAllowed));
    assert_eq!(a.refusal_counts().get(&Refusal::ReplyNotAllowed), Some(&1));
}

// A takeover could still carry it: not given up for want of an attempt.

fn waiting_for_takeover() -> Authority {
    let mut a = leased_with(one_attempt(true));
    a.end_boot(0);
    assert_eq!(state(&a), State::PendingHeld);
    a
}

#[test]
fn a_carriable_message_out_of_attempts_waits_for_the_takeover() {
    let mut lapsed = leased_with(one_attempt(true));
    lapsed.apply(ID, Event::Deadline { now: 11 }).unwrap();
    assert_eq!(state(&lapsed), State::PendingHeld);
    let rx = fresh(&mut lapsed, 2);
    assert_eq!(
        lapsed.request(ID, rx, ask(12)),
        Err(Refusal::NoAttemptRemaining)
    );
    let mut a = waiting_for_takeover();
    a.takeover().unwrap();
    assert_eq!(state(&a), State::Carried);
    let mut a = waiting_for_takeover();
    a.apply(ID, Event::Expiry { now: 100 }).unwrap();
    assert_eq!(state(&a), State::Finished(Outcome::Expired));
}

#[test]
fn a_new_boot_in_the_same_epoch_gives_up_a_waiting_message() {
    let mut a = waiting_for_takeover();
    a.enroll(1).unwrap();
    assert_eq!(state(&a), State::Finished(Outcome::GivenUp));
    // The record alone is enough: a restart finishes it.
    let mut a = waiting_for_takeover();
    a.begin_enroll(1).unwrap();
    assert_eq!(state(&restart(a)), State::Finished(Outcome::GivenUp));
}

// The enrollment came first, so the message must not start waiting at all,
// whether the old boot's last word is applied live or finished at a restart.
#[test]
fn a_message_that_would_wait_behind_an_enrollment_is_given_up_at_once() {
    let still = |lease| Event::Acknowledge {
        lease,
        now: 1,
        outcome: Ack::StillWorking,
    };
    // The same lease's second still-working, under the extension.
    let extended = || {
        let mut a = leased_with(one_attempt(true));
        a.apply(ID, still(1)).unwrap();
        a.request(ID, plain(2), PermitRequest::at(1, 2, 20))
            .unwrap();
        a.enroll(1).unwrap();
        (a, still(2))
    };
    // A later lease's first still-working, with the extension spent.
    let later = || {
        let terms = Terms {
            attempt_limit: 2,
            ..one_attempt(true)
        };
        let mut a = leased_with(terms);
        a.apply(ID, still(1)).unwrap();
        a.request(ID, plain(2), PermitRequest::at(1, 2, 20))
            .unwrap();
        a.apply(ID, Event::Deadline { now: 30 }).unwrap();
        a.request(ID, plain(3), PermitRequest::at(1, 30, 50))
            .unwrap();
        a.enroll(1).unwrap();
        let lease = a.messages()[&ID].lease.unwrap().number;
        (
            a,
            Event::Acknowledge {
                lease,
                now: 30,
                outcome: Ack::StillWorking,
            },
        )
    };
    let lapse = || {
        let mut a = leased_with(one_attempt(true));
        a.enroll(1).unwrap();
        (a, Event::Deadline { now: 11 })
    };
    let cases: [&dyn Fn() -> (Authority, Event); 3] = [&extended, &later, &lapse];
    for (case, make) in cases.into_iter().enumerate() {
        let (mut live, event) = make();
        live.apply(ID, event).unwrap();
        assert_eq!(state(&live), State::Finished(Outcome::GivenUp), "{case}");
        assert_eq!(state(&restart(live)), State::Finished(Outcome::GivenUp));
        for stage in [Stage::Journal, Stage::Audit] {
            let (mut a, event) = make();
            a.apply_until(ID, event, stage).unwrap();
            assert_eq!(
                state(&restart(a)),
                State::Finished(Outcome::GivenUp),
                "{case} {stage:?}"
            );
        }
    }
}

#[test]
fn without_a_standby_or_a_carry_the_message_is_given_up_at_once() {
    for t in [
        Terms {
            standby_enrolled: false,
            ..one_attempt(true)
        },
        Terms {
            carriable: false,
            ..one_attempt(true)
        },
    ] {
        let mut a = leased_with(t);
        a.end_boot(0);
        assert_eq!(state(&a), State::Finished(Outcome::GivenUp));
    }
}

// Nits.

#[test]
fn an_exact_repeat_never_releases_a_permit_at_or_after_expiry() {
    let t = Terms {
        expiry: 10,
        ..Terms::call()
    };
    let mut a = leased_with(t);
    let rx = Receive {
        principal: 0,
        boot: 0,
        counter: 1,
        nonce: Some(1),
    };
    assert_eq!(a.request(ID, rx, ask(0)).unwrap().len(), 1);
    assert_eq!(
        a.request(ID, rx, PermitRequest::at(1, 10, 20)),
        Err(Refusal::NoMessage)
    );
}

#[test]
fn an_exact_repeat_after_a_restart_gets_nothing() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request_until(ID, rx, ask(0), Stage::Audit).unwrap();
    let mut b = restart(a);
    assert_eq!(b.request(ID, rx, ask(0)), Err(Refusal::NoChallenge));
    assert!(b.released().is_empty());
}

#[test]
fn the_ordering_gap_holds_back_neither_a_second_device_permit_nor_an_approval() {
    let gap = |p: PermitRequest| PermitRequest {
        sequence_gap_open: true,
        ..p
    };
    let mut a = Authority::new();
    a.accept(ID, device_question()).unwrap();
    let rx = fresh(&mut a, 1);
    assert_eq!(
        a.request(ID, rx, gap(device_ask(0, 1))),
        Err(Refusal::SequenceGap)
    );
    let rx = fresh(&mut a, 2);
    a.request(ID, rx, device_ask(0, 1)).unwrap();
    assert_eq!(
        a.request(ID, plain(3), gap(device_ask(1, 1)))
            .unwrap()
            .len(),
        1
    );
    let mut a = Authority::new();
    a.accept(ID, keyed()).unwrap();
    let rx = fresh(&mut a, 1);
    assert_eq!(a.request(ID, rx, gap(device_ask(0, 1))).unwrap().len(), 1);
}

#[test]
fn a_late_answer_to_a_device_question_is_audited_and_its_retry_is_not_late() {
    let answered = |digest| Event::DeviceAnswer {
        device: 0,
        has_right: true,
        now: 1,
        digest,
    };
    let mut a = Authority::new();
    a.accept(ID, device_question()).unwrap();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, device_ask(0, 1)).unwrap();
    a.apply(ID, answered(4)).unwrap();
    a.apply(ID, answered(4)).unwrap();
    assert_eq!(disposition(&a), Record::Disposition(Outcome::Replied));
    assert_eq!(a.apply(ID, answered(5)), Err(Refusal::LateReply));
    assert_eq!(
        a.durable().audit.last().unwrap().kind,
        AuditKind::LateReply { digest: 5 }
    );
}

#[test]
fn a_disposition_lost_between_audit_and_release_can_be_released_again() {
    let mut a = authority();
    assert_eq!(a.resend_disposition(ID), Err(Refusal::NotDue));
    a.apply_until(ID, Event::Expiry { now: 100 }, Stage::Audit)
        .unwrap();
    let mut b = restart(a);
    assert!(b.records().is_empty());
    let journal = b.durable().journal.len();
    b.resend_disposition(ID).unwrap();
    assert_eq!(disposition(&b), Record::Disposition(Outcome::Expired));
    assert_eq!(b.durable().journal.len(), journal);
}

// Behaviour the third review found no test for.

#[test]
fn a_refused_request_opens_no_session() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    let stale = PermitRequest {
        snapshot_stale: true,
        ..ask(0)
    };
    assert_eq!(a.request(ID, rx, stale), Err(Refusal::SnapshotStale));
    assert!(!a.session_open((0, 0, 1)));
    assert_eq!(a.request(ID, plain(2), ask(0)), Err(Refusal::NoChallenge));
}

#[test]
fn a_boot_end_forgets_the_boots_challenge() {
    let mut a = authority();
    a.challenge(0, 0);
    a.end_boot(0);
    assert!(a.challenges().is_empty());
}

#[test]
fn a_repeated_promotion_confirmation_enrolls_no_other_boot() {
    let mut a = authority();
    a.takeover().unwrap();
    a.promote(2, 1).unwrap();
    a.promote(2, 2).unwrap();
    assert_eq!(a.durable().active_boot, Some(1));
}

fn still_working(lease: u32) -> Event {
    Event::Acknowledge {
        lease,
        now: 1,
        outcome: Ack::StillWorking,
    }
}

#[test]
fn a_second_still_working_holds_what_a_takeover_could_carry() {
    let mut a = leased_with(one_attempt(true));
    a.apply(ID, still_working(1)).unwrap();
    a.request(ID, plain(2), PermitRequest::at(1, 2, 20))
        .unwrap();
    a.apply(ID, still_working(2)).unwrap();
    assert_eq!(state(&a), State::PendingHeld);
}

#[test]
fn a_unit_of_parts_and_a_supervision_message_never_wait() {
    let mut parts = Authority::new();
    let t = Terms {
        parts: 1,
        ..one_attempt(true)
    };
    parts.accept(ID, t).unwrap();
    parts
        .apply(ID, Event::AcceptPart { number: 1, now: 0 })
        .unwrap();
    let rx = fresh(&mut parts, 1);
    parts.request(ID, rx, ask(0)).unwrap();
    parts.end_boot(0);
    assert_eq!(state(&parts), State::Finished(Outcome::GivenUp));

    let mut watched = leased_with(Terms {
        kind: Kind::Cast,
        reply_allowed: false,
        supervision: true,
        ..one_attempt(true)
    });
    watched.end_boot(0);
    assert_eq!(state(&watched), State::Finished(Outcome::GivenUp));
}

#[test]
fn a_boot_end_recorded_after_the_enrollment_gives_up_at_once() {
    let mut a = leased_with(one_attempt(true));
    a.enroll(1).unwrap();
    a.end_boot(0);
    assert_eq!(state(&a), State::Finished(Outcome::GivenUp));
}

#[test]
fn an_enrollment_inside_the_takeover_window_gives_up_nothing() {
    let mut a = waiting_for_takeover();
    a.begin_takeover().unwrap();
    a.enroll(1).unwrap();
    assert_eq!(state(&a), State::PendingHeld);
    a.finish_takeover(None);
    assert_eq!(state(&a), State::Carried);
}

#[test]
fn recovery_looks_at_every_record_for_a_future_epoch() {
    let mut a = authority();
    let rx = fresh(&mut a, 1);
    a.request(ID, rx, ask(0)).unwrap();
    // The last record says nothing about any epoch.
    a.accept(ID + 1, Terms::call()).unwrap();
    let mut durable = a.crash();
    durable.epoch -= 1;
    assert!(Authority::open(durable).is_err());
}

#[test]
fn a_takeover_leaves_no_boot_active() {
    let mut a = authority();
    a.takeover().unwrap();
    assert_eq!(a.durable().active_boot, None);
}

// A boot whose end is recorded is finished with.

#[test]
fn an_ended_boot_can_neither_enroll_nor_be_promoted() {
    let mut a = leased_with(one_attempt(true));
    a.end_boot(1);
    a.end_boot(0);
    let before = a.durable().clone();
    assert_eq!(a.enroll(1), Err(Refusal::BootEnded));
    assert_eq!(a.begin_enroll(1), Err(Refusal::BootEnded));
    assert_eq!(a.durable(), &before);
    assert_eq!(state(&a), State::PendingHeld);
    assert_eq!(a.refusal_counts()[&Refusal::BootEnded], 2);

    a.takeover().unwrap();
    assert_eq!(a.promote(2, 1), Err(Refusal::BootEnded));
    assert!(!a.promoted());
    a.promote(2, 2).unwrap();
    // A repeated confirmation naming an ended boot is refused too.
    assert_eq!(a.promote(2, 1), Err(Refusal::BootEnded));
    assert_eq!(a.durable().active_boot, Some(2));
}

#[test]
fn a_stale_promotion_confirmation_is_counted() {
    let mut a = authority();
    a.takeover().unwrap();
    assert_eq!(a.promote(1, 0), Err(Refusal::WrongEpoch));
    assert_eq!(a.refusal_counts()[&Refusal::WrongEpoch], 1);
}

// A device shares no boot numbering with the guest.

#[test]
fn a_guest_boot_end_takes_nothing_from_a_device() {
    let t = Terms {
        parts: 1,
        ..device_question()
    };
    let mut a = Authority::new();
    a.accept(ID, t).unwrap();
    a.apply(ID, Event::AcceptPart { number: 1, now: 0 })
        .unwrap();
    let rx = fresh(&mut a, 1);
    let first = a.request(ID, rx, device_ask(0, 1)).unwrap();
    a.end_boot(0);
    assert!(a.session_open((0, 0, 0)));
    // The same request again, the same session, and the device's own fetch.
    assert_eq!(a.request(ID, rx, device_ask(0, 1)).unwrap(), first);
    a.fetch(ID, 1, 1, Some(0)).unwrap();
    assert_eq!(a.request(ID, plain(2), device_ask(1, 1)).unwrap().len(), 1);

    // And a session first opened after the guest's boot ended.
    let mut b = Authority::new();
    b.accept(ID, device_question()).unwrap();
    b.end_boot(0);
    let rx = fresh(&mut b, 1);
    assert_eq!(b.request(ID, rx, device_ask(0, 1)).unwrap().len(), 1);
}
