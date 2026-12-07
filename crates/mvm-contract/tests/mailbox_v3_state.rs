//! V3 mailbox: the delivery state table, one test per row, and one per refusal.

use mvm_contract::protocol::mailbox::v3::core::Kind;
use mvm_contract::protocol::mailbox::v3::state::{
    Ack, AuditKind, Effect, Event, Extension, Lease, Message, Outcome, PermitRequest, Readers,
    Record, Refusal, Release, State, Terms, step,
};

fn msg(t: Terms) -> Message {
    Message::new(t).unwrap()
}

fn reply_at(epoch: u8) -> Event {
    Event::CommittedReply {
        now: 0,
        epoch,
        boot: 0,
        digest: 1,
    }
}

fn permit(epoch: u8, now: u64) -> Event {
    Event::Permit(PermitRequest::at(epoch, now, now + 10))
}

fn ack(lease: u32, now: u64, outcome: Ack) -> Event {
    Event::Acknowledge {
        lease,
        now,
        outcome,
    }
}

fn go(m: &Message, e: &Event) -> Message {
    step(m, e)
        .unwrap_or_else(|r| panic!("{e:?} refused: {r:?}"))
        .0
}

fn refused(m: &Message, e: &Event) -> Refusal {
    step(m, e).expect_err("expected a refusal")
}

fn call() -> Terms {
    Terms::call()
}

fn cast() -> Terms {
    Terms {
        kind: Kind::Cast,
        reply_allowed: false,
        ..Terms::call()
    }
}

fn reply() -> Terms {
    Terms {
        kind: Kind::Reply,
        reply_allowed: false,
        ..Terms::call()
    }
}

fn supervision() -> Terms {
    Terms {
        supervision: true,
        kind: Kind::Cast,
        reply_allowed: false,
        ..Terms::call()
    }
}

fn leased(t: Terms) -> Message {
    go(&msg(t), &permit(1, 0))
}

fn held(t: Terms) -> Message {
    go(&leased(t), &ack(1, 1, Ack::RetryLater))
}

fn awaiting() -> Message {
    go(&leased(call()), &ack(1, 1, Ack::Processed))
}

fn carried(t: Terms) -> Message {
    go(&leased(t), &Event::Takeover)
}

fn leased_carried(t: Terms) -> Message {
    go(&carried(t), &permit(2, 20))
}

fn finished(m: &Message, o: Outcome) {
    assert_eq!(m.state, State::Finished(o));
}

fn effects(m: &Message, e: &Event) -> Vec<Effect> {
    step(m, e).unwrap().1
}

// Row: Pending, never delivered | Permit | Leased
#[test]
fn row_pending_never_permit_leases() {
    let m = go(&msg(call()), &permit(1, 0));
    assert_eq!(m.state, State::Leased);
    assert_eq!((m.attempts, m.held), (1, Some(1)));
    assert_eq!(
        m.lease,
        Some(Lease {
            epoch: 1,
            number: 1,
            attempt: 1,
            deadline: 10,
            extended_as: None
        })
    );
}

#[test]
fn a_permit_is_journaled_then_audited_then_released() {
    let fx = effects(&msg(call()), &permit(1, 0));
    assert_eq!(fx.len(), 3);
    assert_eq!(fx[0], Effect::Journal);
    assert!(matches!(fx[1], Effect::Audit(AuditKind::Permit { .. })));
    assert_eq!(
        fx[2],
        Effect::Release(Release {
            epoch: 1,
            attempt: 1,
            deadline: 10,
            extension: false,
            device: None
        })
    );
}

// Row: Pending, never delivered | Takeover | Unchanged
#[test]
fn row_pending_never_takeover_is_unchanged() {
    let m = msg(call());
    let (next, fx) = step(&m, &Event::Takeover).unwrap();
    assert_eq!(next, m);
    assert!(fx.is_empty());
}

// Row: Pending, held | Permit to the same epoch | Leased, one more attempt
#[test]
fn row_pending_held_permit_same_epoch_adds_an_attempt() {
    let m = go(&held(call()), &permit(1, 5));
    assert_eq!((m.state, m.attempts), (State::Leased, 2));
    assert_eq!(m.lease.unwrap().attempt, 2);
}

#[test]
fn a_held_message_refuses_a_permit_to_another_epoch() {
    assert_eq!(refused(&held(call()), &permit(2, 5)), Refusal::WrongEpoch);
}

// Row: Pending, held | Takeover | Carried if eligible, else finished unavailable
#[test]
fn row_pending_held_takeover_carries_when_eligible() {
    assert_eq!(go(&held(call()), &Event::Takeover).state, State::Carried);
}

#[test]
fn row_pending_held_takeover_is_unavailable_when_not_eligible() {
    let t = Terms {
        carriable: false,
        ..call()
    };
    finished(&go(&held(t), &Event::Takeover), Outcome::Unavailable);
}

#[test]
fn a_reply_is_never_carried() {
    finished(&go(&held(reply()), &Event::Takeover), Outcome::Unavailable);
}

#[test]
fn row_supervision_takeover_returns_to_pending_never_delivered() {
    let m = go(&held(supervision()), &Event::Takeover);
    assert_eq!(
        (m.state, m.held, m.attempts),
        (State::PendingNever, None, 1)
    );
}

// Row: Leased | The guest's boot ends | Pending, held if safe to repeat ...
#[test]
fn row_leased_boot_end_holds_a_safe_message() {
    let m = go(&leased(call()), &Event::BootEnd);
    assert_eq!((m.state, m.held), (State::PendingHeld, Some(1)));
}

#[test]
fn row_leased_boot_end_gives_up_an_unsafe_message() {
    let t = Terms {
        safe_to_repeat: false,
        carriable: false,
        ..call()
    };
    finished(&go(&leased(t), &Event::BootEnd), Outcome::GivenUp);
}

#[test]
fn row_leased_boot_end_repeats_supervision_and_clears_the_held_epoch() {
    let t = Terms {
        safe_to_repeat: false,
        carriable: false,
        ..supervision()
    };
    let m = go(&leased(t), &Event::BootEnd);
    assert_eq!((m.state, m.held), (State::PendingNever, None));
}

#[test]
fn row_leased_boot_end_gives_up_when_no_attempt_remains() {
    let t = Terms {
        attempt_limit: 1,
        standby_enrolled: false,
        ..call()
    };
    finished(&go(&leased(t), &Event::BootEnd), Outcome::GivenUp);
}

// Row: Pending or carried, the new copy holds no lock | Any | waits for a lock
#[test]
fn row_a_missing_lock_blocks_permits_until_it_is_added() {
    let m = go(
        &msg(call()),
        &Event::LockMissing {
            sender_gone_without_keeper: false,
        },
    );
    assert_eq!(refused(&m, &permit(1, 0)), Refusal::WaitingForLock);
    assert_eq!(
        go(&go(&m, &Event::LockAdded), &permit(1, 0)).state,
        State::Leased
    );
}

#[test]
fn row_a_missing_lock_with_the_sender_gone_is_unavailable_at_once() {
    let m = go(
        &carried(call()),
        &Event::LockMissing {
            sender_gone_without_keeper: true,
        },
    );
    finished(&m, Outcome::Unavailable);
}

// Row: Any reply core | Offered after its call finished | Refused, audited
#[test]
fn row_a_reply_after_the_call_finished_is_refused() {
    let m = go(&leased(cast()), &ack(1, 1, Ack::Processed));
    finished(&m, Outcome::Processed);
    let r = refused(&m, &reply_at(1));
    assert_eq!(r, Refusal::LateReply);
}

// Row: Any unfinished | Expiry and permission stopped together | Finished (expired)
#[test]
fn row_expiry_with_permission_stopped_is_expired() {
    let m = go(&leased(call()), &Event::PermissionStopped { now: 100 });
    finished(&m, Outcome::Expired);
}

// Row: Leased | Processed
#[test]
fn row_leased_processed_finishes_a_cast() {
    finished(
        &go(&leased(cast()), &ack(1, 1, Ack::Processed)),
        Outcome::Processed,
    );
}

#[test]
fn row_leased_processed_finishes_a_reply() {
    finished(
        &go(&leased(reply()), &ack(1, 1, Ack::Processed)),
        Outcome::Processed,
    );
}

#[test]
fn row_leased_processed_finishes_a_call_whose_permit_allows_no_reply() {
    let t = Terms {
        reply_allowed: false,
        ..call()
    };
    finished(
        &go(&leased(t), &ack(1, 1, Ack::Processed)),
        Outcome::Processed,
    );
}

#[test]
fn row_leased_processed_awaits_a_reply_for_a_call_that_allows_one() {
    assert_eq!(awaiting().state, State::AwaitingReply);
    assert_eq!(awaiting().lease, None);
}

// Row: Leased | Refused for good | Finished (dead-lettered)
#[test]
fn row_leased_refused_is_dead_lettered() {
    finished(
        &go(&leased(call()), &ack(1, 1, Ack::Refused)),
        Outcome::DeadLettered,
    );
}

// Row: Leased | Still working, first time | Leased, one extension per message
#[test]
fn row_still_working_first_time_offers_one_extension() {
    let m = go(&leased(call()), &ack(1, 1, Ack::StillWorking));
    assert_eq!((m.state, m.extension), (State::Leased, Extension::Offered));
    let fx = effects(&m, &permit(1, 2));
    let Effect::Release(r) = fx[2] else { panic!() };
    assert_eq!((r.attempt, r.extension, r.deadline), (1, true, 12));
    let m = go(&m, &permit(1, 2));
    assert_eq!(m.extension, Extension::Used);
    assert_eq!(m.attempts, 1);
    assert_eq!(m.lease.unwrap().deadline, 12);
}

#[test]
fn an_extension_permit_needs_a_later_deadline() {
    let m = go(&leased(call()), &ack(1, 1, Ack::StillWorking));
    assert_eq!(
        refused(&m, &Event::Permit(PermitRequest::at(1, 2, 10))),
        Refusal::NotInTable
    );
}

#[test]
fn a_permit_without_an_offered_extension_is_refused_while_leased() {
    assert_eq!(refused(&leased(call()), &permit(1, 2)), Refusal::NotInTable);
}

// Row: Leased | Still working, a second time, or the deadline passes after one
#[test]
fn row_still_working_a_second_time_acts_as_a_deadline() {
    let m = go(&leased(call()), &ack(1, 1, Ack::StillWorking));
    // The extension permit is permit 2.
    let m = go(&go(&m, &permit(1, 2)), &ack(2, 3, Ack::StillWorking));
    assert_eq!(m.state, State::PendingHeld);
}

#[test]
fn row_the_deadline_after_an_extension_with_no_new_request_acts_as_a_deadline() {
    let m = go(&leased(call()), &ack(1, 1, Ack::StillWorking));
    assert_eq!(
        go(&m, &Event::Deadline { now: 11 }).state,
        State::PendingHeld
    );
}

// Row: Leased | Retry later
#[test]
fn row_retry_later_holds_the_message() {
    let m = held(call());
    assert_eq!(
        (m.state, m.held, m.lease),
        (State::PendingHeld, Some(1), None)
    );
}

#[test]
fn row_retry_later_gives_up_when_no_attempt_remains() {
    let t = Terms {
        attempt_limit: 1,
        ..call()
    };
    finished(
        &go(&leased(t), &ack(1, 1, Ack::RetryLater)),
        Outcome::GivenUp,
    );
}

#[test]
fn retry_later_needs_no_safe_to_repeat_flag() {
    let t = Terms {
        safe_to_repeat: false,
        carriable: false,
        ..call()
    };
    assert_eq!(held(t).state, State::PendingHeld);
}

// Row: Leased | Deadline plus the doubt margin with no acknowledgement
#[test]
fn row_deadline_plus_margin_holds_a_safe_message() {
    let m = go(&leased(call()), &Event::Deadline { now: 11 });
    assert_eq!(m.state, State::PendingHeld);
    let fx = effects(&leased(call()), &Event::Deadline { now: 11 });
    assert!(matches!(fx[1], Effect::Audit(AuditKind::NoAcknowledgement)));
}

#[test]
fn row_deadline_plus_margin_gives_up_an_unsafe_message() {
    let t = Terms {
        safe_to_repeat: false,
        carriable: false,
        ..call()
    };
    finished(
        &go(&leased(t), &Event::Deadline { now: 11 }),
        Outcome::GivenUp,
    );
}

#[test]
fn a_deadline_inside_the_doubt_margin_is_not_due() {
    assert_eq!(
        refused(&leased(call()), &Event::Deadline { now: 10 }),
        Refusal::NotDue
    );
}

#[test]
fn a_processed_acknowledgement_wins_until_the_margin_ends() {
    let m = go(&leased(cast()), &ack(1, 10, Ack::Processed));
    finished(&m, Outcome::Processed);
    assert_eq!(
        refused(&leased(cast()), &ack(1, 11, Ack::Processed)),
        Refusal::StaleAcknowledgement
    );
}

// Row: Leased | Takeover
#[test]
fn row_leased_takeover_carries_when_eligible() {
    assert_eq!(carried(call()).state, State::Carried);
    assert_eq!(carried(call()).lease, None);
}

#[test]
fn row_leased_takeover_is_unavailable_when_not_eligible() {
    let t = Terms {
        carriable: false,
        ..call()
    };
    finished(&go(&leased(t), &Event::Takeover), Outcome::Unavailable);
}

#[test]
fn row_leased_takeover_returns_supervision_to_pending_keeping_attempts() {
    let m = go(&leased(supervision()), &Event::Takeover);
    assert_eq!(
        (m.state, m.attempts, m.held),
        (State::PendingNever, 1, None)
    );
}

// Row: Leased | Committed reply | Finished (replied)
#[test]
fn row_leased_committed_reply_finishes_replied() {
    finished(&go(&leased(call()), &reply_at(1)), Outcome::Replied);
}

#[test]
fn a_reply_to_a_call_that_allows_none_is_refused() {
    let t = Terms {
        reply_allowed: false,
        ..call()
    };
    assert_eq!(refused(&leased(t), &reply_at(1)), Refusal::ReplyNotAllowed);
}

// Row: Pending held, or awaiting reply | Committed reply | Finished (replied)
#[test]
fn row_held_and_awaiting_committed_reply_finish_replied() {
    finished(&go(&held(call()), &reply_at(1)), Outcome::Replied);
    finished(&go(&awaiting(), &reply_at(1)), Outcome::Replied);
}

// Row: Awaiting reply | Takeover
#[test]
fn row_awaiting_takeover_carries_when_eligible_and_no_handover_used() {
    assert_eq!(go(&awaiting(), &Event::Takeover).state, State::Carried);
}

#[test]
fn row_awaiting_takeover_is_given_up_after_a_handover() {
    let m = go(&leased_carried(call()), &ack(2, 21, Ack::Processed));
    assert_eq!((m.state, m.handover_used), (State::AwaitingReply, true));
    finished(&go(&m, &Event::Takeover), Outcome::GivenUp);
}

#[test]
fn row_awaiting_takeover_is_unavailable_when_never_carried_and_not_eligible() {
    let t = Terms {
        carriable: false,
        ..call()
    };
    finished(
        &go(&awaiting_with(t), &Event::Takeover),
        Outcome::Unavailable,
    );
}

// Row: Awaiting reply | The replier's boot ends | Unchanged
#[test]
fn row_awaiting_boot_end_is_unchanged() {
    let m = awaiting();
    assert_eq!(go(&m, &Event::BootEnd), m);
}

// Row: Carried, no permit yet | Permit to the promoted copy | Leased, carried
#[test]
fn row_carried_permit_is_the_one_handover() {
    let m = leased_carried(call());
    assert_eq!(
        (m.state, m.handover_used, m.attempts),
        (State::LeasedCarried, true, 1)
    );
    assert_eq!(m.lease.unwrap().attempt, 9);
    let fx = effects(&carried(call()), &permit(2, 20));
    let Effect::Release(r) = fx[2] else { panic!() };
    assert_eq!((r.attempt, r.extension), (9, false));
}

#[test]
fn a_handover_is_refused_a_second_time() {
    let mut m = carried(call());
    m.handover_used = true;
    assert_eq!(refused(&m, &permit(2, 20)), Refusal::HandoverUsed);
}

// Row: Carried, no permit yet | Takeover | Unchanged
#[test]
fn row_carried_takeover_is_unchanged() {
    let m = carried(call());
    assert_eq!(go(&m, &Event::Takeover), m);
}

// Row: Leased, carried | Processed or reply | As for leased
#[test]
fn row_leased_carried_processed_or_reply_is_as_for_leased() {
    finished(
        &go(&leased_carried(cast()), &ack(2, 21, Ack::Processed)),
        Outcome::Processed,
    );
    assert_eq!(
        go(&leased_carried(call()), &ack(2, 21, Ack::Processed)).state,
        State::AwaitingReply
    );
    finished(&go(&leased_carried(call()), &reply_at(2)), Outcome::Replied);
}

// Row: Leased, carried | Still working | the extension is used once
#[test]
fn row_leased_carried_still_working_offers_the_extension_once() {
    let m = go(&leased_carried(call()), &ack(2, 21, Ack::StillWorking));
    assert_eq!(
        (m.state, m.extension),
        (State::LeasedCarried, Extension::Offered)
    );
    let m = go(&m, &permit(2, 22));
    assert_eq!(
        (m.state, m.extension),
        (State::LeasedCarried, Extension::Used)
    );
    assert_eq!(
        go(&m, &ack(3, 23, Ack::StillWorking)).state,
        State::Finished(Outcome::GivenUp)
    );
}

// Row: Any unfinished | Permit while the snapshot is stale | None is issued
#[test]
fn row_a_stale_snapshot_issues_no_permit() {
    let stale = Event::Permit(PermitRequest {
        snapshot_stale: true,
        ..PermitRequest::at(1, 0, 10)
    });
    for m in [msg(call()), held(call()), carried(call())] {
        assert_eq!(refused(&m, &stale), Refusal::SnapshotStale);
    }
}

// Row: Pending, never delivered | Permit while an earlier sequence is open
#[test]
fn row_an_open_sequence_gap_issues_no_permit() {
    let gap = Event::Permit(PermitRequest {
        sequence_gap_open: true,
        ..PermitRequest::at(1, 0, 10)
    });
    assert_eq!(refused(&msg(call()), &gap), Refusal::SequenceGap);
    assert_eq!(
        go(
            &held(call()),
            &Event::Permit(PermitRequest {
                sequence_gap_open: true,
                ..PermitRequest::at(1, 5, 15)
            })
        )
        .state,
        State::Leased
    );
}

// Row: Pending, readers are devices | Permit to a device
fn device(approval: bool) -> Message {
    msg(Terms {
        readers: if approval {
            Readers::DeviceApproval
        } else {
            Readers::DeviceQuestion
        },
        ..call()
    })
}

fn to_device(d: u8) -> Event {
    Event::Permit(PermitRequest {
        device: Some(d),
        ..PermitRequest::at(1, 0, 10)
    })
}

fn permitted(approval: bool) -> Message {
    go(&device(approval), &to_device(0))
}

fn answer(device: u8, has_right: bool) -> Event {
    Event::DeviceAnswer {
        device,
        has_right,
        now: 0,
        digest: 1,
    }
}

#[test]
fn row_device_permits_are_two_per_device_with_no_lease() {
    let m = go(&go(&device(false), &to_device(0)), &to_device(0));
    assert_eq!((m.state, m.lease), (State::PendingNever, None));
    assert_eq!(refused(&m, &to_device(0)), Refusal::DeviceLimit);
    assert_eq!(go(&m, &to_device(1)).state, State::PendingNever);
}

#[test]
fn a_device_message_refuses_a_permit_that_names_no_device() {
    assert_eq!(refused(&device(false), &permit(1, 0)), Refusal::NotInTable);
    assert_eq!(refused(&msg(call()), &to_device(0)), Refusal::NotInTable);
}

#[test]
fn row_a_device_answer_finishes_replied_or_answered() {
    finished(&go(&permitted(false), &answer(0, true)), Outcome::Replied);
    finished(&go(&permitted(true), &answer(0, true)), Outcome::Answered);
}

// Row: Leased, carried | Retry later, refused, deadline, boot end or takeover
#[test]
fn row_leased_carried_ends_given_up_or_dead_lettered() {
    let m = leased_carried(call());
    finished(&go(&m, &ack(2, 21, Ack::RetryLater)), Outcome::GivenUp);
    finished(&go(&m, &ack(2, 21, Ack::Refused)), Outcome::DeadLettered);
    finished(&go(&m, &Event::Deadline { now: 31 }), Outcome::GivenUp);
    finished(&go(&m, &Event::BootEnd), Outcome::GivenUp);
    finished(&go(&m, &Event::Takeover), Outcome::GivenUp);
}

// Row: Any unfinished | Expiry
#[test]
fn row_expiry_finishes_every_unfinished_state() {
    let t = Terms {
        expiry: 50,
        ..call()
    };
    for m in [
        msg(t),
        held(t),
        leased(t),
        awaiting_with(t),
        carried(t),
        leased_carried(t),
    ] {
        finished(&go(&m, &Event::Expiry { now: 50 }), Outcome::Expired);
    }
}

fn awaiting_with(t: Terms) -> Message {
    go(&leased(t), &ack(1, 1, Ack::Processed))
}

#[test]
fn expiry_before_the_expiry_time_is_not_due() {
    assert_eq!(
        refused(&msg(call()), &Event::Expiry { now: 99 }),
        Refusal::NotDue
    );
}

// Row: Any unfinished | Permission revoked or expired
#[test]
fn row_permission_stopped_finishes_with_that_reason() {
    let e = Event::PermissionStopped { now: 0 };
    for m in [
        msg(call()),
        held(call()),
        leased(call()),
        awaiting(),
        carried(call()),
    ] {
        finished(&go(&m, &e), Outcome::PermissionStopped);
    }
}

// Row: Finished | Anything | Unchanged. No permit is ever issued again
#[test]
fn row_a_finished_message_never_changes_and_never_gets_a_permit() {
    let m = go(&leased(cast()), &ack(1, 1, Ack::Processed));
    for e in [
        permit(1, 2),
        Event::Takeover,
        Event::BootEnd,
        Event::Deadline { now: 99 },
        Event::Expiry { now: 100 },
        Event::PermissionStopped { now: 0 },
        Event::LockAdded,
    ] {
        let (next, fx) = step(&m, &e).unwrap();
        assert_eq!(next, m, "{e:?}");
        assert!(fx.is_empty(), "{e:?}");
    }
    assert_eq!(
        refused(&m, &ack(1, 2, Ack::Processed)),
        Refusal::StaleAcknowledgement
    );
}

// Refusals that create no state.
#[test]
fn a_pair_not_in_the_table_is_refused() {
    let pending = msg(call());
    for e in [
        Event::BootEnd,
        Event::Deadline { now: 50 },
        reply_at(1),
        ack(1, 1, Ack::Processed),
    ] {
        assert!(
            matches!(
                refused(&pending, &e),
                Refusal::NotInTable | Refusal::StaleAcknowledgement
            ),
            "{e:?}"
        );
    }
    assert_eq!(refused(&carried(call()), &reply_at(1)), Refusal::NotLive);
    assert_eq!(refused(&awaiting(), &permit(1, 5)), Refusal::NotInTable);
    assert_eq!(refused(&awaiting(), &Event::LockAdded), Refusal::NotInTable);
}

#[test]
fn an_acknowledgement_for_another_lease_is_refused() {
    let r = refused(&leased(call()), &ack(7, 1, Ack::Processed));
    assert_eq!(r, Refusal::StaleAcknowledgement);
}

#[test]
fn a_permit_never_outlives_the_message() {
    let t = Terms {
        expiry: 8,
        ..call()
    };
    assert_eq!(refused(&msg(t), &permit(1, 0)), Refusal::PastExpiry);
    assert_eq!(
        refused(&msg(call()), &Event::Permit(PermitRequest::at(1, 100, 110))),
        Refusal::PastExpiry
    );
    assert_eq!(
        refused(&msg(call()), &Event::Permit(PermitRequest::at(1, 5, 5))),
        Refusal::PastExpiry
    );
}

/// Lease and ask for a retry until the message gives up; the attempts it got.
fn attempts_until_given_up(t: Terms) -> u8 {
    let mut m = msg(t);
    loop {
        m = go(&m, &permit(1, 0));
        m = go(&m, &ack(m.lease.unwrap().number, 1, Ack::RetryLater));
        if matches!(m.state, State::Finished(_)) {
            return m.attempts;
        }
    }
}

#[test]
fn attempts_are_capped_by_the_capability_and_supervision_by_three() {
    let eight = |t: Terms| Terms {
        attempt_limit: 8,
        ..t
    };
    assert_eq!(attempts_until_given_up(eight(supervision())), 3);
    assert_eq!(attempts_until_given_up(eight(call())), 8);
}

#[test]
fn a_supervision_message_ends_at_the_cumulative_cap_across_takeovers() {
    let t = Terms {
        attempt_limit: 3,
        ..supervision()
    };
    let mut m = msg(t);
    for attempt in 1..=2u8 {
        m = go(&m, &permit(attempt, u64::from(attempt) * 20));
        m = go(&m, &Event::Takeover);
        assert_eq!((m.state, m.attempts), (State::PendingNever, attempt));
    }
    m = go(&m, &permit(3, 60));
    assert_eq!(m.attempts, 3);
    finished(&go(&m, &Event::Takeover), Outcome::GivenUp);
}

#[test]
fn the_extension_is_used_once_even_across_a_guest_reboot() {
    let m = go(&leased(call()), &ack(1, 1, Ack::StillWorking));
    let m = go(&go(&m, &permit(1, 2)), &Event::BootEnd);
    assert_eq!(
        (m.state, m.extension),
        (State::PendingHeld, Extension::Used)
    );
    let m = go(&m, &permit(1, 20));
    let m = go(&m, &ack(m.lease.unwrap().number, 21, Ack::StillWorking));
    assert_eq!(
        m.state,
        State::PendingHeld,
        "the second time, not a new offer"
    );
}

#[test]
fn a_message_that_ran_out_of_attempts_cannot_be_leased() {
    let mut m = held(call());
    m.attempts = m.attempt_limit;
    assert_eq!(refused(&m, &permit(1, 5)), Refusal::NoAttemptRemaining);
}

#[test]
fn a_device_answer_needs_a_permit_for_that_device_and_the_right() {
    assert_eq!(refused(&device(true), &answer(0, true)), Refusal::NoPermit);
    assert_eq!(
        refused(&permitted(true), &answer(1, true)),
        Refusal::NoPermit
    );
    assert_eq!(
        refused(&permitted(true), &answer(0, false)),
        Refusal::NoRight
    );
    assert_eq!(
        refused(&permitted(true), &answer(9, true)),
        Refusal::NoPermit
    );
    assert_eq!(
        refused(&leased(call()), &answer(0, true)),
        Refusal::NotInTable
    );
}

#[test]
fn an_answer_after_the_approval_expired_is_a_late_reply() {
    let m = go(&permitted(true), &Event::Expiry { now: 100 });
    assert_eq!(refused(&m, &answer(0, true)), Refusal::NotLive);
}

fn unit(parts: u8) -> Message {
    msg(Terms { parts, ..call() })
}

#[test]
fn a_large_result_is_not_delivered_until_every_part_is_accepted() {
    let m = unit(2);
    assert!(!m.complete());
    assert_eq!(refused(&m, &permit(1, 0)), Refusal::PartsMissing);
    let m = go(&m, &Event::AcceptPart { number: 2, now: 0 });
    assert_eq!(refused(&m, &permit(1, 0)), Refusal::PartsMissing);
    let m = go(&m, &Event::AcceptPart { number: 1, now: 0 });
    assert!(m.complete());
    assert_eq!(go(&m, &permit(1, 0)).state, State::Leased);
}

#[test]
fn a_part_is_accepted_once_and_within_the_count() {
    let m = go(&unit(2), &Event::AcceptPart { number: 1, now: 0 });
    assert_eq!(
        refused(&m, &Event::AcceptPart { number: 1, now: 0 }),
        Refusal::BadPart
    );
    assert_eq!(
        refused(&m, &Event::AcceptPart { number: 0, now: 0 }),
        Refusal::BadPart
    );
    assert_eq!(
        refused(&m, &Event::AcceptPart { number: 3, now: 0 }),
        Refusal::BadPart
    );
    let fx = effects(&unit(2), &Event::AcceptPart { number: 1, now: 0 });
    assert_eq!(
        fx,
        vec![Effect::Journal, Effect::Audit(AuditKind::PartAccepted)]
    );
}

#[test]
fn a_part_cannot_be_accepted_once_the_unit_is_leased() {
    let m = leased(Terms { parts: 0, ..call() });
    assert_eq!(
        refused(&m, &Event::AcceptPart { number: 1, now: 0 }),
        Refusal::NotInTable
    );
}

#[test]
fn an_unfinished_unit_expires_as_one() {
    finished(&go(&unit(3), &Event::Expiry { now: 100 }), Outcome::Expired);
}

#[test]
fn a_message_without_parts_is_complete() {
    assert!(msg(call()).complete());
}

// Regressions from the independent review.

#[test]
fn an_unclaimed_extension_offer_ends_with_its_lease_and_uses_nothing() {
    let m = go(&leased(call()), &ack(1, 0, Ack::StillWorking));
    let m = go(&m, &Event::Deadline { now: 12 });
    assert_eq!(m.state, State::PendingHeld);
    assert_eq!(m.extension, Extension::Unused);
    let m = go(&m, &permit(1, 13));
    assert_eq!(
        refused(&m, &Event::Permit(PermitRequest::at(1, 14, 30))),
        Refusal::NotInTable,
        "the new lease has no offer"
    );
}

#[test]
fn an_offer_ends_with_a_takeover_a_boot_end_and_a_refusal_too() {
    for e in [Event::Takeover, Event::BootEnd] {
        let m = go(&leased(call()), &ack(1, 0, Ack::StillWorking));
        assert_eq!(go(&m, &e).extension, Extension::Unused, "{e:?}");
    }
    let m = go(&leased(cast()), &ack(1, 0, Ack::StillWorking));
    assert_eq!(
        go(&m, &ack(1, 1, Ack::Processed)).extension,
        Extension::Unused
    );
}

#[test]
fn a_device_permit_waits_for_every_part() {
    let t = Terms {
        readers: Readers::DeviceApproval,
        parts: 2,
        ..call()
    };
    assert_eq!(refused(&msg(t), &to_device(0)), Refusal::PartsMissing);
}

#[test]
fn a_device_answer_at_or_after_expiry_is_refused() {
    let m = permitted(true);
    let late = Event::DeviceAnswer {
        device: 0,
        has_right: true,
        now: 100,
        digest: 1,
    };
    assert_eq!(refused(&m, &late), Refusal::NotLive);
}

#[test]
fn a_device_answer_needs_a_permit_that_is_still_open() {
    // A question's permit ends at its deadline (10 here), well before expiry.
    let m = permitted(false);
    let at = |now| Event::DeviceAnswer {
        device: 0,
        has_right: true,
        now,
        digest: 1,
    };
    assert_eq!(go(&m, &at(9)).state, State::Finished(Outcome::Replied));
    assert_eq!(refused(&m, &at(10)), Refusal::NoPermit);
}

#[test]
fn an_approval_permit_lasts_as_long_as_the_core() {
    let fx = effects(&device(true), &to_device(0));
    let Effect::Release(r) = fx[2] else { panic!() };
    assert_eq!(r.deadline, 100);
    let fx = effects(&device(false), &to_device(0));
    let Effect::Release(r) = fx[2] else { panic!() };
    assert_eq!(r.deadline, 10);
}

#[test]
fn a_permit_goes_only_to_a_reader() {
    let t = Terms {
        readers: Readers::DeviceQuestion,
        reader_mask: 0b01,
        ..call()
    };
    assert_eq!(refused(&msg(t), &to_device(1)), Refusal::NotAReader);
    assert_eq!(go(&msg(t), &to_device(0)).state, State::PendingNever);
}

#[test]
fn a_device_permit_follows_the_ordering_gap() {
    let gap = Event::Permit(PermitRequest {
        device: Some(0),
        sequence_gap_open: true,
        ..PermitRequest::at(1, 0, 10)
    });
    assert_eq!(refused(&device(false), &gap), Refusal::SequenceGap);
}

#[test]
fn permission_stopped_is_decided_from_the_time_not_a_flag() {
    finished(
        &go(&leased(call()), &Event::PermissionStopped { now: 99 }),
        Outcome::PermissionStopped,
    );
    finished(
        &go(&leased(call()), &Event::PermissionStopped { now: 100 }),
        Outcome::Expired,
    );
}

#[test]
fn a_part_is_not_accepted_at_or_after_expiry() {
    assert_eq!(
        refused(
            &unit(2),
            &Event::AcceptPart {
                number: 1,
                now: 100
            }
        ),
        Refusal::PastExpiry
    );
}

fn reply_with(now: u64, epoch: u8) -> Event {
    Event::CommittedReply {
        now,
        epoch,
        boot: 0,
        digest: 1,
    }
}

#[test]
fn a_reply_names_the_epoch_of_the_permit_it_answers() {
    let m = leased_carried(call());
    assert_eq!(refused(&m, &reply_with(0, 1)), Refusal::WrongEpoch);
    finished(&go(&m, &reply_with(0, 2)), Outcome::Replied);
    assert_eq!(
        refused(&held(call()), &reply_with(0, 2)),
        Refusal::WrongEpoch
    );
    assert_eq!(refused(&awaiting(), &reply_with(0, 2)), Refusal::WrongEpoch);
}

#[test]
fn a_reply_names_the_boot_of_the_permit_it_answers() {
    let other = Event::CommittedReply {
        now: 0,
        epoch: 1,
        boot: 1,
        digest: 1,
    };
    assert_eq!(refused(&leased(call()), &other), Refusal::WrongBoot);
    assert_eq!(refused(&held(call()), &other), Refusal::WrongBoot);
    assert_eq!(refused(&awaiting(), &other), Refusal::WrongBoot);
}

#[test]
fn a_reply_at_or_after_expiry_is_refused() {
    assert_eq!(
        refused(&leased(call()), &reply_with(100, 1)),
        Refusal::NotLive
    );
}

#[test]
fn a_supervision_call_awaiting_a_reply_is_not_carried_at_takeover() {
    let t = Terms {
        supervision: true,
        ..call()
    };
    let m = go(&leased(t), &ack(1, 0, Ack::Processed));
    assert_eq!(m.state, State::AwaitingReply);
    let m = go(&m, &Event::Takeover);
    assert_eq!(
        (m.state, m.attempts, m.held),
        (State::PendingNever, 1, None)
    );
    assert!(!m.handover_used);
}

#[test]
fn a_supervision_call_awaiting_a_reply_with_no_attempt_left_is_given_up() {
    let t = Terms {
        supervision: true,
        attempt_limit: 1,
        ..call()
    };
    let m = go(&leased(t), &ack(1, 0, Ack::Processed));
    finished(&go(&m, &Event::Takeover), Outcome::GivenUp);
}

#[test]
fn terms_outside_the_model_are_refused() {
    for t in [
        Terms {
            attempt_limit: 0,
            ..call()
        },
        Terms {
            attempt_limit: 9,
            ..call()
        },
        Terms {
            attempt_limit: 12,
            ..call()
        },
        Terms { parts: 9, ..call() },
        Terms {
            readers: Readers::DeviceQuestion,
            reader_mask: 0,
            ..call()
        },
        Terms {
            readers: Readers::DeviceQuestion,
            reader_mask: 0b1_0000,
            ..call()
        },
    ] {
        assert_eq!(Message::new(t), Err(Refusal::BadTerms), "{t:?}");
    }
}

#[test]
fn a_lock_that_is_already_missing_is_not_missing_again() {
    let missing = Event::LockMissing {
        sender_gone_without_keeper: false,
    };
    let m = go(&msg(call()), &missing);
    assert_eq!(refused(&m, &missing), Refusal::AlreadyMissing);
}

fn digest_reply(digest: u8, epoch: u8) -> Event {
    Event::CommittedReply {
        now: 1,
        epoch,
        boot: 0,
        digest,
    }
}

#[test]
fn a_retry_of_the_committed_reply_gets_the_same_disposition_and_another_is_refused() {
    let disposition = Effect::Record(Record::Disposition(Outcome::Replied));
    let (done, fx) = step(&leased(call()), &digest_reply(7, 1)).unwrap();
    assert_eq!(fx.last(), Some(&disposition));
    assert_eq!(
        step(&done, &digest_reply(7, 1)),
        Ok((done, vec![disposition]))
    );
    assert_eq!(refused(&done, &digest_reply(8, 1)), Refusal::LateReply);
}

#[test]
fn every_finish_releases_its_disposition_after_the_audit_entry() {
    let fx = effects(&leased(call()), &ack(1, 1, Ack::Refused));
    assert_eq!(
        fx[2],
        Effect::Record(Record::Disposition(Outcome::DeadLettered))
    );
    assert_eq!(fx[0], Effect::Journal);
}

fn offered() -> Message {
    go(&leased(call()), &ack(1, 1, Ack::StillWorking))
}

#[test]
fn no_extension_once_the_lease_has_lapsed() {
    // Deadline 10, margin 1.
    let late = Event::Permit(PermitRequest::at(1, 11, 30));
    assert_eq!(refused(&offered(), &late), Refusal::LeaseLapsed);
    go(&offered(), &Event::Permit(PermitRequest::at(1, 10, 30)));
}

#[test]
fn an_extension_goes_only_to_the_boot_that_holds_the_lease() {
    let other = Event::Permit(PermitRequest {
        boot: 1,
        ..PermitRequest::at(1, 2, 30)
    });
    assert_eq!(refused(&offered(), &other), Refusal::WrongBoot);
}

#[test]
fn still_working_again_for_the_same_permit_changes_nothing() {
    let m = offered();
    assert_eq!(step(&m, &ack(1, 2, Ack::StillWorking)), Ok((m, vec![])));
    let extended = go(&m, &permit(1, 2));
    assert_eq!(
        step(&extended, &ack(1, 3, Ack::StillWorking)),
        Ok((extended, vec![]))
    );
}

#[test]
fn a_supervision_call_takes_a_reply_after_its_lease_lapsed() {
    let t = Terms {
        supervision: true,
        ..call()
    };
    let m = go(&leased(t), &Event::Deadline { now: 11 });
    assert_eq!(m.state, State::PendingNever);
    finished(&go(&m, &digest_reply(1, 1)), Outcome::Replied);
    assert_eq!(refused(&msg(t), &digest_reply(1, 1)), Refusal::NotInTable);
}

#[test]
fn a_returned_supervision_message_does_not_wait_for_an_ordering_gap_again() {
    let m = go(&leased(supervision()), &Event::Deadline { now: 11 });
    let gap = PermitRequest {
        sequence_gap_open: true,
        ..PermitRequest::at(1, 12, 20)
    };
    go(&m, &Event::Permit(gap));
    assert_eq!(
        refused(&msg(supervision()), &Event::Permit(gap)),
        Refusal::SequenceGap
    );
}

#[test]
fn no_acknowledgement_or_permit_reaches_an_expiry() {
    let t = Terms {
        expiry: 5,
        ..call()
    };
    let m = go(&msg(t), &Event::Permit(PermitRequest::at(1, 0, 5)));
    assert_eq!(
        refused(&m, &ack(1, 5, Ack::Processed)),
        Refusal::StaleAcknowledgement
    );
    go(&m, &ack(1, 4, Ack::Processed));
    assert_eq!(
        refused(&msg(t), &Event::Permit(PermitRequest::at(1, 0, 6))),
        Refusal::PastExpiry
    );
}

#[test]
fn a_unit_sent_as_result_parts_is_never_carried() {
    let t = Terms { parts: 1, ..cast() };
    let m = go(&msg(t), &Event::AcceptPart { number: 1, now: 0 });
    let m = go(&m, &permit(1, 0));
    finished(&go(&m, &Event::Takeover), Outcome::Unavailable);
}

// After the extension is used, still working on a later lease is the second
// time; and either permit's final acknowledgement counts under the extension.

#[test]
fn still_working_on_a_later_lease_after_the_extension_is_a_second_time() {
    let m = go(&offered(), &permit(1, 2));
    let m = go(&m, &ack(1, 3, Ack::RetryLater));
    let m = go(&m, &permit(1, 4));
    let number = m.lease.unwrap().number;
    let (next, fx) = step(&m, &ack(number, 5, Ack::StillWorking)).unwrap();
    assert_eq!(next.state, State::PendingHeld);
    assert!(fx.contains(&Effect::Journal));
}

#[test]
fn after_an_extension_either_permit_ends_the_lease_until_the_extended_deadline() {
    // The first permit's deadline is 10, the extension's 12.
    let m = go(&offered(), &permit(1, 2));
    for number in [1, 2] {
        finished(
            &go(&m, &ack(number, 12, Ack::Refused)),
            Outcome::DeadLettered,
        );
        assert_eq!(
            refused(&m, &ack(number, 13, Ack::Refused)),
            Refusal::StaleAcknowledgement
        );
    }
}
