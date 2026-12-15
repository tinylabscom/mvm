//! Sequencing model for one disk-only capture. Synthetic identities and facts
//! do not qualify authentication, persistence, native custody or deadlines.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    principal: u64,
    tenant: u64,
    operation: u64,
    request: u64,
    plan: u64,
    configuration: u64,
    owner: u64,
    generation: u64,
    disk: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Prepared,
    Armed,
    PausePending,
    Paused,
    ResumePending(Option<u64>),
    ParentRunning(Option<u64>),
    Durable(u64),
    Published(u64),
    ChildPending { disk: u64, child: u64 },
    StopRequired(StopActor),
    StopPending,
    Quarantined,
    StoppedUnderQuarantine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopActor {
    Owner,
    Watchdog,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    RecordObligation,
    SendPause,
    ConfirmPauseWithDiskFence,
    CopyComplete(u64),
    CopyRefused,
    Cancel,
    ControllerDisconnected,
    DeadlineExpired,
    RecoveryDeadlineExpired,
    RunningObservedWithoutFence,
    ConfirmOrderedRunning,
    OwnerLost,
    WatchdogLost,
    RequestBoundStop(StopActor),
    StopAuthorityLost,
    ConfirmOriginalStopped,
    CommitSealedCopy(u64),
    Publish,
    DispatchFreshAdmittedChild { disk: u64, child: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Binding,
    Phase,
    Unqualified,
}

struct Capture {
    binding: Binding,
    phase: Phase,
}

impl Capture {
    fn prepare(
        binding: Binding,
        owner_and_watchdog: bool,
        qualified_disk: bool,
    ) -> Result<Self, Refusal> {
        if !owner_and_watchdog || !qualified_disk {
            return Err(Refusal::Unqualified);
        }
        Ok(Self {
            binding,
            phase: Phase::Prepared,
        })
    }

    fn advance(&mut self, binding: Binding, event: Event) -> Result<(), Refusal> {
        if binding != self.binding {
            return Err(Refusal::Binding);
        }
        use Event::*;
        use Phase::*;
        self.phase = match (self.phase, event) {
            (Prepared, RecordObligation) => Armed,
            (Armed, SendPause) => PausePending,
            (PausePending, ConfirmPauseWithDiskFence) => Paused,
            (Paused, CopyComplete(disk)) => ResumePending(Some(disk)),
            (Paused, CopyRefused) => ResumePending(None),
            (Prepared | Armed, Cancel | ControllerDisconnected | DeadlineExpired) => {
                ParentRunning(None)
            }
            (
                PausePending | Paused | ResumePending(_),
                Cancel | ControllerDisconnected | DeadlineExpired,
            ) => ResumePending(None),
            (ResumePending(disk), ConfirmOrderedRunning) => ParentRunning(disk),
            (PausePending | Paused | ResumePending(_), RecoveryDeadlineExpired) => {
                StopRequired(StopActor::Owner)
            }
            (ParentRunning(_) | Durable(_), Cancel | ControllerDisconnected) => ParentRunning(None),
            (ParentRunning(Some(actual)), CommitSealedCopy(disk)) if actual == disk => {
                Durable(disk)
            }
            (Durable(disk), Publish) => Published(disk),
            (Published(actual), DispatchFreshAdmittedChild { disk, child }) if actual == disk => {
                ChildPending { disk, child }
            }
            (
                Prepared | Armed | PausePending | Paused | ResumePending(_) | ParentRunning(_)
                | Durable(_),
                OwnerLost,
            ) => StopRequired(StopActor::Watchdog),
            (
                Prepared | Armed | PausePending | Paused | ResumePending(_) | ParentRunning(_)
                | Durable(_),
                WatchdogLost,
            ) => StopRequired(StopActor::Owner),
            (StopRequired(expected), RequestBoundStop(actor)) if actor == expected => StopPending,
            (StopRequired(_) | StopPending, StopAuthorityLost) => Quarantined,
            (StopPending, ConfirmOriginalStopped) => StoppedUnderQuarantine,
            // In particular an unordered Running reply is not recovery proof,
            // and no transition re-dispatches an unresolved child.
            _ => return Err(Refusal::Phase),
        };
        Ok(())
    }
}

const SOURCE: Binding = Binding {
    principal: 1,
    tenant: 2,
    operation: 3,
    request: 4,
    plan: 5,
    configuration: 6,
    owner: 7,
    generation: 8,
    disk: 9,
};
const COPY: u64 = 10;
const CHILD: Event = Event::DispatchFreshAdmittedChild {
    disk: COPY,
    child: 11,
};

fn at(events: &[Event]) -> Capture {
    let mut capture = Capture::prepare(SOURCE, true, true).unwrap();
    for &event in events {
        capture.advance(SOURCE, event).unwrap();
    }
    capture
}

const PAUSE_SENT: &[Event] = &[Event::RecordObligation, Event::SendPause];
const COPIED: &[Event] = &[
    Event::RecordObligation,
    Event::SendPause,
    Event::ConfirmPauseWithDiskFence,
    Event::CopyComplete(COPY),
];

fn assert_no_child(capture: &mut Capture) {
    for event in [Event::CommitSealedCopy(COPY), Event::Publish, CHILD] {
        let before = capture.phase;
        assert_eq!(
            capture.advance(SOURCE, event),
            Err(Refusal::Phase),
            "{event:?}"
        );
        assert_eq!(capture.phase, before);
    }
}

#[test]
fn copy_requires_a_durable_obligation_and_confirmed_pause_with_disk_fence() {
    assert!(matches!(
        Capture::prepare(SOURCE, false, true),
        Err(Refusal::Unqualified)
    ));
    assert!(matches!(
        Capture::prepare(SOURCE, true, false),
        Err(Refusal::Unqualified)
    ));
    assert_eq!(
        at(&[]).advance(SOURCE, Event::SendPause),
        Err(Refusal::Phase)
    );
    assert_eq!(
        at(PAUSE_SENT).advance(SOURCE, Event::CopyComplete(COPY)),
        Err(Refusal::Phase)
    );
}

#[test]
fn resume_must_be_ordered_before_the_exact_copy_can_be_committed() {
    let mut capture = at(COPIED);
    assert_no_child(&mut capture);
    assert_eq!(
        capture.advance(SOURCE, Event::RunningObservedWithoutFence),
        Err(Refusal::Phase)
    );
    capture
        .advance(SOURCE, Event::ConfirmOrderedRunning)
        .unwrap();
    assert_eq!(
        capture.advance(SOURCE, Event::CommitSealedCopy(COPY + 1)),
        Err(Refusal::Phase)
    );
    capture
        .advance(SOURCE, Event::CommitSealedCopy(COPY))
        .unwrap();
    assert_eq!(capture.advance(SOURCE, CHILD), Err(Refusal::Phase));
    capture.advance(SOURCE, Event::Publish).unwrap();
    assert_eq!(
        capture.advance(
            SOURCE,
            Event::DispatchFreshAdmittedChild {
                disk: COPY + 1,
                child: 11
            }
        ),
        Err(Refusal::Phase)
    );
    capture.advance(SOURCE, CHILD).unwrap();
    assert_eq!(
        capture.phase,
        Phase::ChildPending {
            disk: COPY,
            child: 11
        }
    );
    assert_eq!(capture.advance(SOURCE, CHILD), Err(Refusal::Phase));
}

#[test]
fn cancellation_or_timeout_discards_the_copy_even_if_resume_later_succeeds() {
    for events in [PAUSE_SENT, &COPIED[..3], COPIED] {
        for event in [
            Event::Cancel,
            Event::ControllerDisconnected,
            Event::DeadlineExpired,
        ] {
            let mut capture = at(events);
            capture.advance(SOURCE, event).unwrap();
            assert_eq!(capture.phase, Phase::ResumePending(None));
            assert_no_child(&mut capture);
            assert_eq!(
                capture.advance(SOURCE, Event::RunningObservedWithoutFence),
                Err(Refusal::Phase)
            );
            capture
                .advance(SOURCE, Event::ConfirmOrderedRunning)
                .unwrap();
            assert_eq!(capture.phase, Phase::ParentRunning(None));
            assert_no_child(&mut capture);
        }
    }
}

#[test]
fn copy_refusal_still_requires_parent_recovery_and_cannot_publish() {
    let mut capture = at(&COPIED[..3]);
    capture.advance(SOURCE, Event::CopyRefused).unwrap();
    assert_eq!(capture.phase, Phase::ResumePending(None));
    assert_no_child(&mut capture);
    capture
        .advance(SOURCE, Event::ConfirmOrderedRunning)
        .unwrap();
    assert_no_child(&mut capture);
}

#[test]
fn stale_binding_cannot_confirm_recovery_or_authorize_stopping_another_generation() {
    for stale in [
        Binding {
            owner: 100,
            ..SOURCE
        },
        Binding {
            generation: 100,
            ..SOURCE
        },
        Binding {
            disk: 100,
            ..SOURCE
        },
        Binding {
            operation: 100,
            ..SOURCE
        },
        Binding {
            request: 100,
            ..SOURCE
        },
        Binding {
            principal: 100,
            ..SOURCE
        },
        Binding {
            tenant: 100,
            ..SOURCE
        },
        Binding {
            plan: 100,
            ..SOURCE
        },
        Binding {
            configuration: 100,
            ..SOURCE
        },
    ] {
        let mut capture = at(COPIED);
        assert_eq!(
            capture.advance(stale, Event::ConfirmOrderedRunning),
            Err(Refusal::Binding)
        );
        assert_no_child(&mut capture);
        capture.advance(SOURCE, Event::OwnerLost).unwrap();
        assert_eq!(
            capture.advance(stale, Event::RequestBoundStop(StopActor::Watchdog)),
            Err(Refusal::Binding)
        );
        capture
            .advance(SOURCE, Event::RequestBoundStop(StopActor::Watchdog))
            .unwrap();
        assert_eq!(
            capture.advance(stale, Event::ConfirmOriginalStopped),
            Err(Refusal::Binding)
        );
        assert_eq!(capture.phase, Phase::StopPending);
    }
}

#[test]
fn loss_of_owner_or_watchdog_never_turns_cessation_into_a_successful_fork() {
    for events in [PAUSE_SENT, &COPIED[..3], COPIED] {
        for (event, actor, wrong_actor) in [
            (Event::OwnerLost, StopActor::Watchdog, StopActor::Owner),
            (Event::WatchdogLost, StopActor::Owner, StopActor::Watchdog),
            (
                Event::RecoveryDeadlineExpired,
                StopActor::Owner,
                StopActor::Watchdog,
            ),
        ] {
            let mut capture = at(events);
            capture.advance(SOURCE, event).unwrap();
            assert_eq!(capture.phase, Phase::StopRequired(actor));
            assert_eq!(
                capture.advance(SOURCE, Event::ConfirmOrderedRunning),
                Err(Refusal::Phase)
            );
            assert_no_child(&mut capture);
            assert_eq!(
                capture.advance(SOURCE, Event::RequestBoundStop(wrong_actor)),
                Err(Refusal::Phase)
            );
            assert_eq!(
                capture.advance(SOURCE, Event::ConfirmOriginalStopped),
                Err(Refusal::Phase)
            );
            capture
                .advance(SOURCE, Event::RequestBoundStop(actor))
                .unwrap();
            capture
                .advance(SOURCE, Event::ConfirmOriginalStopped)
                .unwrap();
            assert_eq!(capture.phase, Phase::StoppedUnderQuarantine);
            assert_no_child(&mut capture);
        }
    }
}

#[test]
fn lost_stop_authority_retains_uncertainty_without_resume_or_publish() {
    let mut capture = at(COPIED);
    capture.advance(SOURCE, Event::OwnerLost).unwrap();
    capture.advance(SOURCE, Event::StopAuthorityLost).unwrap();
    assert_eq!(capture.phase, Phase::Quarantined);
    assert_eq!(
        capture.advance(SOURCE, Event::ConfirmOriginalStopped),
        Err(Refusal::Phase)
    );
    assert_eq!(
        capture.advance(SOURCE, Event::ConfirmOrderedRunning),
        Err(Refusal::Phase)
    );
    assert_no_child(&mut capture);
}

#[test]
fn cancellation_after_resume_or_durability_still_prevents_publication() {
    for durable in [false, true] {
        let mut capture = at(COPIED);
        capture
            .advance(SOURCE, Event::ConfirmOrderedRunning)
            .unwrap();
        if durable {
            capture
                .advance(SOURCE, Event::CommitSealedCopy(COPY))
                .unwrap();
        }
        capture.advance(SOURCE, Event::Cancel).unwrap();
        assert_no_child(&mut capture);
    }
}
