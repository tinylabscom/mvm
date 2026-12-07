//! V3 mailbox: receive request, receipt, permit, acknowledgement, disposition.

use mvm_contract::protocol::mailbox::v3::core::{ReaderSlot, Role};
use mvm_contract::protocol::mailbox::v3::delivery::{
    AckOutcome, Acknowledgement, Disposition, DispositionKind, Permit, ReasonCode, Receipt,
    ReceiptOutcome, ReceiveRequest, Tier,
};
use mvm_contract::protocol::mailbox::v3::frame::{Record, Signed};
use mvm_contract::protocol::mailbox::v3::wire::WireError;

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn enc<R: Record + Clone>(r: &R) -> Result<Vec<u8>, WireError> {
    Signed::assemble(r.clone(), [1; 32], [2; 64]).map(|s| s.bytes().to_vec())
}

fn round_trip<R: Record + Clone + PartialEq + core::fmt::Debug>(r: R) {
    let b = enc(&r).unwrap();
    assert!(b.len() <= R::MAX_BYTES);
    assert_eq!(Signed::<R>::decode(&b).unwrap().record(), &r);
}

fn receipt() -> Receipt {
    Receipt {
        core_digest: id(1),
        outcome: ReceiptOutcome::Accepted,
        tier: Tier::LocalDurable,
        hosts_holding: 1,
        readers_present: [0b1100_0000, 0, 0],
        standby_absent: false,
        observed: 5,
        authority_generation: 2,
    }
}

fn permit() -> Permit {
    Permit {
        receive_request: id(1),
        core_digest: id(2),
        receipt_digest: id(3),
        receiver: id(4),
        role: Role::Active,
        boot: id(5),
        epoch: 6,
        reader_key_id: id(7),
        sender_enrollment: id(8),
        directory_version: 9,
        capability_id: id(10),
        attempt: 1,
        handover: false,
        issued: 100,
        deadline: 200,
        one_reply_allowed: false,
        caller_readers: vec![],
        authority_generation: 3,
    }
}

fn disposition(kind: DispositionKind, reply: Option<[u8; 32]>) -> Disposition {
    Disposition {
        core_digest: id(1),
        kind,
        reason: ReasonCode::None,
        epoch: 2,
        observed: 3,
        authority_generation: 4,
        reply_core_digest: reply,
    }
}

#[test]
fn every_record_round_trips() {
    round_trip(ReceiveRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        epoch: 4,
        counter: 9,
        nonce: id(5),
        core_digest: None,
        part_number: None,
    });
    round_trip(ReceiveRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        epoch: 4,
        counter: 9,
        nonce: id(5),
        core_digest: Some(id(6)),
        part_number: Some(2),
    });
    round_trip(receipt());
    round_trip(permit());
    let mut p = permit();
    p.one_reply_allowed = true;
    p.handover = true;
    p.attempt = 9;
    p.caller_readers = (1..=18)
        .map(|n| ReaderSlot {
            principal: id(n),
            role: Role::Active,
        })
        .collect();
    round_trip(p);
    round_trip(Acknowledgement {
        permit_digest: id(1),
        outcome: AckOutcome::Processed,
        reason: ReasonCode::Handler,
    });
    round_trip(disposition(DispositionKind::Expired, None));
    round_trip(disposition(DispositionKind::Replied, Some(id(9))));
}

#[test]
fn reply_readers_without_permission_refused() {
    let mut p = permit();
    p.caller_readers = vec![ReaderSlot {
        principal: id(1),
        role: Role::Active,
    }];
    assert_eq!(enc(&p).err(), Some(WireError::Unexpected));
}

#[test]
fn caller_readers_are_sorted_and_bounded() {
    let mut p = permit();
    p.one_reply_allowed = true;
    let r = |n| ReaderSlot {
        principal: id(n),
        role: Role::Active,
    };
    p.caller_readers = vec![r(2), r(1)];
    assert_eq!(enc(&p).err(), Some(WireError::Unordered));
    p.caller_readers = (1..=19).map(r).collect();
    assert_eq!(enc(&p).err(), Some(WireError::BadCount));
}

#[test]
fn deadline_not_after_issue_refused() {
    for deadline in [99, 100] {
        let mut p = permit();
        p.deadline = deadline;
        assert_eq!(enc(&p).err(), Some(WireError::UnknownValue), "{deadline}");
    }
}

#[test]
fn attempt_is_one_to_nine() {
    for attempt in [0u8, 10] {
        let mut p = permit();
        p.attempt = attempt;
        assert_eq!(enc(&p).err(), Some(WireError::UnknownValue), "{attempt}");
    }
}

#[test]
fn unknown_reason_code_refused() {
    assert_eq!(ReasonCode::from_wire(9), Ok(ReasonCode::LockLimit));
    assert_eq!(ReasonCode::from_wire(10), Err(WireError::UnknownValue));
    let a = Acknowledgement {
        permit_digest: id(1),
        outcome: AckOutcome::Processed,
        reason: ReasonCode::None,
    };
    let mut b = enc(&a).unwrap();
    let n = b.len() - 98;
    b[n - 1] = 10;
    assert_eq!(
        Signed::<Acknowledgement>::decode(&b).err(),
        Some(WireError::UnknownValue)
    );
}

#[test]
fn replied_requires_reply_digest_and_nothing_else_has_one() {
    assert_eq!(
        enc(&disposition(DispositionKind::Replied, None)).err(),
        Some(WireError::Missing)
    );
    assert_eq!(
        enc(&disposition(DispositionKind::Processed, Some(id(1)))).err(),
        Some(WireError::Unexpected)
    );
}

#[test]
fn enum_values_are_closed() {
    assert_eq!(ReceiptOutcome::from_wire(3), Err(WireError::UnknownValue));
    assert_eq!(Tier::from_wire(0), Err(WireError::UnknownValue));
    assert_eq!(AckOutcome::from_wire(5), Err(WireError::UnknownValue));
    assert_eq!(DispositionKind::from_wire(10), Err(WireError::UnknownValue));
    assert_eq!(
        DispositionKind::from_wire(8),
        Ok(DispositionKind::Processed)
    );
}

#[test]
fn readers_present_bits_start_at_the_top_of_the_first_byte() {
    let r = receipt(); // bits 0 and 1 set
    assert!(r.readers_present_valid(2));
    assert!(r.readers_present_valid(18));
    assert!(!r.readers_present_valid(1), "bit 1 is past one reader");
    let mut r = receipt();
    r.readers_present = [0, 0, 0b0100_0000]; // bit 17
    assert!(r.readers_present_valid(18));
    assert!(!r.readers_present_valid(17));
}

#[test]
fn flag_bytes_are_zero_or_one() {
    let b = enc(&receipt()).unwrap();
    // standby_absent is the byte before observed(8) and generation(4) and the trailer.
    let i = b.len() - 98 - 4 - 8 - 1;
    let mut bad = b;
    bad[i] = 2;
    assert_eq!(
        Signed::<Receipt>::decode(&bad).err(),
        Some(WireError::UnknownValue)
    );
}

#[test]
fn a_part_number_needs_a_core_digest() {
    let q = ReceiveRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        epoch: 4,
        counter: 9,
        nonce: id(5),
        core_digest: None,
        part_number: Some(1),
    };
    assert_eq!(enc(&q).err(), Some(WireError::Unexpected));
}

#[test]
fn the_ninth_permit_is_the_handover_permit() {
    let mut p = permit();
    p.attempt = 9;
    assert_eq!(enc(&p).err(), Some(WireError::UnknownValue));
    p.handover = true;
    enc(&p).unwrap();
}

#[test]
fn the_ninth_permit_and_the_handover_byte_go_together() {
    let mut p = permit();
    p.handover = true;
    assert_eq!(
        enc(&p).err(),
        Some(WireError::UnknownValue),
        "handover on attempt 1"
    );
    p.attempt = 9;
    enc(&p).unwrap();
    p.handover = false;
    assert_eq!(
        enc(&p).err(),
        Some(WireError::UnknownValue),
        "attempt 9 without handover"
    );
}

#[test]
fn a_receive_request_counter_is_at_least_one() {
    let q = ReceiveRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        epoch: 4,
        counter: 0,
        nonce: id(5),
        core_digest: None,
        part_number: None,
    };
    assert_eq!(enc(&q).err(), Some(WireError::UnknownValue));
    enc(&ReceiveRequest { counter: 1, ..q }).unwrap();
}

#[test]
fn one_reply_allowed_follows_a_call_and_a_capability_that_may_reply() {
    use mvm_contract::protocol::mailbox::v3::core::{Class, Core, CoreFlags, Kind, Priority};
    use mvm_contract::protocol::mailbox::v3::policy::Capability;
    let core = |kind| Core {
        tenant: id(1),
        domain: id(2),
        sender: id(3),
        sender_boot: id(4),
        sender_epoch: 5,
        destination: id(6),
        recipient: id(7),
        message_id: id(8),
        correlation: None,
        kind,
        in_reply_to: Some(id(1)),
        return_mailbox: Some(id(2)),
        ordering_scope: vec![],
        sequence: 1,
        created: 1,
        expires: 2,
        capability_id: id(9),
        policy_epoch: 1,
        flags: CoreFlags::default(),
        operation_id: None,
        priority: Priority::Ordinary,
        group: None,
        result_part: None,
        class: Class::Application,
        readers: vec![ReaderSlot {
            principal: id(1),
            role: Role::Active,
        }],
        body_id: id(10),
        key_fingerprint: id(11),
        padded_size: 1024,
        body_commitment: id(12),
    };
    let cap = |operations| Capability {
        capability_id: id(1),
        issuer: id(2),
        subject: id(3),
        tenant: id(4),
        domain: id(5),
        mailbox: id(6),
        recipient: id(7),
        operations,
        kinds: 0b111,
        classes: 0b111111,
        highest_priority: Priority::Critical,
        content_types: vec![b"a".to_vec()],
        handling_ms: 1,
        attempts: 1,
        may_carry: false,
        max_padded_body: 1024,
        messages_per_minute: 1,
        outstanding_calls: 1,
        queue_bytes: 1,
        min_epoch: 1,
        max_epoch: 1,
        policy_epoch: 1,
        not_before: 1,
        expires: 2,
        revocation_id: id(8),
    };
    let mut p = permit();
    p.one_reply_allowed = false;
    p.caller_readers = vec![];
    assert!(p.one_reply_allowed_matches(&core(Kind::Cast), &cap(0b100)));
    assert!(p.one_reply_allowed_matches(&core(Kind::Call), &cap(0b011)));
    assert!(!p.one_reply_allowed_matches(&core(Kind::Call), &cap(0b100)));
    p.one_reply_allowed = true;
    p.caller_readers = vec![ReaderSlot {
        principal: id(1),
        role: Role::Active,
    }];
    assert!(p.one_reply_allowed_matches(&core(Kind::Call), &cap(0b100)));
    assert!(!p.one_reply_allowed_matches(&core(Kind::Cast), &cap(0b100)));
    assert!(!p.one_reply_allowed_matches(&core(Kind::Call), &cap(0b011)));
}

#[test]
fn answered_is_outcome_nine_and_has_no_reply_digest() {
    assert_eq!(DispositionKind::from_wire(9), Ok(DispositionKind::Answered));
    enc(&disposition(DispositionKind::Answered, None)).unwrap();
    assert_eq!(
        enc(&disposition(DispositionKind::Answered, Some(id(1)))).err(),
        Some(WireError::Unexpected)
    );
}
