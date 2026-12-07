//! V3 mailbox: sandbox roster and owner recovery records.

use mvm_contract::protocol::mailbox::v3::frame::{Record, Signed};
use mvm_contract::protocol::mailbox::v3::sandbox::{
    ApprovalAnswer, Decision, Device, OwnerRecovery, RecoveryCancellation, RecoveryEffective,
    Roster,
};
use mvm_contract::protocol::mailbox::v3::wire::WireError;

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn enc<R: Record + Clone>(r: &R) -> Result<Vec<u8>, WireError> {
    Signed::assemble(r.clone(), [1; 32], [2; 64]).map(|s| s.bytes().to_vec())
}

fn device(n: u8) -> Device {
    Device {
        principal: id(n),
        signing_key: id(2),
        key_agreement_key: [3; 1216],
        rights: 0b1111,
    }
}

fn roster(devices: u8) -> Roster {
    Roster {
        box_id: id(1),
        version: 2,
        owner_key: id(3),
        recovery_key: id(4),
        recovery_wait: 86_400_000,
        sandbox_supervisor: id(6),
        host_authority_keys: vec![id(5)],
        devices: (1..=devices).map(device).collect(),
    }
}

#[test]
fn every_record_round_trips() {
    let r = roster(2);
    let b = enc(&r).unwrap();
    assert_eq!(Signed::<Roster>::decode(&b).unwrap().record(), &r);
    let o = OwnerRecovery {
        box_id: id(1),
        old_owner: id(2),
        new_owner: id(3),
        issued: 4,
    };
    assert_eq!(
        Signed::<OwnerRecovery>::decode(&enc(&o).unwrap())
            .unwrap()
            .record(),
        &o
    );
    let c = RecoveryCancellation {
        box_id: id(1),
        recovery_digest: id(2),
    };
    assert_eq!(
        Signed::<RecoveryCancellation>::decode(&enc(&c).unwrap())
            .unwrap()
            .record(),
        &c
    );
    let e = RecoveryEffective {
        box_id: id(1),
        recovery_digest: id(2),
        started: 3,
        effective: 4,
        new_owner: id(5),
    };
    assert_eq!(
        Signed::<RecoveryEffective>::decode(&enc(&e).unwrap())
            .unwrap()
            .record(),
        &e
    );
}

#[test]
fn sixteen_devices_fit() {
    let r = roster(16);
    let b = enc(&r).unwrap();
    assert!(b.len() <= Roster::MAX_BYTES, "{}", b.len());
    assert_eq!(
        Signed::<Roster>::decode(&b).unwrap().record().devices.len(),
        16
    );
    enc(&roster(0)).unwrap();
}

#[test]
fn seventeen_refused() {
    assert_eq!(enc(&roster(17)).err(), Some(WireError::BadCount));
}

#[test]
fn devices_ascend_by_principal() {
    let mut r = roster(2);
    r.devices.swap(0, 1);
    assert_eq!(enc(&r).err(), Some(WireError::Unordered));
    r.devices = vec![device(1), device(1)];
    assert_eq!(enc(&r).err(), Some(WireError::Unordered));
}

#[test]
fn undefined_right_refused() {
    let mut r = roster(1);
    r.devices[0].rights = 1 << 5;
    assert_eq!(enc(&r).err(), Some(WireError::ReservedBits));
}

#[test]
fn new_owner_equal_to_old_refused() {
    let o = OwnerRecovery {
        box_id: id(1),
        old_owner: id(2),
        new_owner: id(2),
        issued: 4,
    };
    assert_eq!(enc(&o).err(), Some(WireError::UnknownValue));
}

#[test]
fn effective_must_follow_start() {
    for effective in [2, 3] {
        let e = RecoveryEffective {
            box_id: id(1),
            recovery_digest: id(2),
            started: 3,
            effective,
            new_owner: id(5),
        };
        assert_eq!(enc(&e).err(), Some(WireError::UnknownValue), "{effective}");
    }
}

#[test]
fn roster_version_zero_is_refused() {
    let mut r = roster(1);
    r.version = 0;
    assert_eq!(enc(&r).err(), Some(WireError::UnknownValue));
}

#[test]
fn one_to_four_host_authority_keys() {
    for (n, ok) in [(0usize, false), (1, true), (4, true), (5, false)] {
        let mut r = roster(1);
        r.host_authority_keys = (0..n as u8).map(id).collect();
        assert_eq!(enc(&r).is_ok(), ok, "{n}");
    }
    let mut r = roster(16);
    r.host_authority_keys = (0..4u8).map(id).collect();
    let b = enc(&r).unwrap();
    assert!(b.len() <= Roster::MAX_BYTES, "{}", b.len());
}

#[test]
fn an_approval_answer_has_two_decisions() {
    let a = ApprovalAnswer {
        mailbox: id(1),
        device: id(2),
        box_call_digest: id(3),
        approval_core_digest: id(4),
        operation_id: id(5),
        request_digest: id(7),
        decision: Decision::Approve,
        answered: 6,
    };
    let b = enc(&a).unwrap();
    assert!(b.len() <= ApprovalAnswer::MAX_BYTES);
    assert_eq!(Signed::<ApprovalAnswer>::decode(&b).unwrap().record(), &a);
    assert_eq!(Decision::from_wire(0), Err(WireError::UnknownValue));
    assert_eq!(Decision::from_wire(3), Err(WireError::UnknownValue));
    let deny = ApprovalAnswer {
        decision: Decision::Deny,
        ..a
    };
    enc(&deny).unwrap();
}

#[test]
fn the_approve_right_is_bit_four() {
    let mut r = roster(1);
    r.devices[0].rights = 1 << 4;
    enc(&r).unwrap();
    r.devices[0].rights = 0b1_1111;
    enc(&r).unwrap();
}

#[test]
fn an_approval_answer_may_have_a_zero_box_call_digest() {
    let a = ApprovalAnswer {
        mailbox: id(1),
        device: id(2),
        box_call_digest: [0; 32],
        approval_core_digest: id(4),
        operation_id: id(5),
        request_digest: id(7),
        decision: Decision::Approve,
        answered: 6,
    };
    let b = enc(&a).unwrap();
    assert_eq!(Signed::<ApprovalAnswer>::decode(&b).unwrap().record(), &a);
}
