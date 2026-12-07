//! V3 mailbox: working key certificate, challenge, enrollment and directory.

use mvm_contract::protocol::mailbox::v3::core::Role;
use mvm_contract::protocol::mailbox::v3::envelope::Encapsulation;
use mvm_contract::protocol::mailbox::v3::frame::{
    Record, Signed, decode_unsigned, encode_unsigned, key_id,
};
use mvm_contract::protocol::mailbox::v3::trust::{
    Attestation, Challenge, Directory, DirectoryEntry, Enrollment, EnrollmentRequest,
    GenerationStatement, KeyState, RotationRequest, WorkingKeyCertificate,
};
use mvm_contract::protocol::mailbox::v3::wire::WireError;

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn enc<R: Record + Clone>(r: &R) -> Result<Vec<u8>, WireError> {
    Signed::assemble(r.clone(), [1; 32], [2; 64]).map(|s| s.bytes().to_vec())
}

fn round_trip<R: Record + Clone + PartialEq + core::fmt::Debug>(r: R) -> usize {
    let b = enc(&r).unwrap();
    assert!(b.len() <= R::MAX_BYTES, "{} > {}", b.len(), R::MAX_BYTES);
    assert_eq!(Signed::<R>::decode(&b).unwrap().record(), &r);
    b.len()
}

fn cert() -> WorkingKeyCertificate {
    WorkingKeyCertificate {
        host: id(1),
        tenant: id(2),
        domain: id(3),
        mailbox: id(4),
        generation: 7,
        working_key: id(5),
        not_before: 100,
        expires: 200,
        retires_up_to: 6,
    }
}

fn enrollment() -> Enrollment {
    Enrollment {
        mailbox: id(1),
        principal: id(2),
        plan: id(3),
        boot: id(4),
        epoch: 5,
        signing_key: id(6),
        key_agreement_key: [7; 1216],
        challenge_digest: id(8),
        secret_digest: id(9),
        attestation: None,
        suites: vec![1],
    }
}

fn entry(n: u8, role: Role) -> DirectoryEntry {
    DirectoryEntry {
        key_state: KeyState::Current,
        principal: id(n),
        role,
        signing_key: id(2),
        key_agreement_key: [3; 1216],
        enrollment: id(4),
        boot: id(5),
        epoch: 6,
    }
}

#[test]
fn every_record_round_trips() {
    round_trip(cert());
    round_trip(enrollment());
    round_trip(GenerationStatement {
        host: id(1),
        tenant: id(2),
        mailbox: id(3),
        nonce: id(4),
        generation: 5,
        roster_version: 0,
        roster_digest: [0; 32],
        host_time: 6,
    });
    round_trip(Challenge {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        host_time: 4,
        encapsulation: Encapsulation::Hybrid,
        encapsulated_key: vec![1; 1120],
        sealed_secret: [2; 48],
    });
    round_trip(Directory {
        mailbox: id(1),
        version: 2,
        entries: vec![entry(1, Role::Active)],
    });
    let req = EnrollmentRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        nonce: id(4),
        key_agreement_key: [5; 1216],
    };
    let b = encode_unsigned(&req).unwrap();
    assert!(b.len() <= EnrollmentRequest::MAX_BYTES);
    assert_eq!(decode_unsigned::<EnrollmentRequest>(&b).unwrap(), req);
}

#[test]
fn certificate_expiry_after_not_before() {
    for expires in [99, 100] {
        let mut c = cert();
        c.expires = expires;
        assert_eq!(enc(&c).err(), Some(WireError::UnknownValue), "{expires}");
    }
}

#[test]
fn max_attestation_fits_enrollment() {
    let mut e = enrollment();
    e.attestation = Some(Attestation {
        kind: 2,
        evidence: vec![9; 16_384],
    });
    e.suites = vec![1, 2, 3, 4, 5, 6, 7, 8];
    round_trip(e.clone());
    e.attestation = Some(Attestation {
        kind: 2,
        evidence: vec![9; 16_385],
    });
    assert_eq!(enc(&e).err(), Some(WireError::TooLong));
}

#[test]
fn suites_are_one_to_eight_ascending_and_unknown_values_are_kept() {
    let mut e = enrollment();
    e.suites = vec![];
    assert_eq!(enc(&e).err(), Some(WireError::BadCount));
    e.suites = (1..=9).collect();
    assert_eq!(enc(&e).err(), Some(WireError::BadCount));
    e.suites = vec![2, 1];
    assert_eq!(enc(&e).err(), Some(WireError::Unordered));
    e.suites = vec![1, 1];
    assert_eq!(enc(&e).err(), Some(WireError::Unordered));
    e.suites = vec![1, 0x7777];
    round_trip(e);
}

fn entry_key(n: u8, role: Role, k: u8) -> DirectoryEntry {
    DirectoryEntry {
        key_agreement_key: [k; 1216],
        ..entry(n, role)
    }
}

/// Two keys for one (principal, role), in reader-key-identifier order.
fn key_pair(n: u8, role: Role) -> Vec<DirectoryEntry> {
    let mut v = vec![entry_key(n, role, 5), entry_key(n, role, 6)];
    v.sort_by_key(|e| key_id(&e.key_agreement_key));
    v[1].key_state = KeyState::Retiring;
    v
}

#[test]
fn thirty_six_entry_directory_fits() {
    let entries: Vec<_> = (1..=18).flat_map(|n| key_pair(n, Role::Active)).collect();
    assert_eq!(entries.len(), 36);
    let d = Directory {
        mailbox: id(1),
        version: 2,
        entries,
    };
    round_trip(d.clone());
    let mut d37 = d;
    d37.entries.push(entry(19, Role::Active));
    assert_eq!(enc(&d37).err(), Some(WireError::BadCount));
    let empty = Directory {
        mailbox: id(1),
        version: 2,
        entries: vec![],
    };
    assert_eq!(enc(&empty).err(), Some(WireError::BadCount));
}

#[test]
fn at_most_two_keys_per_principal_and_role() {
    let mut keys: Vec<_> = [5u8, 6, 7]
        .iter()
        .map(|k| entry_key(1, Role::Active, *k))
        .collect();
    keys.sort_by_key(|e| key_id(&e.key_agreement_key));
    keys[1].key_state = KeyState::Retiring;
    let mut d = Directory {
        mailbox: id(1),
        version: 2,
        entries: keys.clone(),
    };
    assert_eq!(enc(&d).err(), Some(WireError::BadCount));
    d.entries = keys[..2].to_vec();
    d.entries[1].key_state = KeyState::Retiring;
    enc(&d).unwrap();
    // Two keys each for two roles of one principal is fine.
    let mut both = key_pair(1, Role::Active);
    both.extend(key_pair(1, Role::Standby));
    d.entries = both;
    enc(&d).unwrap();
}

#[test]
fn keys_of_one_principal_and_role_ascend_by_key_identifier() {
    let mut pair = key_pair(1, Role::Active);
    let mut d = Directory {
        mailbox: id(1),
        version: 2,
        entries: pair.clone(),
    };
    enc(&d).unwrap();
    pair.reverse();
    d.entries = pair;
    assert_eq!(enc(&d).err(), Some(WireError::Unordered));
    d.entries = vec![entry(1, Role::Active), entry(1, Role::Active)];
    assert_eq!(enc(&d).err(), Some(WireError::Unordered));
}

#[test]
fn versions_advance_by_exactly_one() {
    use mvm_contract::protocol::mailbox::v3::{is_next_generation, is_next_version};
    assert!(is_next_version(4, 5));
    assert!(!is_next_version(4, 4));
    assert!(!is_next_version(4, 6));
    assert!(!is_next_version(5, 4));
    assert!(!is_next_version(u64::MAX, 0));
    assert!(is_next_generation(0, 1));
    assert!(!is_next_generation(u32::MAX, 0));
}

#[test]
fn unsorted_directory_refused() {
    let mut d = Directory {
        mailbox: id(1),
        version: 2,
        entries: vec![entry(2, Role::Active), entry(1, Role::Active)],
    };
    assert_eq!(enc(&d).err(), Some(WireError::Unordered));
    d.entries = vec![entry(1, Role::Standby), entry(1, Role::Active)];
    assert_eq!(enc(&d).err(), Some(WireError::Unordered));
    d.entries = vec![entry(1, Role::Active), entry(1, Role::Standby)];
    enc(&d).unwrap();
}

#[test]
fn short_key_agreement_key_refused() {
    let b = enc(&enrollment()).unwrap();
    // Cut the record inside the key-agreement key.
    let cut = 9 + 32 * 3 + 32 + 8 + 32 + 600;
    assert_eq!(
        Signed::<Enrollment>::decode(&b[..cut]).err(),
        Some(WireError::Truncated)
    );
    let req = EnrollmentRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        nonce: id(4),
        key_agreement_key: [5; 1216],
    };
    let b = encode_unsigned(&req).unwrap();
    assert_eq!(
        decode_unsigned::<EnrollmentRequest>(&b[..b.len() - 1]).err(),
        Some(WireError::Truncated)
    );
}

#[test]
fn challenge_key_and_algorithm_are_exact() {
    let mut c = Challenge {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        host_time: 4,
        encapsulation: Encapsulation::Hybrid,
        encapsulated_key: vec![1; 1119],
        sealed_secret: [2; 48],
    };
    assert_eq!(enc(&c).err(), Some(WireError::UnknownValue));
    c.encapsulated_key = vec![1; 1121];
    assert_eq!(enc(&c).err(), Some(WireError::UnknownValue));
}

#[test]
fn generation_and_version_zero_are_refused() {
    let mut c = cert();
    c.generation = 0;
    assert_eq!(enc(&c).err(), Some(WireError::UnknownValue));
    let g = GenerationStatement {
        host: id(1),
        tenant: id(2),
        mailbox: id(3),
        nonce: id(4),
        generation: 0,
        roster_version: 0,
        roster_digest: [0; 32],
        host_time: 6,
    };
    assert_eq!(enc(&g).err(), Some(WireError::UnknownValue));
    let d = Directory {
        mailbox: id(1),
        version: 0,
        entries: vec![entry(1, Role::Active)],
    };
    assert_eq!(enc(&d).err(), Some(WireError::UnknownValue));
}

#[test]
fn two_keys_for_one_principal_and_role_are_one_current_and_one_retiring() {
    let mut pair = key_pair(1, Role::Active);
    let mut d = Directory {
        mailbox: id(1),
        version: 2,
        entries: pair.clone(),
    };
    enc(&d).unwrap();
    pair[1].key_state = KeyState::Current;
    d.entries = pair.clone();
    assert_eq!(enc(&d).err(), Some(WireError::UnknownValue));
    pair[0].key_state = KeyState::Retiring;
    pair[1].key_state = KeyState::Retiring;
    d.entries = pair;
    assert_eq!(enc(&d).err(), Some(WireError::UnknownValue));
    // A single key may be either state.
    d.entries = vec![DirectoryEntry {
        key_state: KeyState::Retiring,
        ..entry(1, Role::Active)
    }];
    enc(&d).unwrap();
    assert_eq!(KeyState::from_wire(0), Err(WireError::UnknownValue));
    assert_eq!(KeyState::from_wire(3), Err(WireError::UnknownValue));
}

#[test]
fn the_first_certificate_may_retire_nothing() {
    let mut c = cert();
    c.generation = 1;
    c.retires_up_to = 0;
    round_trip(c);
}

#[test]
fn retires_up_to_is_below_the_certificates_own_generation() {
    for retires in [7u32, 8] {
        let mut c = cert();
        c.retires_up_to = retires;
        assert_eq!(enc(&c).err(), Some(WireError::UnknownValue), "{retires}");
    }
    let mut first = cert();
    first.generation = 1;
    first.retires_up_to = 1;
    assert_eq!(enc(&first).err(), Some(WireError::UnknownValue));
}

#[test]
fn no_roster_means_a_zero_roster_digest() {
    let mut g = GenerationStatement {
        host: id(1),
        tenant: id(2),
        mailbox: id(3),
        nonce: id(4),
        generation: 5,
        roster_version: 0,
        roster_digest: id(9),
        host_time: 6,
    };
    assert_eq!(enc(&g).err(), Some(WireError::UnknownValue));
    g.roster_version = 3;
    round_trip(g.clone());
    g.roster_digest = [0; 32];
    assert_eq!(enc(&g).err(), Some(WireError::UnknownValue));
}

#[test]
fn a_rotation_request_round_trips_and_fits() {
    let n = round_trip(RotationRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        counter: 4,
        nonce: id(5),
        new_signing_key: id(6),
        new_key_agreement_key: [7; 1216],
    });
    assert_eq!(n, 9 + 32 * 3 + 8 + 32 + 32 + 1216 + 98);
}

#[test]
fn a_rotation_request_counter_is_at_least_one() {
    let mut r = RotationRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        counter: 0,
        nonce: id(5),
        new_signing_key: id(6),
        new_key_agreement_key: [7; 1216],
    };
    assert_eq!(enc(&r).err(), Some(WireError::UnknownValue));
    r.counter = 1;
    round_trip(r);
}

#[test]
fn a_directory_names_at_most_eighteen_principal_and_role_pairs() {
    let d = |n: u8| Directory {
        mailbox: id(1),
        version: 2,
        entries: (1..=n).map(|n| entry(n, Role::Active)).collect(),
    };
    round_trip(d(18));
    assert_eq!(enc(&d(19)).err(), Some(WireError::BadCount));
}
