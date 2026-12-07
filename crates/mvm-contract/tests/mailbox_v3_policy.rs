//! V3 mailbox: capability, revocation snapshot and result manifest.

use mvm_contract::protocol::mailbox::v3::core::Priority;
use mvm_contract::protocol::mailbox::v3::frame::{
    Record, Signed, decode_unsigned, encode_unsigned,
};
use mvm_contract::protocol::mailbox::v3::policy::{Capability, Manifest, RevocationSnapshot};
use mvm_contract::protocol::mailbox::v3::wire::WireError;

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn enc<R: Record + Clone>(r: &R) -> Result<Vec<u8>, WireError> {
    Signed::assemble(r.clone(), [1; 32], [2; 64]).map(|s| s.bytes().to_vec())
}

fn capability() -> Capability {
    Capability {
        capability_id: id(1),
        issuer: id(2),
        subject: id(3),
        tenant: id(4),
        domain: id(5),
        mailbox: id(6),
        recipient: id(7),
        operations: 0b11111,
        kinds: 0b111,
        classes: 0b111111,
        highest_priority: Priority::Critical,
        content_types: vec![b"a/b".to_vec()],
        handling_ms: 1000,
        attempts: 3,
        may_carry: true,
        max_padded_body: 65_536,
        messages_per_minute: 60,
        outstanding_calls: 4,
        queue_bytes: 1 << 20,
        min_epoch: 1,
        max_epoch: 9,
        policy_epoch: 2,
        not_before: 10,
        expires: 20,
        revocation_id: id(8),
    }
}

#[test]
fn capability_round_trips() {
    let c = capability();
    let b = enc(&c).unwrap();
    assert_eq!(Signed::<Capability>::decode(&b).unwrap().record(), &c);
}

#[test]
fn undefined_operation_kind_class_bits_refused() {
    for (field, bad) in [
        ("operations", 1u16 << 5),
        ("kinds", 1 << 3),
        ("classes", 1 << 6),
    ] {
        let mut c = capability();
        match field {
            "operations" => c.operations = bad,
            "kinds" => c.kinds = u8::try_from(bad).unwrap(),
            _ => c.classes = bad,
        }
        assert_eq!(enc(&c).err(), Some(WireError::ReservedBits), "{field}");
    }
}

#[test]
fn attempts_are_one_to_eight() {
    for attempts in [0u8, 9] {
        let mut c = capability();
        c.attempts = attempts;
        assert_eq!(enc(&c).err(), Some(WireError::UnknownValue), "{attempts}");
    }
}

#[test]
fn capability_relations_are_enforced() {
    type Change = fn(&mut Capability);
    let cases: [(&str, Change); 6] = [
        ("min epoch above max", |c| c.min_epoch = 10),
        ("expiry equal to not-before", |c| c.expires = c.not_before),
        ("max padded body not a power of two", |c| {
            c.max_padded_body = 3000
        }),
        ("max padded body below 1 KiB", |c| c.max_padded_body = 512),
        ("max padded body above 2 MiB", |c| {
            c.max_padded_body = 4_194_304
        }),
        ("a control byte in a content type", |c| {
            c.content_types = vec![vec![b'a', 0x07]]
        }),
    ];
    for (why, change) in cases {
        let mut c = capability();
        change(&mut c);
        assert_eq!(enc(&c).err(), Some(WireError::UnknownValue), "{why}");
    }
    let mut c = capability();
    c.content_types = vec![b" ~".to_vec()];
    c.min_epoch = 9;
    c.max_padded_body = 2_097_152;
    enc(&c).unwrap();
}

#[test]
fn thirty_two_maximum_content_types_fit() {
    let mut c = capability();
    c.content_types = (0..32u8).map(|n| vec![b'A' + n; 128]).collect();
    let b = enc(&c).unwrap();
    assert!(b.len() <= Capability::MAX_BYTES, "{}", b.len());
    assert_eq!(Signed::<Capability>::decode(&b).unwrap().record(), &c);
}

#[test]
fn content_types_are_one_to_thirty_two_ascending_and_bounded() {
    let mut c = capability();
    c.content_types = vec![];
    assert_eq!(enc(&c).err(), Some(WireError::BadCount));
    c.content_types = (0..33u8).map(|n| vec![b'A' + n]).collect();
    assert_eq!(enc(&c).err(), Some(WireError::BadCount));
    c.content_types = vec![b"b".to_vec(), b"a".to_vec()];
    assert_eq!(enc(&c).err(), Some(WireError::Unordered));
    c.content_types = vec![b"a".to_vec(), b"a".to_vec()];
    assert_eq!(enc(&c).err(), Some(WireError::Unordered));
    c.content_types = vec![vec![b'a'; 129]];
    assert_eq!(enc(&c).err(), Some(WireError::TooLong));
}

fn snapshot(n: u8) -> RevocationSnapshot {
    RevocationSnapshot {
        domain: id(1),
        version: 2,
        issued: 10,
        expires: 20,
        revoked: (1..=n).map(id).collect(),
    }
}

#[test]
fn sixty_four_revocations_fit_and_sixty_five_are_refused() {
    let s = snapshot(64);
    let b = enc(&s).unwrap();
    assert!(b.len() <= RevocationSnapshot::MAX_BYTES);
    assert_eq!(
        Signed::<RevocationSnapshot>::decode(&b).unwrap().record(),
        &s
    );
    assert_eq!(enc(&snapshot(65)).err(), Some(WireError::BadCount));
    enc(&snapshot(0)).unwrap();
}

#[test]
fn revocations_ascend_and_expiry_follows_issue() {
    let mut s = snapshot(2);
    s.revoked.swap(0, 1);
    assert_eq!(enc(&s).err(), Some(WireError::Unordered));
    let mut s = snapshot(1);
    s.expires = 10;
    assert_eq!(enc(&s).err(), Some(WireError::UnknownValue));
}

fn manifest(parts: u16) -> Manifest {
    Manifest {
        result: id(1),
        part_count: parts,
        total_bytes: (u64::from(parts) + 1) * 1024,
        whole_digest: id(2),
        commitments: (0..parts).map(|n| id(n as u8)).collect(),
    }
}

#[test]
fn manifest_round_trips_and_fits_at_256_parts() {
    for parts in [1, 256] {
        let m = manifest(parts);
        let b = encode_unsigned(&m).unwrap();
        assert!(b.len() <= Manifest::MAX_BYTES, "{}", b.len());
        assert_eq!(decode_unsigned::<Manifest>(&b).unwrap(), m);
    }
}

#[test]
fn manifest_count_zero_and_257_refused() {
    assert_eq!(
        encode_unsigned(&manifest(0)).err(),
        Some(WireError::BadCount)
    );
    assert_eq!(
        encode_unsigned(&manifest(257)).err(),
        Some(WireError::BadCount)
    );
}

#[test]
fn manifest_has_one_commitment_per_part() {
    let mut m = manifest(3);
    m.commitments.pop();
    assert_eq!(encode_unsigned(&m).err(), Some(WireError::BadCount));
    // Same on the wire: a count of 3 followed by two commitments is truncated,
    // and a part count that disagrees with the list is refused.
    let mut ok = encode_unsigned(&manifest(3)).unwrap();
    ok[9 + 32 + 1] = 4; // part count 4, list still has 3
    assert_eq!(
        decode_unsigned::<Manifest>(&ok).err(),
        Some(WireError::BadCount)
    );
}

#[test]
fn revocation_snapshot_version_zero_is_refused() {
    let mut s = snapshot(1);
    s.version = 0;
    assert_eq!(enc(&s).err(), Some(WireError::UnknownValue));
}

#[test]
fn a_manifest_total_is_at_most_count_plus_one_times_two_mib() {
    let mut m = manifest(3);
    m.total_bytes = 4 * 2_097_152;
    encode_unsigned(&m).unwrap();
    m.total_bytes += 1;
    assert_eq!(encode_unsigned(&m).err(), Some(WireError::UnknownValue));
    m.total_bytes = 4 * 1024;
    encode_unsigned(&m).unwrap();
    m.total_bytes -= 1;
    assert_eq!(encode_unsigned(&m).err(), Some(WireError::UnknownValue));
}
