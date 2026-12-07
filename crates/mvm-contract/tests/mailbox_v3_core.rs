//! V3 mailbox: the signed core and the body plaintext.

use mvm_contract::protocol::mailbox::v3::core::{
    BodyPlaintext, Class, Core, CoreFlags, Kind, Priority, ReaderSlot, ResultPart, ResultPartError,
    Role, padded_size,
};
use mvm_contract::protocol::mailbox::v3::frame::{Record, Signed};
use mvm_contract::protocol::mailbox::v3::wire::WireError;

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn cast() -> Core {
    Core {
        tenant: id(1),
        domain: id(2),
        sender: id(3),
        sender_boot: id(4),
        sender_epoch: 5,
        destination: id(6),
        recipient: id(7),
        message_id: id(8),
        correlation: None,
        kind: Kind::Cast,
        in_reply_to: None,
        return_mailbox: None,
        ordering_scope: vec![],
        sequence: 1,
        created: 10,
        expires: 20,
        capability_id: id(9),
        policy_epoch: 1,
        flags: CoreFlags::default(),
        operation_id: None,
        priority: Priority::Ordinary,
        group: None,
        result_part: None,
        class: Class::Application,
        readers: vec![ReaderSlot {
            principal: id(7),
            role: Role::Active,
        }],
        body_id: id(10),
        key_fingerprint: id(11),
        padded_size: 1024,
        body_commitment: id(12),
    }
}

fn full() -> Core {
    let mut c = cast();
    c.correlation = Some(id(20));
    c.kind = Kind::Call;
    c.return_mailbox = Some(id(21));
    c.ordering_scope = vec![b's'; 64];
    c.flags = CoreFlags::from_bits(3).unwrap();
    c.operation_id = Some(id(22));
    c.priority = Priority::Supervision;
    c.group = Some((id(23), 9));
    c.result_part = Some(ResultPart {
        result: id(24),
        number: 3,
        count: 256,
        total_bytes: 1 << 29,
        first: Some(id(25)),
    });
    c.class = Class::ResultPart;
    c.readers = (1..=18)
        .map(|n| ReaderSlot {
            principal: id(n),
            role: Role::Active,
        })
        .collect();
    c
}

fn enc(c: &Core) -> Result<Vec<u8>, WireError> {
    Signed::assemble(c.clone(), [1; 32], [2; 64]).map(|s| s.bytes().to_vec())
}

fn rejects(c: &Core, want: WireError) {
    assert_eq!(enc(c).err(), Some(want), "encode");
}

#[test]
fn round_trips_a_minimal_and_a_full_core() {
    for c in [cast(), full()] {
        let b = enc(&c).unwrap();
        assert_eq!(Signed::<Core>::decode(&b).unwrap().record(), &c);
        assert!(b.len() <= <Core as Record>::MAX_BYTES);
    }
}

#[test]
fn reply_requires_in_reply_to() {
    let mut c = cast();
    c.kind = Kind::Reply;
    rejects(&c, WireError::Missing);
    c.in_reply_to = Some(id(30));
    enc(&c).unwrap();
}

#[test]
fn call_requires_return_mailbox() {
    let mut c = cast();
    c.kind = Kind::Call;
    rejects(&c, WireError::Missing);
}

#[test]
fn later_part_requires_first_digest_and_part_zero_refuses_it() {
    let mut c = cast();
    let part = |number, first| ResultPart {
        result: id(1),
        number,
        count: 4,
        total_bytes: 8192,
        first,
    };
    c.result_part = Some(part(2, None));
    rejects(&c, WireError::Missing);
    c.result_part = Some(part(0, Some(id(5))));
    rejects(&c, WireError::Unexpected);
    c.result_part = Some(part(0, None));
    enc(&c).unwrap();
    c.result_part = Some(part(2, Some(id(5))));
    enc(&c).unwrap();
    c.result_part = Some(part(4, Some(id(5))));
    enc(&c).unwrap();
}

#[test]
fn part_number_within_count() {
    let mut c = cast();
    for (number, count) in [(0u16, 0u16), (0, 257), (5, 4), (257, 256)] {
        c.result_part = Some(ResultPart {
            result: id(1),
            number,
            count,
            total_bytes: 1,
            first: (number > 0).then(|| id(2)),
        });
        assert!(enc(&c).is_err(), "{number}/{count}");
    }
}

#[test]
fn readers_one_to_eighteen_sorted_by_principal_then_role() {
    let mut c = cast();
    c.readers = vec![];
    rejects(&c, WireError::BadCount);
    c.readers = (1..=19)
        .map(|n| ReaderSlot {
            principal: id(n),
            role: Role::Active,
        })
        .collect();
    rejects(&c, WireError::BadCount);
    let r = |n, role| ReaderSlot {
        principal: id(n),
        role,
    };
    c.readers = vec![r(2, Role::Active), r(1, Role::Active)];
    rejects(&c, WireError::Unordered);
    c.readers = vec![r(1, Role::Active), r(1, Role::Active)];
    rejects(&c, WireError::Unordered);
    c.readers = vec![r(1, Role::Standby), r(1, Role::Active)];
    rejects(&c, WireError::Unordered);
    c.readers = vec![r(1, Role::Active), r(1, Role::Standby), r(2, Role::Active)];
    enc(&c).unwrap();
}

#[test]
fn reserved_flag_bit_refused() {
    assert_eq!(CoreFlags::from_bits(4), Err(WireError::ReservedBits));
    let b = enc(&cast()).unwrap();
    // Flags byte: find it by re-encoding with bit 2 forced on the wire.
    let mut c = cast();
    c.flags = CoreFlags::from_bits(1).unwrap();
    let with_one = enc(&c).unwrap();
    let i = b.iter().zip(&with_one).position(|(a, b)| a != b).unwrap();
    let mut bad = with_one;
    bad[i] = 4;
    assert_eq!(
        Signed::<Core>::decode(&bad).err(),
        Some(WireError::ReservedBits)
    );
}

#[test]
fn ordering_scope_max_64() {
    let mut c = cast();
    c.ordering_scope = vec![0; 65];
    rejects(&c, WireError::TooLong);
}

#[test]
fn padded_size_in_core_must_be_a_power_of_two_in_range() {
    for bad in [0u32, 512, 1500, 4_194_304] {
        let mut c = cast();
        c.padded_size = bad;
        rejects(&c, WireError::UnknownValue);
    }
    let mut c = cast();
    c.padded_size = 2_097_152;
    enc(&c).unwrap();
}

#[test]
fn undefined_enum_values_refused() {
    assert_eq!(Kind::from_wire(0), Err(WireError::UnknownValue));
    assert_eq!(Role::from_wire(6), Err(WireError::UnknownValue));
    assert_eq!(Class::from_wire(7), Err(WireError::UnknownValue));
    assert_eq!(Priority::from_wire(3), Err(WireError::UnknownValue));
}

fn body(len: usize) -> BodyPlaintext {
    BodyPlaintext {
        content_type: b"text/x".to_vec(),
        content_version: 1,
        causation: Some(id(1)),
        trace: b"t".to_vec(),
        value: vec![7; len],
    }
}

#[test]
fn padded_sizes_are_powers_of_two_from_1kib_to_2mib() {
    assert_eq!(padded_size(0), Some(1024));
    assert_eq!(padded_size(1024), Some(1024));
    assert_eq!(padded_size(1025), Some(2048));
    assert_eq!(padded_size(2_097_152), Some(2_097_152));
    assert_eq!(padded_size(2_097_153), None);
}

#[test]
fn body_round_trips_at_the_smallest_fitting_size() {
    let b = body(100);
    let bytes = b.encode(1024).unwrap();
    assert_eq!(bytes.len(), 1024);
    assert_eq!(BodyPlaintext::decode(&bytes).unwrap(), b);
    let big = body(1_048_576);
    let bytes = big.encode(2_097_152).unwrap();
    assert_eq!(BodyPlaintext::decode(&bytes).unwrap(), big);
}

#[test]
fn body_refuses_a_non_minimal_or_too_small_padded_size() {
    assert_eq!(body(100).encode(2048), Err(WireError::UnknownValue));
    assert_eq!(body(2000).encode(1024), Err(WireError::UnknownValue));
    let mut bytes = body(100).encode(1024).unwrap();
    bytes.extend_from_slice(&[0; 1024]); // 2048 bytes, but 1024 would hold it
    assert_eq!(BodyPlaintext::decode(&bytes), Err(WireError::UnknownValue));
}

#[test]
fn body_refuses_nonzero_padding_and_oversize_fields() {
    let mut bytes = body(100).encode(1024).unwrap();
    *bytes.last_mut().unwrap() = 1;
    assert_eq!(BodyPlaintext::decode(&bytes), Err(WireError::TrailingBytes));
    assert_eq!(body(1_048_577).encode(2_097_152), Err(WireError::TooLong));
    let mut b = body(1);
    b.content_type = vec![b'a'; 129];
    assert_eq!(b.encode(1024), Err(WireError::TooLong));
    let mut b = body(1);
    b.content_type = vec![0x7f];
    assert_eq!(b.encode(1024), Err(WireError::UnknownValue));
    let mut b = body(1);
    b.trace = vec![0; 129];
    assert_eq!(b.encode(1024), Err(WireError::TooLong));
}

fn part_zero() -> Signed<Core> {
    let mut c = cast();
    c.class = Class::ResultPart;
    c.result_part = Some(ResultPart {
        result: id(40),
        number: 0,
        count: 3,
        total_bytes: 4096,
        first: None,
    });
    sign(c)
}

fn sign(c: Core) -> Signed<Core> {
    Signed::assemble(c, [1; 32], [2; 64]).unwrap()
}

fn later_part(zero: &Signed<Core>, number: u16) -> Core {
    let mut c = zero.record().clone();
    c.message_id = id(60 + number as u8);
    c.body_id = id(70);
    c.body_commitment = id(72);
    c.padded_size = 2048;
    let p = c.result_part.as_mut().unwrap();
    p.number = number;
    p.first = Some(zero.digest());
    c
}

#[test]
fn a_part_may_differ_from_part_zero_only_in_id_time_sequence_number_digest_and_body() {
    let zero = part_zero();
    later_part(&zero, 1).check_against_part_zero(&zero).unwrap();
    let mut other_time = later_part(&zero, 2);
    other_time.created = 99;
    other_time.sequence = 99;
    other_time.check_against_part_zero(&zero).unwrap();
    later_part(&zero, 3).check_against_part_zero(&zero).unwrap();
}

#[test]
fn every_other_field_must_equal_part_zero() {
    let zero = part_zero();
    type Change = fn(&mut Core);
    let cases: Vec<(&str, Change)> = vec![
        ("tenant", |c| c.tenant = id(99)),
        ("key_fingerprint", |c| c.key_fingerprint = id(99)),
        ("domain", |c| c.domain = id(99)),
        ("sender", |c| c.sender = id(99)),
        ("sender_boot", |c| c.sender_boot = id(99)),
        ("sender_epoch", |c| c.sender_epoch = 99),
        ("destination", |c| c.destination = id(99)),
        ("recipient", |c| c.recipient = id(99)),
        ("correlation", |c| c.correlation = Some(id(99))),
        ("kind", |c| {
            c.kind = Kind::Reply;
            c.in_reply_to = Some(id(98));
        }),
        ("in_reply_to", |c| c.in_reply_to = Some(id(99))),
        ("return_mailbox", |c| c.return_mailbox = Some(id(99))),
        ("ordering_scope", |c| c.ordering_scope = vec![1]),
        ("expires", |c| c.expires = 99),
        ("capability_id", |c| c.capability_id = id(99)),
        ("policy_epoch", |c| c.policy_epoch = 99),
        ("flags", |c| c.flags = CoreFlags::from_bits(1).unwrap()),
        ("operation_id", |c| c.operation_id = Some(id(99))),
        ("priority", |c| c.priority = Priority::Critical),
        ("group", |c| c.group = Some((id(99), 1))),
        ("class", |c| c.class = Class::Application),
        ("readers", |c| {
            c.readers = vec![ReaderSlot {
                principal: id(99),
                role: Role::Active,
            }]
        }),
        ("result", |c| {
            c.result_part.as_mut().unwrap().result = id(99)
        }),
        ("count", |c| c.result_part.as_mut().unwrap().count = 2),
        ("total_bytes", |c| {
            c.result_part.as_mut().unwrap().total_bytes = 4097
        }),
    ];
    for (name, change) in cases {
        let mut part = later_part(&zero, 1);
        change(&mut part);
        assert_eq!(
            part.check_against_part_zero(&zero),
            Err(ResultPartError::Differs(name)),
            "{name}"
        );
    }
}

#[test]
fn a_part_names_the_digest_of_the_given_part_zero() {
    let zero = part_zero();
    let mut part = later_part(&zero, 1);
    part.result_part.as_mut().unwrap().first = Some(id(1));
    assert_eq!(
        part.check_against_part_zero(&zero),
        Err(ResultPartError::FirstDigestMismatch)
    );
    assert_eq!(
        cast().check_against_part_zero(&zero),
        Err(ResultPartError::NotAResultPart)
    );
    assert_eq!(
        later_part(&zero, 1).check_against_part_zero(&sign(cast())),
        Err(ResultPartError::NotAResultPart)
    );
    let other = later_part(&zero, 1);
    assert_eq!(
        later_part(&zero, 2).check_against_part_zero(&sign(other)),
        Err(ResultPartError::PartZeroIsNotZero)
    );
    assert_eq!(
        zero.record().check_against_part_zero(&zero),
        Err(ResultPartError::PartNumberIsZero)
    );
}

#[test]
fn may_be_carried_needs_safe_to_repeat() {
    let mut c = cast();
    c.flags = CoreFlags::from_bits(CoreFlags::MAY_BE_CARRIED).unwrap();
    rejects(&c, WireError::UnknownValue);
    c.flags = CoreFlags::from_bits(CoreFlags::SAFE_TO_REPEAT).unwrap();
    enc(&c).unwrap();
    c.flags = CoreFlags::from_bits(3).unwrap();
    enc(&c).unwrap();
}

#[test]
fn a_result_cannot_total_more_than_its_parts_at_the_largest_padded_size() {
    use mvm_contract::protocol::mailbox::v3::core::max_result_bytes;
    assert_eq!(max_result_bytes(1), 2 * 2_097_152);
    assert_eq!(max_result_bytes(256), 257 * 2_097_152);
    let mut c = cast();
    c.class = Class::ResultPart;
    let part = |total_bytes| ResultPart {
        result: id(1),
        number: 0,
        count: 3,
        total_bytes,
        first: None,
    };
    c.result_part = Some(part(max_result_bytes(3)));
    enc(&c).unwrap();
    c.result_part = Some(part(max_result_bytes(3) + 1));
    rejects(&c, WireError::UnknownValue);
    // And at least one smallest padded size for each of the four cores.
    c.result_part = Some(part(4 * 1024));
    enc(&c).unwrap();
    c.result_part = Some(part(4 * 1024 - 1));
    rejects(&c, WireError::UnknownValue);
}

#[test]
fn a_total_is_the_sum_of_the_padded_sizes_of_every_part() {
    use mvm_contract::protocol::mailbox::v3::core::result_total_is_padded_sum;
    let zero = part_zero();
    let mut p0 = zero.record().clone();
    p0.padded_size = 1024;
    p0.result_part.as_mut().unwrap().total_bytes = 1024 + 2048 + 2048 + 4096;
    let p0s = sign(p0.clone());
    let mut parts = vec![p0.clone()];
    for (n, size) in [(1u16, 2048u32), (2, 2048), (3, 4096)] {
        let mut c = later_part(&p0s, n);
        c.padded_size = size;
        parts.push(c);
    }
    let refs: Vec<&Core> = parts.iter().collect();
    assert!(result_total_is_padded_sum(&refs));
    assert!(!result_total_is_padded_sum(&refs[..3]), "a part is missing");
    let mut off = parts.clone();
    off[3].padded_size = 2048;
    let refs: Vec<&Core> = off.iter().collect();
    assert!(!result_total_is_padded_sum(&refs));
    // A total below the smallest possible sum is refused whatever the cores say.
    let mut zero_core = part_zero().record().clone();
    zero_core.padded_size = 1024;
    let zero_signed = sign(zero_core.clone());
    let mut low = vec![zero_core];
    for n in 1..=3u16 {
        let mut c = later_part(&zero_signed, n);
        c.padded_size = 1024;
        low.push(c);
    }
    low[0].result_part.as_mut().unwrap().total_bytes = 3 * 1024;
    let refs: Vec<&Core> = low.iter().collect();
    assert!(!result_total_is_padded_sum(&refs));
}

#[test]
fn supervision_class_needs_safe_to_repeat() {
    let mut c = cast();
    c.class = Class::Supervision;
    rejects(&c, WireError::UnknownValue);
    c.flags = CoreFlags::from_bits(CoreFlags::SAFE_TO_REPEAT).unwrap();
    enc(&c).unwrap();
}
