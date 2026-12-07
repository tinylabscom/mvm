//! V3 mailbox: reader locks and the envelope container.

use mvm_contract::protocol::mailbox::v3::core::{
    Class, Core, CoreFlags, Kind, Priority, ReaderSlot, ResultPart, Role,
};
use mvm_contract::protocol::mailbox::v3::envelope::{
    Encapsulation, Envelope, EnvelopeError, LockSigner, ReaderLock,
};
use mvm_contract::protocol::mailbox::v3::frame::{
    Record, Signed, decode_unsigned, encode_unsigned,
};
use mvm_contract::protocol::mailbox::v3::wire::WireError;
use sha2::{Digest, Sha256};

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn core(readers: u8, padded: u32, commitment: [u8; 32]) -> Core {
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
        readers: (1..=readers)
            .map(|n| ReaderSlot {
                principal: id(n),
                role: Role::Active,
            })
            .collect(),
        body_id: id(10),
        key_fingerprint: id(11),
        padded_size: padded,
        body_commitment: commitment,
    }
}

fn lock(core_digest: [u8; 32], n: u8) -> ReaderLock {
    ReaderLock {
        core_digest,
        principal: id(n),
        role: Role::Active,
        boot: Some(id(40)),
        key_id: id(50 + n),
        encapsulation: Encapsulation::Hybrid,
        encapsulated_key: vec![n; 1120],
        sealed_key: [n; 48],
        signer: LockSigner::Sender,
    }
}

fn sign<R: Record>(r: R) -> Signed<R> {
    Signed::assemble(r, [1; 32], [2; 64]).unwrap()
}

fn envelope(readers: u8, padded: u32) -> Envelope {
    let nonce = [9u8; 12];
    let ciphertext = vec![0xAB; padded as usize + 16];
    let commitment: [u8; 32] = Sha256::new()
        .chain_update(nonce)
        .chain_update(&ciphertext)
        .chain_update([7u8; 32])
        .finalize()
        .into();
    let core = sign(core(readers, padded, commitment));
    let d = core.digest();
    Envelope {
        locks: (1..=readers).map(|n| sign(lock(d, n))).collect(),
        core,
        nonce,
        ciphertext,
        key_commitment: [7; 32],
    }
}

#[test]
fn lock_and_envelope_round_trip() {
    let e = envelope(2, 1024);
    e.check_consistency(&[], false).unwrap();
    let b = encode_unsigned(&e).unwrap();
    assert_eq!(decode_unsigned::<Envelope>(&b).unwrap(), e);
    let l = lock([5; 32], 1);
    let s = sign(l.clone());
    assert_eq!(
        Signed::<ReaderLock>::decode(s.bytes()).unwrap().record(),
        &l
    );
}

#[test]
fn eighteen_locks_and_two_mib_body_fit() {
    let e = envelope(18, 2_097_152);
    e.check_consistency(&[], false).unwrap();
    let b = encode_unsigned(&e).unwrap();
    assert!(b.len() <= <Envelope as Record>::MAX_BYTES, "{}", b.len());
    assert_eq!(decode_unsigned::<Envelope>(&b).unwrap().locks.len(), 18);
}

#[test]
fn lock_for_another_core_is_refused() {
    let mut e = envelope(2, 1024);
    e.locks[1] = sign(lock(id(99), 2));
    assert_eq!(
        e.check_consistency(&[], false),
        Err(EnvelopeError::LockForOtherCore)
    );
}

#[test]
fn missing_reader_lock_is_refused() {
    let mut e = envelope(2, 1024);
    e.locks.pop();
    assert_eq!(
        e.check_consistency(&[], false),
        Err(EnvelopeError::MissingReaderLock)
    );
    // A lock under another role does not cover the required (principal, role).
    let mut e = envelope(1, 1024);
    let mut l = lock(e.core.digest(), 1);
    l.role = Role::Standby;
    e.locks = vec![sign(l)];
    assert_eq!(
        e.check_consistency(&[], true),
        Err(EnvelopeError::MissingReaderLock)
    );
    // With a standby enrolled the role itself is not listed.
    assert_eq!(
        e.check_consistency(&[], false),
        Err(EnvelopeError::LockForUnlistedRole)
    );
}

#[test]
fn nineteen_locks_are_refused() {
    let mut e = envelope(18, 1024);
    let d = e.core.digest();
    e.locks.push(sign(lock(d, 19)));
    assert_eq!(
        e.check_consistency(&[], false),
        Err(EnvelopeError::TooManyLocks)
    );
    assert_eq!(encode_unsigned(&e).err(), Some(WireError::BadCount));
}

#[test]
fn locks_must_ascend_by_principal_role_key() {
    let mut e = envelope(2, 1024);
    e.locks.swap(0, 1);
    assert_eq!(
        e.check_consistency(&[], false),
        Err(EnvelopeError::LocksUnordered)
    );
    assert_eq!(encode_unsigned(&e).err(), Some(WireError::Unordered));
    // Same principal and role: ordered by key identifier.
    let mut e = envelope(1, 1024);
    let d = e.core.digest();
    let mut hi = lock(d, 1);
    hi.key_id = id(200);
    let mut lo = lock(d, 1);
    lo.key_id = id(100);
    e.locks = vec![sign(hi.clone()), sign(lo.clone())];
    assert_eq!(
        e.check_consistency(&[], false),
        Err(EnvelopeError::LocksUnordered)
    );
    e.locks = vec![sign(lo), sign(hi)];
    e.check_consistency(&[], false).unwrap();
}

#[test]
fn ciphertext_length_must_be_padded_plus_tag() {
    let mut e = envelope(1, 1024);
    e.ciphertext.pop();
    assert_eq!(
        e.check_consistency(&[], false),
        Err(EnvelopeError::CiphertextLength)
    );
}

#[test]
fn flipped_ciphertext_byte_fails_commitment() {
    let mut e = envelope(1, 1024);
    e.ciphertext[0] ^= 1;
    assert_eq!(
        e.check_consistency(&[], false),
        Err(EnvelopeError::CommitmentMismatch)
    );
    let mut e = envelope(1, 1024);
    e.nonce[0] ^= 1;
    assert_eq!(
        e.check_consistency(&[], false),
        Err(EnvelopeError::CommitmentMismatch)
    );
}

#[test]
fn lock_boot_is_absent_exactly_for_keeper_and_investigator() {
    let d = id(5);
    for (role, boot, ok) in [
        (Role::Keeper, None, true),
        (Role::Investigator, None, true),
        (Role::Keeper, Some(id(1)), false),
        (Role::Active, None, false),
        (Role::Standby, Some(id(1)), true),
        (Role::Device, Some(id(1)), true),
    ] {
        let mut l = lock(d, 1);
        l.role = role;
        l.boot = boot;
        assert_eq!(
            Signed::assemble(l, [1; 32], [2; 64]).is_ok(),
            ok,
            "{role:?}"
        );
    }
}

#[test]
fn lock_key_sizes_and_values_are_exact() {
    let d = id(5);
    for len in [0usize, 1119, 1121] {
        let mut l = lock(d, 1);
        l.encapsulated_key = vec![0; len];
        assert!(Signed::assemble(l, [1; 32], [2; 64]).is_err(), "{len}");
    }
    let b = sign(lock(d, 1)).bytes().to_vec();
    // Encapsulation algorithm sits after prefix(9) + core digest(32) + principal(32)
    // + role(1) + boot(1+32) + key id(32).
    let mut bad = b.clone();
    bad[9 + 32 + 32 + 1 + 33 + 32 + 1] = 2;
    assert_eq!(
        Signed::<ReaderLock>::decode(&bad).err(),
        Some(WireError::UnknownValue)
    );
    assert_eq!(LockSigner::from_wire(3), Err(WireError::UnknownValue));
}

fn part_envelope(locks: u8) -> Envelope {
    let nonce = [9u8; 12];
    let ciphertext = vec![0xAB; 1024 + 16];
    let commitment: [u8; 32] = Sha256::new()
        .chain_update(nonce)
        .chain_update(&ciphertext)
        .chain_update([7u8; 32])
        .finalize()
        .into();
    let mut c = core(1, 1024, commitment);
    c.class = Class::ResultPart;
    c.result_part = Some(ResultPart {
        result: id(40),
        number: 1,
        count: 2,
        total_bytes: 4096,
        first: Some(id(41)),
    });
    let core = sign(c);
    let d = core.digest();
    Envelope {
        locks: (1..=locks).map(|n| sign(lock(d, n))).collect(),
        core,
        nonce,
        ciphertext,
        key_commitment: [7; 32],
    }
}

#[test]
fn a_result_part_carries_no_locks() {
    part_envelope(0).check_consistency(&[], false).unwrap();
    assert_eq!(
        part_envelope(1).check_consistency(&[], false),
        Err(EnvelopeError::LocksOnAPart)
    );
}
