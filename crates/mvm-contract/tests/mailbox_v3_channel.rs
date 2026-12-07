//! V3 mailbox: channel frames.

use mvm_contract::protocol::mailbox::v3::channel::{Bundle, Frame, MAX_BODY, RefusalReason};
use mvm_contract::protocol::mailbox::v3::core::{
    Class, Core, CoreFlags, Kind, Priority, ReaderSlot, ResultPart, Role,
};
use mvm_contract::protocol::mailbox::v3::delivery::{
    Permit, Receipt, ReceiptOutcome, ReceiveRequest, Tier,
};
use mvm_contract::protocol::mailbox::v3::envelope::{
    Encapsulation, Envelope, LockSigner, ReaderLock,
};
use mvm_contract::protocol::mailbox::v3::frame::{Record, Signed, encode_unsigned};
use mvm_contract::protocol::mailbox::v3::trust::{
    Challenge, Directory, DirectoryEntry, KeyState, WorkingKeyCertificate,
};
use mvm_contract::protocol::mailbox::v3::wire::WireError;
use sha2::{Digest, Sha256};

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn sign<R: Record>(r: R) -> Signed<R> {
    Signed::assemble(r, [1; 32], [2; 64]).unwrap()
}

fn request() -> Signed<ReceiveRequest> {
    sign(ReceiveRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        epoch: 4,
        counter: 1,
        nonce: id(5),
        core_digest: None,
        part_number: None,
    })
}

fn permit() -> Signed<Permit> {
    sign(Permit {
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
    })
}

fn envelope(locks: u8, padded: u32) -> Envelope {
    let nonce = [9u8; 12];
    let ciphertext = vec![0xAB; padded as usize + 16];
    let commitment: [u8; 32] = Sha256::new()
        .chain_update(nonce)
        .chain_update(&ciphertext)
        .chain_update([7u8; 32])
        .finalize()
        .into();
    let core = sign(Core {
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
        readers: (1..=locks.max(1))
            .map(|n| ReaderSlot {
                principal: id(n),
                role: Role::Active,
            })
            .collect(),
        body_id: id(10),
        key_fingerprint: id(11),
        padded_size: padded,
        body_commitment: commitment,
    });
    let d = core.digest();
    Envelope {
        locks: (1..=locks)
            .map(|n| {
                sign(ReaderLock {
                    core_digest: d,
                    principal: id(n),
                    role: Role::Active,
                    boot: Some(id(40)),
                    key_id: id(50 + n),
                    encapsulation: Encapsulation::Hybrid,
                    encapsulated_key: vec![n; 1120],
                    sealed_key: [n; 48],
                    signer: LockSigner::Sender,
                })
            })
            .collect(),
        core,
        nonce,
        ciphertext,
        key_commitment: [7; 32],
    }
}

/// The envelope of result part 1 of 2: a core numbered above 0 and no locks.
fn part_envelope() -> Envelope {
    let mut e = envelope(0, 1024);
    let mut core = e.core.record().clone();
    core.class = Class::ResultPart;
    core.result_part = Some(ResultPart {
        result: id(40),
        number: 1,
        count: 2,
        total_bytes: 4096,
        first: Some(id(41)),
    });
    e.core = sign(core);
    e
}

fn directory(entries: u8) -> Signed<Directory> {
    sign(Directory {
        mailbox: id(1),
        version: 2,
        entries: (1..=entries)
            .map(|n| DirectoryEntry {
                key_state: KeyState::Current,
                principal: id(n),
                role: Role::Active,
                signing_key: id(2),
                key_agreement_key: [3; 1216],
                enrollment: id(4),
                boot: id(5),
                epoch: 6,
            })
            .collect(),
    })
}

fn certificate(generation: u32) -> Signed<WorkingKeyCertificate> {
    sign(WorkingKeyCertificate {
        host: id(1),
        tenant: id(2),
        domain: id(3),
        mailbox: id(4),
        generation,
        working_key: id(5),
        not_before: 100,
        expires: 200,
        retires_up_to: generation - 1,
    })
}

fn challenge() -> Signed<Challenge> {
    sign(Challenge {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        host_time: 4,
        encapsulation: Encapsulation::Hybrid,
        encapsulated_key: vec![1; 1120],
        sealed_secret: [2; 48],
    })
}

fn receipt_bytes() -> Vec<u8> {
    sign(Receipt {
        core_digest: id(1),
        outcome: ReceiptOutcome::Accepted,
        tier: Tier::LocalDurable,
        hosts_holding: 1,
        readers_present: [0x80, 0, 0],
        standby_absent: false,
        observed: 5,
        authority_generation: 2,
    })
    .bytes()
    .to_vec()
}

fn bundle(certs: usize) -> Frame {
    Frame::DeliveryBundle(Box::new(Bundle {
        permit: permit(),
        envelope: envelope(2, 1024),
        sender_directory: directory(2),
        certificates: (1..=certs as u32).map(certificate).collect(),
    }))
}

fn all_kinds() -> Vec<Frame> {
    vec![
        Frame::ReceiveRequest(Box::new(request())),
        bundle(2),
        Frame::NoMessage {
            request_digest: id(1),
        },
        Frame::PartFetch {
            permit_digest: id(2),
            part_number: 3,
        },
        Frame::Part(Box::new(part_envelope())),
        Frame::Refusal {
            request_digest: id(3),
            reason: RefusalReason::StaleCounter,
        },
        Frame::CertificateRequest {
            key_id: id(4),
            generation: 5,
        },
        Frame::Certificate(Box::new(certificate(2))),
        Frame::SessionChallengeRequest {
            mailbox: id(1),
            principal: id(2),
            boot: id(3),
            device_signature: None,
        },
        Frame::SessionChallenge(Box::new(challenge())),
        Frame::RecordSubmission {
            record: receipt_bytes(),
        },
        Frame::RecordDelivery {
            record: receipt_bytes(),
        },
        Frame::StatementRequest { nonce: id(6) },
        Frame::CommittedAnswerPull {
            operation_id: id(7),
        },
    ]
}

#[test]
fn every_kind_round_trips_with_its_kind_byte() {
    for (n, f) in all_kinds().into_iter().enumerate() {
        let b = f.encode().unwrap();
        assert_eq!(b[0] as usize, n + 1);
        assert_eq!(f.kind() as usize, n + 1);
        let len = u32::from_be_bytes(b[1..5].try_into().unwrap()) as usize;
        assert_eq!(len, b.len() - 5);
        assert_eq!(Frame::decode(&b).unwrap(), f);
    }
}

#[test]
fn a_bundle_carries_up_to_four_certificates() {
    for n in [0usize, 4] {
        let f = bundle(n);
        assert_eq!(Frame::decode(&f.encode().unwrap()).unwrap(), f);
    }
    assert_eq!(bundle(5).encode().err(), Some(WireError::BadCount));
    let mut b = bundle(1).encode().unwrap();
    let count_at = b.len() - 1 - 2 - certificate(1).bytes().len();
    b[count_at] = 5;
    assert_eq!(Frame::decode(&b).err(), Some(WireError::BadCount));
}

#[test]
fn the_largest_bundle_fits_the_frame_bound() {
    let f = Frame::DeliveryBundle(Box::new(Bundle {
        permit: permit(),
        envelope: envelope(18, 2_097_152),
        sender_directory: directory(2),
        certificates: (1..=4).map(certificate).collect(),
    }));
    let b = f.encode().unwrap();
    assert!(b.len() <= 5 + MAX_BODY, "{}", b.len());
    assert_eq!(Frame::decode(&b).unwrap(), f);
}

#[test]
fn unknown_kinds_are_refused() {
    let mut b = Frame::NoMessage {
        request_digest: id(1),
    }
    .encode()
    .unwrap();
    for kind in [0u8, 15, 255] {
        b[0] = kind;
        assert_eq!(
            Frame::decode(&b).err(),
            Some(WireError::UnknownValue),
            "{kind}"
        );
    }
}

#[test]
fn lengths_are_checked_before_anything_is_read() {
    let good = Frame::NoMessage {
        request_digest: id(1),
    }
    .encode()
    .unwrap();
    let mut over = good.clone();
    over[1..5].copy_from_slice(&(MAX_BODY as u32 + 1).to_be_bytes());
    assert_eq!(Frame::decode(&over).err(), Some(WireError::TooLong));
    let mut huge = good.clone();
    huge[1..5].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(Frame::decode(&huge).err(), Some(WireError::TooLong));
    let mut beyond = good.clone();
    beyond[1..5].copy_from_slice(&1000u32.to_be_bytes());
    assert_eq!(Frame::decode(&beyond).err(), Some(WireError::Truncated));
    assert_eq!(
        Frame::decode(&good[..good.len() - 1]).err(),
        Some(WireError::Truncated)
    );
    assert_eq!(Frame::decode(&good[..4]).err(), Some(WireError::Truncated));
    assert_eq!(Frame::decode(&[]).err(), Some(WireError::Truncated));
    let mut trailing = good;
    trailing.push(0);
    assert_eq!(
        Frame::decode(&trailing).err(),
        Some(WireError::TrailingBytes)
    );
}

#[test]
fn a_body_that_disagrees_with_its_kind_is_refused() {
    // No-message body of 31 bytes, and one of 33.
    let frame = |kind: u8, body: &[u8]| {
        let mut b = vec![kind];
        b.extend_from_slice(&(body.len() as u32).to_be_bytes());
        b.extend_from_slice(body);
        b
    };
    assert_eq!(
        Frame::decode(&frame(3, &[0; 31])).err(),
        Some(WireError::Truncated)
    );
    assert_eq!(
        Frame::decode(&frame(3, &[0; 33])).err(),
        Some(WireError::TrailingBytes)
    );
    assert_eq!(
        Frame::decode(&frame(4, &[0; 35])).err(),
        Some(WireError::TrailingBytes)
    );
    // A record that is not the right record for the kind.
    let cert = certificate(2).bytes().to_vec();
    assert!(Frame::decode(&frame(1, &cert)).is_err());
    // A corrupted record inside a record-bodied frame.
    let mut bad = cert;
    bad[0] = b'X';
    assert_eq!(
        Frame::decode(&frame(8, &bad)).err(),
        Some(WireError::BadMagic)
    );
}

#[test]
fn refusal_reasons_are_one_to_nine() {
    assert_eq!(RefusalReason::from_wire(1), Ok(RefusalReason::Malformed));
    assert_eq!(RefusalReason::from_wire(9), Ok(RefusalReason::WrongEpoch));
    for r in [0u16, 10] {
        assert_eq!(RefusalReason::from_wire(r), Err(WireError::UnknownValue));
        let mut b = Frame::Refusal {
            request_digest: id(1),
            reason: RefusalReason::Expired,
        }
        .encode()
        .unwrap();
        let n = b.len();
        b[n - 2..].copy_from_slice(&r.to_be_bytes());
        assert_eq!(
            Frame::decode(&b).err(),
            Some(WireError::UnknownValue),
            "{r}"
        );
    }
}

#[test]
fn an_unsigned_envelope_is_the_part_frame_body() {
    let e = part_envelope();
    let f = Frame::Part(Box::new(e.clone()));
    let b = f.encode().unwrap();
    // Body: 4-byte length then the envelope bytes.
    assert_eq!(
        &b[5..9],
        &(encode_unsigned(&e).unwrap().len() as u32).to_be_bytes()
    );
}

#[test]
fn a_part_frame_needs_a_core_numbered_above_zero() {
    let ordinary = envelope(0, 1024);
    assert_eq!(
        Frame::Part(Box::new(ordinary.clone())).encode().err(),
        Some(WireError::UnknownValue)
    );
    // Decoding refuses it too: build the frame bytes by hand.
    let body = len32(&encode_unsigned(&ordinary).unwrap());
    let mut bytes = vec![5u8];
    bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
    bytes.extend(body);
    assert_eq!(Frame::decode(&bytes).err(), Some(WireError::UnknownValue));
    // Part number 0 (part 0, the manifest message) is not a part either.
    let mut zero = part_envelope();
    let mut core = zero.core.record().clone();
    core.result_part.as_mut().unwrap().number = 0;
    core.result_part.as_mut().unwrap().first = None;
    zero.core = sign(core);
    assert_eq!(
        Frame::Part(Box::new(zero)).encode().err(),
        Some(WireError::UnknownValue)
    );
}

fn len32(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[..], b].concat()
}

fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend_from_slice(&(body.len() as u32).to_be_bytes());
    b.extend_from_slice(body);
    b
}

#[test]
fn a_session_challenge_request_is_96_bytes_or_160_with_a_device_signature() {
    let plain = Frame::SessionChallengeRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        device_signature: None,
    };
    let signed = Frame::SessionChallengeRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        device_signature: Some([9; 64]),
    };
    assert_eq!(plain.encode().unwrap().len(), 5 + 96);
    assert_eq!(signed.encode().unwrap().len(), 5 + 160);
    for f in [plain, signed] {
        assert_eq!(Frame::decode(&f.encode().unwrap()).unwrap(), f);
    }
    for len in [0usize, 95, 97, 128, 159, 161, 200] {
        let got = Frame::decode(&frame(9, &vec![7; len])).err();
        assert!(got.is_some(), "{len}");
    }
    assert_eq!(
        Frame::decode(&frame(9, &[7; 95])).err(),
        Some(WireError::Truncated)
    );
    assert_eq!(
        Frame::decode(&frame(9, &[7; 97])).err(),
        Some(WireError::Truncated)
    );
    assert_eq!(
        Frame::decode(&frame(9, &[7; 161])).err(),
        Some(WireError::TrailingBytes)
    );
}

#[test]
fn the_session_request_message_is_the_domain_and_the_96_bytes() {
    use mvm_contract::protocol::mailbox::v3::channel::session_request_message;
    let m = session_request_message(&id(1), &id(2), &id(3));
    assert!(m.starts_with(b"mvm.mailbox.v3.session\0"));
    assert_eq!(m.len(), "mvm.mailbox.v3.session\0".len() + 96);
    assert_eq!(&m[m.len() - 32..], &id(3));
}

#[test]
fn record_frames_carry_one_whole_record() {
    let good = receipt_bytes();
    let f = Frame::RecordSubmission {
        record: good.clone(),
    };
    assert_eq!(Frame::decode(&f.encode().unwrap()).unwrap(), f);
    // A record that is damaged, short or not a record at all is refused.
    let mut bad = good.clone();
    bad[0] = b'X';
    assert_eq!(
        Frame::RecordSubmission { record: bad }.encode().err(),
        Some(WireError::BadMagic)
    );
    assert_eq!(
        Frame::RecordSubmission {
            record: good[..good.len() - 1].to_vec()
        }
        .encode()
        .err(),
        Some(WireError::Truncated)
    );
    assert!(Frame::RecordSubmission { record: vec![] }.encode().is_err());
    // A kind 12 frame delivers only certain record types.
    let cert = certificate(2).bytes().to_vec();
    assert_eq!(
        Frame::RecordDelivery {
            record: cert.clone()
        }
        .encode()
        .err(),
        Some(WireError::UnknownValue)
    );
    Frame::RecordSubmission { record: cert }.encode().unwrap();
    // The same refusal on decode.
    let body = len32(certificate(2).bytes());
    assert_eq!(
        Frame::decode(&frame(12, &body)).err(),
        Some(WireError::UnknownValue)
    );
    Frame::decode(&frame(11, &body)).unwrap();
    // Trailing bytes after the record's own length are refused.
    let mut long = len32(&good);
    long.push(0);
    assert_eq!(
        Frame::decode(&frame(11, &long)).err(),
        Some(WireError::TrailingBytes)
    );
}

#[test]
fn statement_request_and_answer_pull_bodies_are_32_bytes() {
    for kind in [13u8, 14] {
        assert!(Frame::decode(&frame(kind, &[1; 32])).is_ok());
        assert_eq!(
            Frame::decode(&frame(kind, &[1; 31])).err(),
            Some(WireError::Truncated)
        );
        assert_eq!(
            Frame::decode(&frame(kind, &[1; 33])).err(),
            Some(WireError::TrailingBytes)
        );
    }
}
