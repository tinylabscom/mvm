//! V3 mailbox test vectors: one JSON file per record type under
//! `tests/fixtures/mailbox_v3/`, written by this test and checked by it.
//!
//! Regenerate after an intentional format change with
//! `MVM_V3_REGEN=1 cargo nextest run -p mvm-contract -E 'binary(mailbox_v3_vectors)'`.
//! Every key here is a fixed test key and must never sign anything real.

use std::path::PathBuf;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use mvm_contract::protocol::mailbox::v3::approval::{TypedRequest, operation_id};
use mvm_contract::protocol::mailbox::v3::channel::{Frame, session_request_message};
use mvm_contract::protocol::mailbox::v3::core::{
    BodyPlaintext, Class, Core, CoreFlags, Kind, Priority, ReaderSlot, ResultPart, ResultPartError,
    Role,
};
use mvm_contract::protocol::mailbox::v3::delivery::{
    AckOutcome, Acknowledgement, Disposition, DispositionKind, Permit, ReasonCode, Receipt,
    ReceiptOutcome, ReceiveRequest, Tier,
};
use mvm_contract::protocol::mailbox::v3::envelope::{
    Encapsulation, Envelope, EnvelopeError, LockError, LockSigner, ReaderLock, key_commitment,
};
use mvm_contract::protocol::mailbox::v3::frame::{
    Record, Signed, decode_unsigned, digest, encode_unsigned, key_id, transcript,
};
use mvm_contract::protocol::mailbox::v3::policy::{Capability, Manifest, RevocationSnapshot};
use mvm_contract::protocol::mailbox::v3::sandbox::{
    ApprovalAnswer, Decision, Device, OwnerRecovery, RecoveryCancellation, RecoveryEffective,
    Roster,
};
use mvm_contract::protocol::mailbox::v3::trust::{
    Attestation, Challenge, Directory, DirectoryEntry, Enrollment, EnrollmentRequest,
    GenerationStatement, KeyState, RotationRequest, WorkingKeyCertificate,
};
use mvm_contract::protocol::mailbox::v3::wire::WireError;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TRAILER: usize = 98;

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Inspected {
    reencoded: Vec<u8>,
    digest: [u8; 32],
    /// Signer key identifier, signature and the signed message.
    signed: Option<([u8; 32], [u8; 64], Vec<u8>)>,
}

type Decoder = fn(&[u8]) -> Result<Inspected, WireError>;

fn inspect_signed<R: Record + Clone>(b: &[u8]) -> Result<Inspected, WireError> {
    let s = Signed::<R>::decode(b)?;
    let re = Signed::assemble(s.record().clone(), *s.signer(), *s.signature())?;
    Ok(Inspected {
        reencoded: re.bytes().to_vec(),
        digest: s.digest(),
        signed: Some((*s.signer(), *s.signature(), s.signed_message())),
    })
}

fn inspect_unsigned<R: Record>(b: &[u8]) -> Result<Inspected, WireError> {
    let r = decode_unsigned::<R>(b)?;
    Ok(Inspected {
        reencoded: encode_unsigned(&r)?,
        digest: digest(&r)?,
        signed: None,
    })
}

struct Valid {
    label: &'static str,
    fields: Value,
    bytes: Vec<u8>,
    digest: [u8; 32],
    transcript: Option<Vec<u8>>,
    public_key: Option<[u8; 32]>,
    signature: Option<[u8; 64]>,
}

struct Invalid {
    why: String,
    bytes: Vec<u8>,
    error: WireError,
}

struct Spec {
    name: &'static str,
    max: usize,
    signed: bool,
    decode: Decoder,
    valid: Vec<Valid>,
    extra: Vec<Invalid>,
}

fn signed_v<R: Record + Clone>(label: &'static str, rec: R, fields: Value, seed: u8) -> Valid {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = sk.verifying_key().to_bytes();
    let signer = key_id(&pk);
    let sig = sk.sign(&transcript(&rec, &signer).unwrap()).to_bytes();
    let s = Signed::assemble(rec, signer, sig).unwrap();
    Valid {
        label,
        fields,
        bytes: s.bytes().to_vec(),
        digest: s.digest(),
        transcript: Some(s.signed_message()),
        public_key: Some(pk),
        signature: Some(sig),
    }
}

fn unsigned_v<R: Record>(label: &'static str, rec: &R, fields: Value) -> Valid {
    Valid {
        label,
        fields,
        bytes: encode_unsigned(rec).unwrap(),
        digest: digest(rec).unwrap(),
        transcript: None,
        public_key: None,
        signature: None,
    }
}

fn set(b: &[u8], at: usize, v: &[u8]) -> Vec<u8> {
    let mut out = b.to_vec();
    out[at..at + v.len()].copy_from_slice(v);
    out
}

fn swap(b: &[u8], a: usize, c: usize, len: usize) -> Vec<u8> {
    let mut out = b.to_vec();
    out[a..a + len].copy_from_slice(&b[c..c + len]);
    out[c..c + len].copy_from_slice(&b[a..a + len]);
    out
}

fn inv(why: &str, bytes: Vec<u8>, error: WireError) -> Invalid {
    Invalid {
        why: why.into(),
        bytes,
        error,
    }
}

// ---- fixtures -------------------------------------------------------------

fn core_with(readers: &[(u8, Role)]) -> Core {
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
        readers: readers
            .iter()
            .map(|(n, role)| ReaderSlot {
                principal: id(*n),
                role: *role,
            })
            .collect(),
        body_id: id(10),
        key_fingerprint: id(11),
        padded_size: 1024,
        body_commitment: id(12),
    }
}

fn core_fields(c: &Core) -> Value {
    json!({
        "tenant": hx(&c.tenant), "domain": hx(&c.domain), "sender": hx(&c.sender),
        "sender_boot": hx(&c.sender_boot), "sender_epoch": c.sender_epoch,
        "destination": hx(&c.destination), "recipient": hx(&c.recipient),
        "message_id": hx(&c.message_id), "correlation": c.correlation.map(|v| hx(&v)),
        "kind": c.kind.to_wire(), "in_reply_to": c.in_reply_to.map(|v| hx(&v)),
        "return_mailbox": c.return_mailbox.map(|v| hx(&v)),
        "ordering_scope": hx(&c.ordering_scope), "sequence": c.sequence, "created": c.created,
        "expires": c.expires, "capability_id": hx(&c.capability_id), "policy_epoch": c.policy_epoch,
        "flags": c.flags.bits(), "operation_id": c.operation_id.map(|v| hx(&v)),
        "priority": c.priority.to_wire(),
        "group": c.group.map(|(g, v)| json!({"id": hx(&g), "version": v})),
        "result_part": c.result_part.map(|p| json!({
            "result": hx(&p.result), "number": p.number, "count": p.count,
            "total_bytes": p.total_bytes, "first": p.first.map(|v| hx(&v)),
        })),
        "class": c.class.to_wire(),
        "readers": c.readers.iter().map(|r| json!({"principal": hx(&r.principal), "role": r.role.to_wire()})).collect::<Vec<_>>(),
        "body_id": hx(&c.body_id), "key_fingerprint": hx(&c.key_fingerprint),
        "padded_size": c.padded_size, "body_commitment": hx(&c.body_commitment),
    })
}

fn core_spec() -> Spec {
    let one = core_with(&[(0xA1, Role::Active)]);
    let two = core_with(&[(0xA1, Role::Active), (0xA2, Role::Standby)]);
    let mut full = core_with(&(1..=18).map(|n| (n, Role::Active)).collect::<Vec<_>>());
    full.correlation = Some(id(20));
    full.kind = Kind::Call;
    full.return_mailbox = Some(id(21));
    full.ordering_scope = vec![b's'; 64];
    full.flags = CoreFlags::from_bits(3).unwrap();
    full.operation_id = Some(id(22));
    full.priority = Priority::Supervision;
    full.group = Some((id(23), 9));
    full.result_part = Some(ResultPart {
        result: id(24),
        number: 3,
        count: 256,
        total_bytes: 1 << 29,
        first: Some(id(25)),
    });
    full.class = Class::ResultPart;
    let valid = vec![
        signed_v("one reader", one.clone(), core_fields(&one), 1),
        signed_v("two readers", two.clone(), core_fields(&two), 1),
        signed_v(
            "every optional field and eighteen readers",
            full.clone(),
            core_fields(&full),
            1,
        ),
    ];
    let b = valid[0].bytes.clone();
    let b2 = valid[1].bytes.clone();
    let end = b.len() - TRAILER;
    let readers_end = end - 100;
    let count_at = readers_end - 33 - 1;
    let flags_at = 241 + 4 + 2 + 24 + 32 + 8;
    let end2 = b2.len() - TRAILER - 100;
    let (first, second) = (end2 - 66, end2 - 33);
    let extra = vec![
        inv(
            "presence byte 2 for the optional correlation id",
            set(&b, 241, &[2]),
            WireError::BadPresence,
        ),
        inv(
            "kind 9 is not defined",
            set(&b, 242, &[9]),
            WireError::UnknownValue,
        ),
        inv(
            "a reply without in-reply-to",
            set(&b, 242, &[3]),
            WireError::Missing,
        ),
        inv(
            "a call without a return mailbox",
            set(&b, 242, &[1]),
            WireError::Missing,
        ),
        inv(
            "supervision class without safe to repeat",
            set(&b, count_at - 1, &[2]),
            WireError::UnknownValue,
        ),
        inv(
            "may be carried without safe to repeat",
            set(&b, flags_at, &[2]),
            WireError::UnknownValue,
        ),
        inv(
            "reserved flag bit 2 set",
            set(&b, flags_at, &[4]),
            WireError::ReservedBits,
        ),
        inv(
            "zero required readers",
            set(&b, count_at, &[0]),
            WireError::BadCount,
        ),
        inv(
            "nineteen required readers",
            set(&b, count_at, &[19]),
            WireError::BadCount,
        ),
        inv(
            "readers out of order",
            swap(&b2, first, second, 33),
            WireError::Unordered,
        ),
        inv(
            "a duplicated reader",
            set(&b2, second, &b2[first..first + 33]),
            WireError::Unordered,
        ),
        inv(
            "padded size 1500 is not a power of two",
            set(&b, end - 36, &1500u32.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "padded size 512 is below 1 KiB",
            set(&b, end - 36, &512u32.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "total bytes above (count + 1) times 2 MiB",
            {
                let fb = &valid[2].bytes;
                let class_at = fb.len() - TRAILER - 100 - (1 + 18 * 33) - 1;
                set(fb, class_at - 41, &(257u64 * 2_097_152 + 1).to_be_bytes())
            },
            WireError::UnknownValue,
        ),
        inv(
            "total bytes below (count + 1) times 1 KiB",
            {
                let fb = &valid[2].bytes;
                let class_at = fb.len() - TRAILER - 100 - (1 + 18 * 33) - 1;
                set(fb, class_at - 41, &(257u64 * 1024 - 1).to_be_bytes())
            },
            WireError::UnknownValue,
        ),
        inv(
            "part number one past the part count",
            {
                let fb = &valid[2].bytes;
                let class_at = fb.len() - TRAILER - 100 - (1 + 18 * 33) - 1;
                set(fb, class_at - 45, &257u16.to_be_bytes())
            },
            WireError::BadCount,
        ),
        inv(
            "role 6 is not defined",
            set(&b, count_at + 1 + 32, &[6]),
            WireError::UnknownValue,
        ),
    ];
    Spec {
        name: "core",
        max: Core::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Core>,
        valid,
        extra,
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

fn lock_fields(l: &ReaderLock) -> Value {
    json!({
        "core_digest": hx(&l.core_digest), "principal": hx(&l.principal), "role": l.role.to_wire(),
        "boot": l.boot.map(|b| hx(&b)), "key_id": hx(&l.key_id), "encapsulation": l.encapsulation.to_wire(),
        "encapsulated_key": hx(&l.encapsulated_key), "sealed_key": hx(&l.sealed_key), "signer": l.signer.to_wire(),
    })
}

fn lock_spec() -> Spec {
    let l = lock(id(5), 1);
    let mut keeper = lock(id(5), 2);
    keeper.role = Role::Keeper;
    keeper.boot = None;
    keeper.signer = LockSigner::Keeper;
    let valid = vec![
        signed_v(
            "sender lock for an active reader",
            l.clone(),
            lock_fields(&l),
            2,
        ),
        signed_v(
            "keeper lock without a boot",
            keeper.clone(),
            lock_fields(&keeper),
            2,
        ),
    ];
    let b = valid[0].bytes.clone();
    let alg_at = 9 + 32 + 32 + 1 + 33 + 32;
    let extra = vec![
        inv(
            "encapsulation algorithm 2 is not defined",
            set(&b, alg_at + 1, &[2]),
            WireError::UnknownValue,
        ),
        inv(
            "lock signer 3 is not defined",
            set(&b, b.len() - TRAILER - 1, &[3]),
            WireError::UnknownValue,
        ),
        inv(
            "an active reader without a boot",
            {
                let mut v = b.clone();
                v.drain(9 + 32 + 32 + 2..9 + 32 + 32 + 2 + 32);
                v[9 + 32 + 32 + 1] = 0;
                v
            },
            WireError::Missing,
        ),
        inv(
            "encapsulated key of 1,119 bytes",
            set(&b, alg_at + 2, &1119u16.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "a keeper role with a boot present",
            set(&b, 9 + 32 + 32, &[3]),
            WireError::Unexpected,
        ),
    ];
    Spec {
        name: "reader-lock",
        max: ReaderLock::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<ReaderLock>,
        valid,
        extra,
    }
}

fn envelope_spec() -> Spec {
    let nonce = [9u8; 12];
    let ciphertext = vec![0xAB; 1024 + 16];
    let commitment: [u8; 32] = Sha256::new()
        .chain_update(nonce)
        .chain_update(&ciphertext)
        .chain_update([7u8; 32])
        .finalize()
        .into();
    let mut c = core_with(&[(1, Role::Active), (2, Role::Active)]);
    c.body_commitment = commitment;
    let core = Signed::assemble(c, [1; 32], [2; 64]).unwrap();
    let d = core.digest();
    let e = Envelope {
        locks: (1..=2)
            .map(|n| Signed::assemble(lock(d, n), [1; 32], [2; 64]).unwrap())
            .collect(),
        core,
        nonce,
        ciphertext,
        key_commitment: [7; 32],
    };
    let fields = json!({
        "core": hx(e.core.bytes()),
        "locks": e.locks.iter().map(|l| hx(l.bytes())).collect::<Vec<_>>(),
        "nonce": hx(&e.nonce), "ciphertext": hx(&e.ciphertext),
    });
    let valid = vec![unsigned_v("two locks and a 1 KiB body", &e, fields)];
    let b = valid[0].bytes.clone();
    let count_at = 9 + 2 + e.core.bytes().len();
    let first_lock = count_at + 1;
    let lock_len = 2 + e.locks[0].bytes().len();
    let extra = vec![
        inv(
            "nineteen locks",
            set(&b, count_at, &[19]),
            WireError::BadCount,
        ),
        inv(
            "locks out of order",
            swap(&b, first_lock, first_lock + lock_len, lock_len),
            WireError::Unordered,
        ),
        inv(
            "core length 65,535, checked against its bound before the input",
            set(&b, 9, &[0xFF, 0xFF]),
            WireError::TooLong,
        ),
        inv(
            "core length beyond its bound",
            set(&b, 9, &(4097u16).to_be_bytes()),
            WireError::TooLong,
        ),
        inv(
            "ciphertext length beyond its bound",
            set(&b, b.len() - 32 - 1040 - 4, &[0xFF, 0xFF, 0xFF, 0xFF]),
            WireError::TooLong,
        ),
    ];
    Spec {
        name: "envelope",
        max: Envelope::MAX_BYTES,
        signed: false,
        decode: inspect_unsigned::<Envelope>,
        valid,
        extra,
    }
}

fn receive_request_spec() -> Spec {
    let r = ReceiveRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        epoch: 4,
        counter: 9,
        nonce: id(5),
        core_digest: None,
        part_number: None,
    };
    let fields = |q: &ReceiveRequest| json!({"mailbox": hx(&q.mailbox), "principal": hx(&q.principal), "boot": hx(&q.boot), "epoch": q.epoch, "counter": q.counter, "nonce": hx(&q.nonce), "core_digest": q.core_digest.map(|d| hx(&d)), "part_number": q.part_number});
    let extension = ReceiveRequest {
        core_digest: Some(id(6)),
        ..r.clone()
    };
    let part = ReceiveRequest {
        part_number: Some(2),
        ..extension.clone()
    };
    let valid = vec![
        signed_v("ask for the next message", r.clone(), fields(&r), 17),
        signed_v(
            "an extension for a held core",
            extension.clone(),
            fields(&extension),
            17,
        ),
        signed_v(
            "a result part under part 0's core",
            part.clone(),
            fields(&part),
            17,
        ),
    ];
    let b = valid[0].bytes.clone();
    let extra = vec![
        inv(
            "counter 0",
            set(&b, 113, &0u64.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "presence byte 2 for the core digest",
            set(&b, 153, &[2]),
            WireError::BadPresence,
        ),
        inv(
            "a part number without a core digest",
            [&b[..154], &[1, 0, 3], &b[155..]].concat(),
            WireError::Unexpected,
        ),
        inv(
            "presence byte 2 for the part number",
            set(&valid[1].bytes, 154 + 32, &[2]),
            WireError::BadPresence,
        ),
    ];
    Spec {
        name: "receive-request",
        max: ReceiveRequest::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<ReceiveRequest>,
        valid,
        extra,
    }
}

fn receipt_spec() -> Spec {
    let r = Receipt {
        core_digest: id(1),
        outcome: ReceiptOutcome::Accepted,
        tier: Tier::LocalDurable,
        hosts_holding: 1,
        readers_present: [0b1100_0000, 0, 0],
        standby_absent: false,
        observed: 5,
        authority_generation: 2,
    };
    let fields = json!({
        "core_digest": hx(&r.core_digest), "outcome": 1, "tier": 2, "hosts_holding": 1,
        "readers_present": hx(&r.readers_present), "standby_absent": false, "observed": 5, "authority_generation": 2,
    });
    let valid = vec![signed_v("accepted, two readers present", r, fields, 4)];
    let b = valid[0].bytes.clone();
    let end = b.len() - TRAILER;
    let extra = vec![
        inv(
            "outcome 3 is not defined",
            set(&b, 41, &[3]),
            WireError::UnknownValue,
        ),
        inv(
            "tier 0 is not defined",
            set(&b, 42, &[0]),
            WireError::UnknownValue,
        ),
        inv(
            "standby-absent byte 2",
            set(&b, end - 4 - 8 - 1, &[2]),
            WireError::UnknownValue,
        ),
    ];
    Spec {
        name: "receipt",
        max: Receipt::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Receipt>,
        valid,
        extra,
    }
}

fn permit_with(readers: &[u8]) -> Permit {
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
        one_reply_allowed: !readers.is_empty(),
        caller_readers: readers
            .iter()
            .map(|n| ReaderSlot {
                principal: id(*n),
                role: Role::Active,
            })
            .collect(),
        authority_generation: 3,
    }
}

fn permit_fields(p: &Permit) -> Value {
    json!({
        "receive_request": hx(&p.receive_request), "core_digest": hx(&p.core_digest),
        "receipt_digest": hx(&p.receipt_digest), "receiver": hx(&p.receiver), "role": p.role.to_wire(),
        "boot": hx(&p.boot), "epoch": p.epoch, "reader_key_id": hx(&p.reader_key_id),
        "sender_enrollment": hx(&p.sender_enrollment), "directory_version": p.directory_version,
        "capability_id": hx(&p.capability_id), "attempt": p.attempt, "handover": p.handover,
        "issued": p.issued, "deadline": p.deadline, "one_reply_allowed": p.one_reply_allowed,
        "caller_readers": p.caller_readers.iter().map(|r| json!({"principal": hx(&r.principal), "role": r.role.to_wire()})).collect::<Vec<_>>(),
        "authority_generation": p.authority_generation,
    })
}

fn permit_spec() -> Spec {
    let plain = permit_with(&[]);
    let reply = permit_with(&[0xB1, 0xB2]);
    let ninth = Permit {
        attempt: 9,
        handover: true,
        ..permit_with(&[])
    };
    let valid = vec![
        signed_v("no reply allowed", plain.clone(), permit_fields(&plain), 5),
        signed_v(
            "one reply allowed to two caller readers",
            reply.clone(),
            permit_fields(&reply),
            5,
        ),
        signed_v(
            "the ninth permit, the handover permit",
            ninth.clone(),
            permit_fields(&ninth),
            5,
        ),
    ];
    let b = valid[0].bytes.clone();
    let rb = valid[1].bytes.clone();
    let end = rb.len() - TRAILER;
    let chunks = end - 4 - 66;
    let extra = vec![
        inv("attempt 0", set(&b, 282, &[0]), WireError::UnknownValue),
        inv(
            "the handover byte on attempt 1",
            set(&b, 283, &[1]),
            WireError::UnknownValue,
        ),
        inv("attempt 10", set(&b, 282, &[10]), WireError::UnknownValue),
        inv(
            "attempt 9 without the handover byte",
            set(&b, 282, &[9]),
            WireError::UnknownValue,
        ),
        inv(
            "deadline equal to issued",
            set(&b, 292, &100u64.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "handover byte 2",
            set(&b, 283, &[2]),
            WireError::UnknownValue,
        ),
        inv(
            "caller readers without a reply allowed",
            set(&rb, 300, &[0]),
            WireError::Unexpected,
        ),
        inv(
            "caller readers out of order",
            swap(&rb, chunks, chunks + 33, 33),
            WireError::Unordered,
        ),
        inv(
            "nineteen caller readers",
            set(&rb, 301, &[19]),
            WireError::BadCount,
        ),
    ];
    Spec {
        name: "permit",
        max: Permit::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Permit>,
        valid,
        extra,
    }
}

fn ack_spec() -> Spec {
    let a = Acknowledgement {
        permit_digest: id(1),
        outcome: AckOutcome::Processed,
        reason: ReasonCode::Handler,
    };
    let fields = json!({"permit_digest": hx(&a.permit_digest), "outcome": 1, "reason": 8});
    let valid = vec![signed_v("processed", a, fields, 6)];
    let b = valid[0].bytes.clone();
    let end = b.len() - TRAILER;
    let extra = vec![
        inv(
            "outcome 5 is not defined",
            set(&b, 41, &[5]),
            WireError::UnknownValue,
        ),
        inv(
            "reason code 10 is not defined",
            set(&b, end - 1, &[10]),
            WireError::UnknownValue,
        ),
    ];
    Spec {
        name: "acknowledgement",
        max: Acknowledgement::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Acknowledgement>,
        valid,
        extra,
    }
}

fn disposition_spec() -> Spec {
    let mk = |kind, reply| Disposition {
        core_digest: id(1),
        kind,
        reason: ReasonCode::None,
        epoch: 2,
        observed: 3,
        authority_generation: 4,
        reply_core_digest: reply,
    };
    let f = |d: &Disposition| {
        json!({
            "core_digest": hx(&d.core_digest), "kind": d.kind.to_wire(), "reason": 0, "epoch": 2,
            "observed": 3, "authority_generation": 4, "reply_core_digest": d.reply_core_digest.map(|v| hx(&v)),
        })
    };
    let p = mk(DispositionKind::Processed, None);
    let r = mk(DispositionKind::Replied, Some(id(9)));
    let a = mk(DispositionKind::Answered, None);
    let valid = vec![
        signed_v("processed", p.clone(), f(&p), 7),
        signed_v("replied", r.clone(), f(&r), 7),
        signed_v("answered", a.clone(), f(&a), 7),
    ];
    let pb = valid[0].bytes.clone();
    let rb = valid[1].bytes.clone();
    let rend = rb.len() - TRAILER;
    let extra = vec![
        inv(
            "replied without a reply digest",
            set(&pb, 41, &[7]),
            WireError::Missing,
        ),
        inv(
            "a reply digest on a processed disposition",
            set(&rb, 41, &[8]),
            WireError::Unexpected,
        ),
        inv(
            "presence byte 2 for the reply digest",
            set(&rb, rend - 33, &[2]),
            WireError::BadPresence,
        ),
        inv(
            "disposition 10 is not defined",
            set(&pb, 41, &[10]),
            WireError::UnknownValue,
        ),
        inv(
            "a reply digest on an answered disposition",
            set(&rb, 41, &[9]),
            WireError::Unexpected,
        ),
    ];
    Spec {
        name: "disposition",
        max: Disposition::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Disposition>,
        valid,
        extra,
    }
}

fn cert_spec() -> Spec {
    let c = WorkingKeyCertificate {
        host: id(1),
        tenant: id(2),
        domain: id(3),
        mailbox: id(4),
        generation: 7,
        working_key: id(5),
        not_before: 100,
        expires: 200,
        retires_up_to: 6,
    };
    let fields = json!({
        "host": hx(&c.host), "tenant": hx(&c.tenant), "domain": hx(&c.domain), "mailbox": hx(&c.mailbox),
        "generation": 7, "working_key": hx(&c.working_key), "not_before": 100, "expires": 200, "retires_up_to": 6,
    });
    let first_cert = WorkingKeyCertificate {
        generation: 1,
        retires_up_to: 0,
        ..c.clone()
    };
    let first_fields = json!({
        "host": hx(&c.host), "tenant": hx(&c.tenant), "domain": hx(&c.domain), "mailbox": hx(&c.mailbox),
        "generation": 1, "working_key": hx(&c.working_key), "not_before": 100, "expires": 200, "retires_up_to": 0,
    });
    let valid = vec![
        signed_v("generation 7", c, fields, 8),
        signed_v(
            "the first certificate retires nothing",
            first_cert,
            first_fields,
            8,
        ),
    ];
    let b = valid[0].bytes.clone();
    let end = b.len() - TRAILER;
    let extra = vec![
        inv(
            "expiry not after not-before",
            set(&b, end - 12, &100u64.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "retires up to the certificate's own generation",
            set(&b, end - 4, &7u32.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "retires up to a generation above its own",
            set(&b, end - 4, &8u32.to_be_bytes()),
            WireError::UnknownValue,
        ),
    ];
    Spec {
        name: "working-key-certificate",
        max: WorkingKeyCertificate::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<WorkingKeyCertificate>,
        valid,
        extra,
    }
}

fn challenge_spec() -> Spec {
    let c = Challenge {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        host_time: 4,
        encapsulation: Encapsulation::Hybrid,
        encapsulated_key: vec![1; 1120],
        sealed_secret: [2; 48],
    };
    let fields = json!({
        "mailbox": hx(&c.mailbox), "principal": hx(&c.principal), "boot": hx(&c.boot), "host_time": 4,
        "encapsulation": 1, "encapsulated_key": hx(&c.encapsulated_key), "sealed_secret": hx(&c.sealed_secret),
    });
    let valid = vec![signed_v("a challenge", c, fields, 13)];
    let b = valid[0].bytes.clone();
    let extra = vec![
        inv(
            "encapsulation algorithm 2",
            set(&b, 9 + 96 + 8 + 1, &[2]),
            WireError::UnknownValue,
        ),
        inv(
            "encapsulated key of 1,119 bytes",
            set(&b, 9 + 96 + 8 + 2, &1119u16.to_be_bytes()),
            WireError::UnknownValue,
        ),
    ];
    Spec {
        name: "challenge",
        max: Challenge::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Challenge>,
        valid,
        extra,
    }
}

fn enrollment_request_spec() -> Spec {
    let r = EnrollmentRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        nonce: id(4),
        key_agreement_key: [5; 1216],
    };
    let fields = json!({"mailbox": hx(&r.mailbox), "principal": hx(&r.principal), "boot": hx(&r.boot), "nonce": hx(&r.nonce), "key_agreement_key": hx(&r.key_agreement_key)});
    Spec {
        name: "enrollment-request",
        max: EnrollmentRequest::MAX_BYTES,
        signed: false,
        decode: inspect_unsigned::<EnrollmentRequest>,
        valid: vec![unsigned_v("a request", &r, fields)],
        extra: vec![],
    }
}

fn enrollment_with(attestation: Option<Attestation>, suites: Vec<u16>) -> Enrollment {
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
        attestation,
        suites,
    }
}

fn enrollment_fields(e: &Enrollment) -> Value {
    json!({
        "mailbox": hx(&e.mailbox), "principal": hx(&e.principal), "plan": hx(&e.plan), "boot": hx(&e.boot),
        "epoch": e.epoch, "signing_key": hx(&e.signing_key), "key_agreement_key": hx(&e.key_agreement_key),
        "challenge_digest": hx(&e.challenge_digest), "secret_digest": hx(&e.secret_digest),
        "attestation": e.attestation.as_ref().map(|a| json!({"kind": a.kind, "evidence": hx(&a.evidence)})),
        "suites": e.suites,
    })
}

fn enrollment_spec() -> Spec {
    let plain = enrollment_with(None, vec![1, 2]);
    let big = enrollment_with(
        Some(Attestation {
            kind: 2,
            evidence: vec![9; 16_384],
        }),
        vec![1],
    );
    let valid = vec![
        signed_v(
            "no attestation, two suites",
            plain.clone(),
            enrollment_fields(&plain),
            9,
        ),
        signed_v(
            "maximum attestation",
            big.clone(),
            enrollment_fields(&big),
            9,
        ),
    ];
    let b = valid[0].bytes.clone();
    let end = b.len() - TRAILER;
    let count_at = end - 4 - 1;
    let extra = vec![
        inv(
            "presence byte 2 for the attestation",
            set(&b, 1457, &[2]),
            WireError::BadPresence,
        ),
        inv(
            "no supported suites",
            set(&b, count_at, &[0]),
            WireError::BadCount,
        ),
        inv(
            "nine supported suites",
            set(&b, count_at, &[9]),
            WireError::BadCount,
        ),
        inv(
            "suites out of order",
            swap(&b, end - 4, end - 2, 2),
            WireError::Unordered,
        ),
        inv(
            "suites repeated",
            set(&b, end - 2, &[0, 1]),
            WireError::Unordered,
        ),
        inv(
            "attestation evidence of 16,385 bytes",
            {
                let big_b = &valid[1].bytes;
                set(big_b, 1457 + 1 + 2, &16_385u16.to_be_bytes())
            },
            WireError::TooLong,
        ),
    ];
    Spec {
        name: "enrollment",
        max: Enrollment::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Enrollment>,
        valid,
        extra,
    }
}

fn gen_statement_spec() -> Spec {
    let g = GenerationStatement {
        host: id(1),
        tenant: id(2),
        mailbox: id(3),
        nonce: id(4),
        generation: 5,
        roster_version: 0,
        roster_digest: [0; 32],
        host_time: 6,
    };
    let with_roster = GenerationStatement {
        roster_version: 3,
        roster_digest: id(7),
        ..g.clone()
    };
    let fields = |g: &GenerationStatement| json!({"host": hx(&g.host), "tenant": hx(&g.tenant), "mailbox": hx(&g.mailbox), "nonce": hx(&g.nonce), "generation": g.generation, "roster_version": g.roster_version, "roster_digest": hx(&g.roster_digest), "host_time": g.host_time});
    let valid = vec![
        signed_v("generation 5, no roster", g.clone(), fields(&g), 19),
        signed_v(
            "generation 5 with roster version 3",
            with_roster.clone(),
            fields(&with_roster),
            19,
        ),
    ];
    let extra = vec![
        inv(
            "a zero roster version with a non-zero roster digest",
            set(&valid[0].bytes, 149, &id(1)),
            WireError::UnknownValue,
        ),
        inv(
            "a non-zero roster version with an all-zero roster digest",
            set(&valid[0].bytes, 141, &3u64.to_be_bytes()),
            WireError::UnknownValue,
        ),
    ];
    Spec {
        name: "generation-statement",
        max: GenerationStatement::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<GenerationStatement>,
        valid,
        extra,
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

fn directory_fields(d: &Directory) -> Value {
    json!({
        "mailbox": hx(&d.mailbox), "version": d.version,
        "entries": d.entries.iter().map(|e| json!({
            "principal": hx(&e.principal), "role": e.role.to_wire(), "signing_key": hx(&e.signing_key),
            "key_agreement_key": hx(&e.key_agreement_key), "enrollment": hx(&e.enrollment),
            "boot": hx(&e.boot), "epoch": e.epoch, "key_state": e.key_state.to_wire(),
        })).collect::<Vec<_>>(),
    })
}

fn entry_k(n: u8, role: Role, k: u8) -> DirectoryEntry {
    DirectoryEntry {
        key_agreement_key: [k; 1216],
        ..entry(n, role)
    }
}

/// Two keys for one (principal, role) in reader-key-identifier order.
fn key_pair(n: u8, role: Role) -> Vec<DirectoryEntry> {
    let mut v = vec![entry_k(n, role, 5), entry_k(n, role, 6)];
    v.sort_by_key(|e| key_id(&e.key_agreement_key));
    v[1].key_state = KeyState::Retiring;
    v
}

fn directory_spec() -> Spec {
    let two = Directory {
        mailbox: id(1),
        version: 2,
        entries: vec![entry(0xC1, Role::Active), entry(0xC2, Role::Active)],
    };
    let rotating = Directory {
        mailbox: id(1),
        version: 3,
        entries: key_pair(0xC1, Role::Active),
    };
    let full = Directory {
        mailbox: id(1),
        version: 2,
        entries: (1..=18).flat_map(|n| key_pair(n, Role::Active)).collect(),
    };
    let valid = vec![
        signed_v("two entries", two.clone(), directory_fields(&two), 14),
        signed_v(
            "a current and a retiring key",
            rotating.clone(),
            directory_fields(&rotating),
            14,
        ),
        signed_v(
            "thirty-six entries",
            full.clone(),
            directory_fields(&full),
            14,
        ),
    ];
    let b = valid[0].bytes.clone();
    let rb = valid[1].bytes.clone();
    let entry_len = 32 + 1 + 32 + 1216 + 32 + 32 + 8 + 1;
    let first = 9 + 32 + 8 + 1;
    let three = {
        let mut keys = [5u8, 6, 7].map(|k| entry_k(0xC1, Role::Active, k));
        keys.sort_by_key(|e| key_id(&e.key_agreement_key));
        let mut entries: Vec<_> = keys.to_vec();
        for (n, e) in entries.iter_mut().enumerate() {
            e.principal = id(0xC1 + n as u8);
            e.key_state = if n == 1 {
                KeyState::Retiring
            } else {
                KeyState::Current
            };
        }
        let d = Directory {
            mailbox: id(1),
            version: 2,
            entries,
        };
        let bytes = signed_v("three", d, json!({}), 14).bytes;
        let mut bytes = bytes;
        for n in 1..3 {
            let at = first + n * entry_len;
            bytes = set(&bytes, at, &id(0xC1));
        }
        bytes
    };
    // Eighteen pairs, then a nineteenth appended to the bytes.
    let nineteen = {
        let d = Directory {
            mailbox: id(1),
            version: 2,
            entries: (1..=18).map(|n| entry(n, Role::Active)).collect(),
        };
        let mut bytes = signed_v("nineteen", d, json!({}), 14).bytes;
        let end = first + 18 * entry_len;
        let mut last = bytes[end - entry_len..end].to_vec();
        last[..32].copy_from_slice(&id(19));
        bytes.splice(end..end, last);
        set(&bytes, 49, &[19])
    };
    let extra = vec![
        inv(
            "nineteen principal and role pairs",
            nineteen,
            WireError::BadCount,
        ),
        inv("no entries", set(&b, 49, &[0]), WireError::BadCount),
        inv(
            "two keys for one principal and role, both current",
            set(&rb, first + 2 * entry_len - 1, &[1]),
            WireError::UnknownValue,
        ),
        inv(
            "key state 3 is not defined",
            set(&rb, first + entry_len - 1, &[3]),
            WireError::UnknownValue,
        ),
        inv(
            "thirty-seven entries",
            set(&b, 49, &[37]),
            WireError::BadCount,
        ),
        inv(
            "entries out of order",
            swap(&b, first, first + entry_len, entry_len),
            WireError::Unordered,
        ),
        inv(
            "a current and a retiring key out of key-identifier order",
            swap(&rb, first, first + entry_len, entry_len),
            WireError::Unordered,
        ),
        inv(
            "three keys for one principal and role",
            three,
            WireError::BadCount,
        ),
    ];
    Spec {
        name: "directory",
        max: Directory::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Directory>,
        valid,
        extra,
    }
}

fn capability_with(types: Vec<Vec<u8>>) -> Capability {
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
        content_types: types,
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

fn capability_fields(c: &Capability) -> Value {
    json!({
        "capability_id": hx(&c.capability_id), "issuer": hx(&c.issuer), "subject": hx(&c.subject),
        "tenant": hx(&c.tenant), "domain": hx(&c.domain), "mailbox": hx(&c.mailbox),
        "recipient": hx(&c.recipient), "operations": c.operations, "kinds": c.kinds, "classes": c.classes,
        "highest_priority": c.highest_priority.to_wire(),
        "content_types": c.content_types.iter().map(|t| hx(t)).collect::<Vec<_>>(),
        "handling_ms": c.handling_ms, "attempts": c.attempts, "may_carry": c.may_carry,
        "max_padded_body": c.max_padded_body, "messages_per_minute": c.messages_per_minute,
        "outstanding_calls": c.outstanding_calls, "queue_bytes": c.queue_bytes, "min_epoch": c.min_epoch,
        "max_epoch": c.max_epoch, "policy_epoch": c.policy_epoch, "not_before": c.not_before,
        "expires": c.expires, "revocation_id": hx(&c.revocation_id),
    })
}

fn capability_spec() -> Spec {
    let small = capability_with(vec![b"a".to_vec(), b"b".to_vec()]);
    let big = capability_with((0..32u8).map(|n| vec![b'A' + n; 128]).collect());
    let valid = vec![
        signed_v(
            "two content types",
            small.clone(),
            capability_fields(&small),
            15,
        ),
        signed_v(
            "thirty-two content types of 128 bytes",
            big.clone(),
            capability_fields(&big),
            15,
        ),
    ];
    let b = valid[0].bytes.clone();
    let count_at = 9 + 7 * 32 + 2 + 1 + 2 + 1;
    let after_types = count_at + 1 + 3 + 3;
    let extra = vec![
        inv(
            "an undefined operation bit",
            set(&b, 9 + 224, &[0, 0x20]),
            WireError::ReservedBits,
        ),
        inv(
            "an undefined kind bit",
            set(&b, 9 + 226, &[8]),
            WireError::ReservedBits,
        ),
        inv(
            "an undefined class bit",
            set(&b, 9 + 227, &[0, 0x40]),
            WireError::ReservedBits,
        ),
        inv(
            "priority 3 is not defined",
            set(&b, 9 + 229, &[3]),
            WireError::UnknownValue,
        ),
        inv(
            "no content types",
            set(&b, count_at, &[0]),
            WireError::BadCount,
        ),
        inv(
            "thirty-three content types",
            set(&b, count_at, &[33]),
            WireError::BadCount,
        ),
        inv(
            "content types out of order",
            swap(&b, count_at + 1, count_at + 4, 3),
            WireError::Unordered,
        ),
        inv(
            "attempts 0",
            set(&b, after_types + 4, &[0]),
            WireError::UnknownValue,
        ),
        inv(
            "attempts 9",
            set(&b, after_types + 4, &[9]),
            WireError::UnknownValue,
        ),
        inv(
            "may-carry byte 2",
            set(&b, after_types + 5, &[2]),
            WireError::UnknownValue,
        ),
        inv(
            "a content type of 129 bytes",
            set(&b, count_at + 1, &129u16.to_be_bytes()),
            WireError::TooLong,
        ),
        inv(
            "min epoch above max epoch",
            set(&b, after_types + 26, &10u64.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "expiry equal to not-before",
            set(&b, after_types + 58, &10u64.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "max padded body 3,000 is not a power of two",
            set(&b, after_types + 6, &3000u32.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "max padded body 512 is below 1 KiB",
            set(&b, after_types + 6, &512u32.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "a control byte in a content type",
            set(&b, count_at + 3, &[7]),
            WireError::UnknownValue,
        ),
    ];
    Spec {
        name: "capability",
        max: Capability::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Capability>,
        valid,
        extra,
    }
}

fn revocation_spec() -> Spec {
    let mk = |n: u8| RevocationSnapshot {
        domain: id(1),
        version: 2,
        issued: 10,
        expires: 20,
        revoked: (1..=n).map(id).collect(),
    };
    let f = |s: &RevocationSnapshot| {
        json!({
            "domain": hx(&s.domain), "version": 2, "issued": 10, "expires": 20,
            "revoked": s.revoked.iter().map(|r| hx(r)).collect::<Vec<_>>(),
        })
    };
    let (two, full) = (mk(2), mk(64));
    let valid = vec![
        signed_v("two revoked", two.clone(), f(&two), 20),
        signed_v("sixty-four revoked", full.clone(), f(&full), 20),
    ];
    let b = valid[0].bytes.clone();
    let extra = vec![
        inv(
            "expiry equal to issue",
            set(&b, 9 + 32 + 8 + 8, &10u64.to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "sixty-five revoked",
            set(&b, 65, &[65]),
            WireError::BadCount,
        ),
        inv(
            "revoked ids out of order",
            swap(&b, 66, 98, 32),
            WireError::Unordered,
        ),
    ];
    Spec {
        name: "revocation-snapshot",
        max: RevocationSnapshot::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<RevocationSnapshot>,
        valid,
        extra,
    }
}

fn manifest_spec() -> Spec {
    let mk = |n: u16| Manifest {
        result: id(1),
        part_count: n,
        total_bytes: (u64::from(n) + 1) * 1024,
        whole_digest: id(2),
        commitments: (0..n).map(|i| id(i as u8)).collect(),
    };
    let f = |m: &Manifest| {
        json!({
            "result": hx(&m.result), "part_count": m.part_count, "total_bytes": m.total_bytes, "whole_digest": hx(&m.whole_digest),
            "commitments": m.commitments.iter().map(|c| hx(c)).collect::<Vec<_>>(),
        })
    };
    let (three, full) = (mk(3), mk(256));
    let valid = vec![
        unsigned_v("three parts", &three, f(&three)),
        unsigned_v("two hundred fifty-six parts", &full, f(&full)),
    ];
    let b = valid[0].bytes.clone();
    let extra = vec![
        inv("part count 0", set(&b, 41, &[0, 0]), WireError::BadCount),
        inv(
            "part count 257",
            set(&b, 41, &257u16.to_be_bytes()),
            WireError::BadCount,
        ),
        inv(
            "part count differs from the commitments",
            set(&b, 41, &[0, 4]),
            WireError::BadCount,
        ),
        inv("no commitments", set(&b, 83, &[0, 0]), WireError::BadCount),
        inv(
            "total bytes above (count + 1) times 2 MiB",
            set(&b, 43, &(4u64 * 2_097_152 + 1).to_be_bytes()),
            WireError::UnknownValue,
        ),
        inv(
            "total bytes below (count + 1) times 1 KiB",
            set(&b, 43, &(4u64 * 1024 - 1).to_be_bytes()),
            WireError::UnknownValue,
        ),
    ];
    Spec {
        name: "manifest",
        max: Manifest::MAX_BYTES,
        signed: false,
        decode: inspect_unsigned::<Manifest>,
        valid,
        extra,
    }
}

fn device(n: u8) -> Device {
    Device {
        principal: id(n),
        signing_key: id(2),
        key_agreement_key: [3; 1216],
        rights: 0b1111,
    }
}

fn roster_fields(r: &Roster) -> Value {
    json!({
        "box_id": hx(&r.box_id), "version": r.version, "owner_key": hx(&r.owner_key),
        "recovery_key": hx(&r.recovery_key), "recovery_wait": r.recovery_wait, "sandbox_supervisor": hx(&r.sandbox_supervisor),
        "host_authority_keys": r.host_authority_keys.iter().map(|k| hx(k)).collect::<Vec<_>>(),
        "devices": r.devices.iter().map(|d| json!({
            "principal": hx(&d.principal), "signing_key": hx(&d.signing_key),
            "key_agreement_key": hx(&d.key_agreement_key), "rights": d.rights,
        })).collect::<Vec<_>>(),
    })
}

fn roster_spec() -> Spec {
    let mk = |n: u8| Roster {
        box_id: id(1),
        version: 2,
        owner_key: id(3),
        recovery_key: id(4),
        recovery_wait: 86_400_000,
        sandbox_supervisor: id(6),
        host_authority_keys: vec![id(5)],
        devices: (1..=n).map(|i| device(0xD0 + i)).collect(),
    };
    let (none, two, full) = (mk(0), mk(2), mk(16));
    let approver = {
        let mut r = mk(1);
        r.devices[0].rights = 0b1_1111;
        r
    };
    let four_keys = Roster {
        host_authority_keys: (5..9).map(id).collect(),
        ..mk(1)
    };
    let valid = vec![
        signed_v("no devices", none.clone(), roster_fields(&none), 10),
        signed_v("two devices", two.clone(), roster_fields(&two), 10),
        signed_v("sixteen devices", full.clone(), roster_fields(&full), 10),
        signed_v(
            "four host authority keys",
            four_keys.clone(),
            roster_fields(&four_keys),
            10,
        ),
        signed_v(
            "a device with the approve right",
            approver.clone(),
            roster_fields(&approver),
            10,
        ),
    ];
    let b = valid[1].bytes.clone();
    let dev_len = 32 + 32 + 1216 + 2;
    let first = 9 + 32 + 8 + 32 + 32 + 8 + 32 + 1 + 32 + 1;
    let extra = vec![
        inv(
            "no host authority keys",
            set(&b, 153, &[0]),
            WireError::BadCount,
        ),
        inv(
            "five host authority keys",
            set(&b, 153, &[5]),
            WireError::BadCount,
        ),
        inv(
            "seventeen devices",
            set(&b, first - 1, &[17]),
            WireError::BadCount,
        ),
        inv(
            "a reserved right bit 5",
            set(&b, first + dev_len - 2, &[0, 0x20]),
            WireError::ReservedBits,
        ),
        inv(
            "devices out of order",
            swap(&b, first, first + dev_len, dev_len),
            WireError::Unordered,
        ),
    ];
    Spec {
        name: "roster",
        max: Roster::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<Roster>,
        valid,
        extra,
    }
}

fn recovery_specs() -> Vec<Spec> {
    let o = OwnerRecovery {
        box_id: id(1),
        old_owner: id(2),
        new_owner: id(3),
        issued: 4,
    };
    let ob = signed_v(
        "replace the owner key",
        o,
        json!({"box_id": hx(&id(1)), "old_owner": hx(&id(2)), "new_owner": hx(&id(3)), "issued": 4}),
        11,
    );
    let same = set(&ob.bytes, 9 + 64, &id(2));
    let c = RecoveryCancellation {
        box_id: id(1),
        recovery_digest: id(2),
    };
    let cv = signed_v(
        "cancel a recovery",
        c,
        json!({"box_id": hx(&id(1)), "recovery_digest": hx(&id(2))}),
        16,
    );
    let e = RecoveryEffective {
        box_id: id(1),
        recovery_digest: id(2),
        started: 3,
        effective: 4,
        new_owner: id(5),
    };
    let ev = signed_v(
        "recovery in effect",
        e,
        json!({"box_id": hx(&id(1)), "recovery_digest": hx(&id(2)), "started": 3, "effective": 4, "new_owner": hx(&id(5))}),
        21,
    );
    let eff = set(&ev.bytes, 9 + 64 + 8, &3u64.to_be_bytes());
    vec![
        Spec {
            name: "owner-recovery",
            max: OwnerRecovery::MAX_BYTES,
            signed: true,
            decode: inspect_signed::<OwnerRecovery>,
            valid: vec![ob],
            extra: vec![inv(
                "new owner equal to the old owner",
                same,
                WireError::UnknownValue,
            )],
        },
        Spec {
            name: "recovery-cancellation",
            max: RecoveryCancellation::MAX_BYTES,
            signed: true,
            decode: inspect_signed::<RecoveryCancellation>,
            valid: vec![cv],
            extra: vec![],
        },
        Spec {
            name: "recovery-effective",
            max: RecoveryEffective::MAX_BYTES,
            signed: true,
            decode: inspect_signed::<RecoveryEffective>,
            valid: vec![ev],
            extra: vec![inv(
                "effective not after started",
                eff,
                WireError::UnknownValue,
            )],
        },
    ]
}

fn rotation_request_spec() -> Spec {
    let valid_bytes = {
        let r = RotationRequest {
            mailbox: id(1),
            principal: id(2),
            boot: id(3),
            counter: 4,
            nonce: id(5),
            new_signing_key: id(6),
            new_key_agreement_key: [7; 1216],
        };
        signed_v("x", r, json!({}), 22).bytes
    };
    let r = RotationRequest {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        counter: 4,
        nonce: id(5),
        new_signing_key: id(6),
        new_key_agreement_key: [7; 1216],
    };
    let fields = json!({
        "mailbox": hx(&r.mailbox), "principal": hx(&r.principal), "boot": hx(&r.boot),
        "counter": r.counter, "nonce": hx(&r.nonce), "new_signing_key": hx(&r.new_signing_key),
        "new_key_agreement_key": hx(&r.new_key_agreement_key),
    });
    Spec {
        name: "rotation-request",
        max: RotationRequest::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<RotationRequest>,
        valid: vec![signed_v("a rotation request", r, fields, 22)],
        extra: vec![inv(
            "counter 0",
            set(&valid_bytes, 105, &0u64.to_be_bytes()),
            WireError::UnknownValue,
        )],
    }
}

fn approval_answer_spec() -> Spec {
    let mk = |decision| ApprovalAnswer {
        mailbox: id(1),
        device: id(2),
        box_call_digest: id(3),
        approval_core_digest: id(4),
        operation_id: id(5),
        request_digest: id(7),
        decision,
        answered: 6,
    };
    let f = |a: &ApprovalAnswer| {
        json!({
            "mailbox": hx(&a.mailbox), "device": hx(&a.device), "box_call_digest": hx(&a.box_call_digest),
            "approval_core_digest": hx(&a.approval_core_digest), "operation_id": hx(&a.operation_id), "request_digest": hx(&a.request_digest),
            "decision": a.decision.to_wire(), "answered": a.answered,
        })
    };
    let (approve, deny) = (mk(Decision::Approve), mk(Decision::Deny));
    let host_approval = ApprovalAnswer {
        box_call_digest: [0; 32],
        ..approve.clone()
    };
    let valid = vec![
        signed_v("approve", approve.clone(), f(&approve), 23),
        signed_v("deny", deny.clone(), f(&deny), 23),
        signed_v(
            "a host-originated approval with a zero box call digest",
            host_approval.clone(),
            f(&host_approval),
            23,
        ),
    ];
    let b = valid[0].bytes.clone();
    let at = b.len() - TRAILER - 8 - 1;
    let extra = vec![
        inv(
            "decision 0 is not defined",
            set(&b, at, &[0]),
            WireError::UnknownValue,
        ),
        inv(
            "decision 3 is not defined",
            set(&b, at, &[3]),
            WireError::UnknownValue,
        ),
    ];
    Spec {
        name: "approval-answer",
        max: ApprovalAnswer::MAX_BYTES,
        signed: true,
        decode: inspect_signed::<ApprovalAnswer>,
        valid,
        extra,
    }
}

fn all_specs() -> Vec<Spec> {
    let mut v = vec![
        core_spec(),
        lock_spec(),
        envelope_spec(),
        receive_request_spec(),
        receipt_spec(),
        permit_spec(),
        ack_spec(),
        disposition_spec(),
        cert_spec(),
        challenge_spec(),
        enrollment_request_spec(),
        enrollment_spec(),
        gen_statement_spec(),
        directory_spec(),
        capability_spec(),
        revocation_spec(),
        manifest_spec(),
        roster_spec(),
        rotation_request_spec(),
        approval_answer_spec(),
    ];
    v.extend(recovery_specs());
    // The first version or generation is 1; 0 is refused.
    for (name, at, width) in [
        ("roster", 41, 8),
        ("directory", 41, 8),
        ("revocation-snapshot", 41, 8),
        ("working-key-certificate", 137, 4),
        ("generation-statement", 137, 4),
    ] {
        let spec = v.iter_mut().find(|s| s.name == name).unwrap();
        let bytes = set(&spec.valid[0].bytes, at, &vec![0; width]);
        spec.extra.push(inv(
            "version or generation 0",
            bytes,
            WireError::UnknownValue,
        ));
    }
    v
}

// ---- generation -----------------------------------------------------------

fn generic_invalid(s: &Spec) -> Vec<Invalid> {
    let b = &s.valid[0].bytes;
    let mut out = vec![
        inv("magic is not MVM3", set(b, 0, b"X"), WireError::BadMagic),
        inv(
            "a record type other than this one",
            set(b, 4, &[if b[4] == 1 { 2 } else { 1 }]),
            WireError::UnknownValue,
        ),
        inv(
            "record type 24 is not defined",
            set(b, 4, &[24]),
            WireError::UnknownValue,
        ),
        inv("version 4", set(b, 6, &[4]), WireError::UnknownValue),
        inv("suite 2", set(b, 8, &[2]), WireError::UnknownValue),
        inv(
            "one byte too few",
            b[..b.len() - 1].to_vec(),
            WireError::Truncated,
        ),
        inv(
            "one trailing byte",
            [b.as_slice(), &[0]].concat(),
            WireError::TrailingBytes,
        ),
    ];
    if s.signed {
        out.push(inv(
            "signature algorithm 2",
            set(b, b.len() - TRAILER + 1, &[2]),
            WireError::UnknownValue,
        ));
    }
    if s.max <= 8704 {
        out.push(inv(
            "longer than the record maximum",
            vec![0; s.max + 1],
            WireError::TooLong,
        ));
    }
    out
}

fn spec_json(s: &Spec) -> Value {
    let invalid: Vec<Invalid> = generic_invalid(s)
        .into_iter()
        .chain(s.extra.iter().map(|e| Invalid {
            why: e.why.clone(),
            bytes: e.bytes.clone(),
            error: e.error,
        }))
        .collect();
    json!({
        "name": s.name,
        "maximum_bytes": s.max,
        "valid": s.valid.iter().map(|v| {
            let mut o = json!({"label": v.label, "fields": v.fields, "bytes_hex": hx(&v.bytes), "digest_hex": hx(&v.digest)});
            if let (Some(t), Some(k), Some(g)) = (&v.transcript, &v.public_key, &v.signature) {
                o["transcript_hex"] = json!(hx(t));
                o["public_key_hex"] = json!(hx(k));
                o["signature_hex"] = json!(hx(g));
            }
            o
        }).collect::<Vec<_>>(),
        "invalid": invalid.iter().map(|i| json!({"why": i.why, "error": format!("{:?}", i.error), "bytes_hex": hx(&i.bytes)})).collect::<Vec<_>>(),
    })
}

fn body_json() -> Value {
    let body = |len: usize| BodyPlaintext {
        content_type: b"text/x".to_vec(),
        content_version: 1,
        causation: Some(id(1)),
        trace: b"t".to_vec(),
        value: vec![7; len],
    };
    let ok = body(100).encode(1024).unwrap();
    let mut dirty = ok.clone();
    *dirty.last_mut().unwrap() = 1;
    let mut doubled = ok.clone();
    doubled.extend_from_slice(&[0; 1024]);
    json!({
        "name": "body-plaintext",
        "valid": [
            {"label": "100 byte value, 1 KiB", "bytes_hex": hx(&ok)},
            {"label": "empty value, no causation", "bytes_hex": hx(&BodyPlaintext { content_type: vec![], content_version: 0, causation: None, trace: vec![], value: vec![] }.encode(1024).unwrap())},
        ],
        "invalid": [
            {"why": "non-zero padding", "error": "TrailingBytes", "bytes_hex": hx(&dirty)},
            {"why": "padded to 2 KiB when 1 KiB holds it", "error": "UnknownValue", "bytes_hex": hx(&doubled)},
            {"why": "length 1,500 is not a power of two", "error": "UnknownValue", "bytes_hex": hx(&vec![0; 1500])},
            {"why": "empty input", "error": "UnknownValue", "bytes_hex": ""},
            {"why": "a control byte in the content type", "error": "UnknownValue", "bytes_hex": hx(&set(&ok, 2, &[0x7f]))},
        ],
    })
}

// Relative to the package, where cargo runs tests: the wasm runner grants only that.
fn dir() -> PathBuf {
    PathBuf::from("tests/fixtures/mailbox_v3")
}

fn expected_files() -> Vec<(String, String)> {
    let mut files: Vec<_> = all_specs()
        .iter()
        .map(|s| {
            (
                format!("{}.json", s.name),
                serde_json::to_string_pretty(&spec_json(s)).unwrap() + "\n",
            )
        })
        .collect();
    files.push((
        "result-part-consistency.json".into(),
        serde_json::to_string_pretty(&result_part_json()).unwrap() + "\n",
    ));
    files.push((
        "result-part-envelope.json".into(),
        serde_json::to_string_pretty(&part_envelope_json()).unwrap() + "\n",
    ));
    files.push((
        "lock-acceptance.json".into(),
        serde_json::to_string_pretty(&lock_acceptance_json()).unwrap() + "\n",
    ));
    files.push((
        "contexts.json".into(),
        serde_json::to_string_pretty(&contexts_json()).unwrap() + "\n",
    ));
    files.push((
        "channel-frames.json".into(),
        serde_json::to_string_pretty(&channel_frames_json()).unwrap() + "\n",
    ));
    files.push((
        "typed-request.json".into(),
        serde_json::to_string_pretty(&typed_request_json()).unwrap() + "\n",
    ));
    files.push((
        "signature-strictness.json".into(),
        serde_json::to_string_pretty(&strictness_json()).unwrap() + "\n",
    ));
    files.push((
        "body-plaintext.json".into(),
        serde_json::to_string_pretty(&body_json()).unwrap() + "\n",
    ));
    files
}

#[test]
fn vectors_are_current() {
    let regen = std::env::var_os("MVM_V3_REGEN").is_some();
    std::fs::create_dir_all(dir()).unwrap();
    for (name, text) in expected_files() {
        let path = dir().join(&name);
        if regen {
            std::fs::write(&path, &text).unwrap();
        } else {
            let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
            assert!(
                on_disk == text,
                "{name} is stale; regenerate with MVM_V3_REGEN=1"
            );
        }
    }
}

// ---- consumption: read the files like a second implementation would -------

fn load(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(dir().join(format!("{name}.json"))).unwrap())
        .unwrap()
}

#[test]
fn vectors_match_codec() {
    let mut wrong = Vec::new();
    for s in all_specs() {
        let file = load(s.name);
        assert!(!file["valid"].as_array().unwrap().is_empty(), "{}", s.name);
        for v in file["valid"].as_array().unwrap() {
            let bytes = unhex(v["bytes_hex"].as_str().unwrap());
            let got =
                (s.decode)(&bytes).unwrap_or_else(|e| panic!("{} {}: {e}", s.name, v["label"]));
            assert_eq!(
                got.reencoded, bytes,
                "{} {}: re-encoding differs",
                s.name, v["label"]
            );
            assert_eq!(
                hx(&got.digest),
                v["digest_hex"].as_str().unwrap(),
                "{} digest",
                s.name
            );
            if let Some((signer, sig, msg)) = got.signed {
                assert_eq!(
                    hx(&msg),
                    v["transcript_hex"].as_str().unwrap(),
                    "{} transcript",
                    s.name
                );
                let pk: [u8; 32] = unhex(v["public_key_hex"].as_str().unwrap())
                    .try_into()
                    .unwrap();
                assert_eq!(signer, key_id(&pk), "{} signer id", s.name);
                assert_eq!(hx(&sig), v["signature_hex"].as_str().unwrap());
                VerifyingKey::from_bytes(&pk)
                    .unwrap()
                    .verify_strict(&msg, &Signature::from_bytes(&sig))
                    .unwrap_or_else(|e| panic!("{} signature: {e}", s.name));
            } else {
                assert!(v.get("signature_hex").is_none(), "{}", s.name);
            }
        }
        for i in file["invalid"].as_array().unwrap() {
            let bytes = unhex(i["bytes_hex"].as_str().unwrap());
            let got = (s.decode)(&bytes)
                .err()
                .map_or("accepted".to_string(), |e| format!("{e:?}"));
            if got != i["error"].as_str().unwrap() {
                wrong.push(format!(
                    "{}: {}: want {}, got {got}",
                    s.name, i["why"], i["error"]
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn every_wire_error_appears_in_the_vectors() {
    let mut seen = std::collections::BTreeSet::new();
    for s in all_specs() {
        for i in generic_invalid(&s).iter().chain(&s.extra) {
            seen.insert(format!("{:?}", i.error));
        }
    }
    for name in [
        "Truncated",
        "TrailingBytes",
        "TooLong",
        "BadPresence",
        "BadCount",
        "Unordered",
        "UnknownValue",
        "ReservedBits",
        "BadMagic",
        "Missing",
        "Unexpected",
    ] {
        assert!(seen.contains(name), "no invalid vector for {name}");
    }
}

#[test]
fn body_vectors_match_codec() {
    let file = load("body-plaintext");
    for v in file["valid"].as_array().unwrap() {
        let bytes = unhex(v["bytes_hex"].as_str().unwrap());
        let body = BodyPlaintext::decode(&bytes).unwrap();
        assert_eq!(
            body.encode(u32::try_from(bytes.len()).unwrap()).unwrap(),
            bytes
        );
    }
    for i in file["invalid"].as_array().unwrap() {
        let err =
            BodyPlaintext::decode(&unhex(i["bytes_hex"].as_str().unwrap())).expect_err("accepted");
        assert_eq!(
            format!("{err:?}"),
            i["error"].as_str().unwrap(),
            "{}",
            i["why"]
        );
    }
}

// ---- strict signature verification ---------------------------------------

/// The group order of Ed25519, little-endian.
const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// The identity point's encoding: a small-order R or public key.
fn identity() -> [u8; 32] {
    let mut p = [0u8; 32];
    p[0] = 1;
    p
}

fn add_group_order(s: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(s[i]) + u16::from(GROUP_ORDER_LE[i]) + carry;
        out[i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    out
}

/// Structurally valid core records whose signatures strict verification must
/// refuse: each decodes, and none verifies.
fn strictness_cases() -> Vec<(&'static str, Vec<u8>, [u8; 32])> {
    let base = &core_spec().valid[0];
    let sig = base.signature.unwrap();
    let pk = base.public_key.unwrap();
    let with_sig = |bytes: &[u8], signer: Option<[u8; 32]>, new_sig: [u8; 64]| {
        let mut out = bytes.to_vec();
        let n = out.len();
        if let Some(id) = signer {
            out[n - 96..n - 64].copy_from_slice(&id);
        }
        out[n - 64..].copy_from_slice(&new_sig);
        out
    };
    let mut non_canonical = sig;
    non_canonical[32..].copy_from_slice(&add_group_order(&sig[32..]));
    let mut small_r = sig;
    small_r[..32].copy_from_slice(&identity());
    let mut zero_s = [0u8; 64];
    zero_s[..32].copy_from_slice(&identity());
    vec![
        (
            "S is not below the group order (S + L)",
            with_sig(&base.bytes, None, non_canonical),
            pk,
        ),
        (
            "R is a small-order point",
            with_sig(&base.bytes, None, small_r),
            pk,
        ),
        (
            "the public key is a small-order point",
            with_sig(&base.bytes, Some(key_id(&identity())), zero_s),
            identity(),
        ),
    ]
}

fn strictness_json() -> Value {
    json!({
        "name": "signature-strictness",
        "record": "core",
        "invalid": strictness_cases().iter().map(|(why, bytes, pk)| json!({
            "why": why,
            "error": "strict-signature",
            "bytes_hex": hx(bytes),
            "public_key_hex": hx(pk),
        })).collect::<Vec<_>>(),
    })
}

#[test]
fn strict_verification_refuses_each_strictness_case() {
    for (why, bytes, pk) in strictness_cases() {
        let s =
            Signed::<Core>::decode(&bytes).unwrap_or_else(|e| panic!("{why}: must decode: {e}"));
        assert_eq!(*s.signer(), key_id(&pk), "{why}: signer id");
        let sig = Signature::from_bytes(s.signature());
        let verdict =
            VerifyingKey::from_bytes(&pk).map(|k| k.verify_strict(&s.signed_message(), &sig));
        assert!(
            !matches!(verdict, Ok(Ok(()))),
            "{why}: strict verification accepted it"
        );
    }
    // The file on disk lists the same cases.
    let file = load("signature-strictness");
    assert_eq!(
        file["invalid"].as_array().unwrap().len(),
        strictness_cases().len()
    );
}

// ---- result parts against part 0 -------------------------------------------

fn part_zero_core() -> Core {
    let mut c = core_with(&[(0xA1, Role::Active)]);
    c.class = Class::ResultPart;
    c.result_part = Some(ResultPart {
        result: id(40),
        number: 0,
        count: 3,
        total_bytes: 4096,
        first: None,
    });
    c
}

fn plain_sign(c: Core) -> Signed<Core> {
    Signed::assemble(c, [1; 32], [2; 64]).unwrap()
}

fn later_part_of(zero: &Signed<Core>, number: u16) -> Core {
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

/// (label, part 0, the part, expected outcome: None is accepted).
type ResultPartCase = (String, Signed<Core>, Signed<Core>, Option<String>);

fn result_part_cases() -> Vec<ResultPartCase> {
    let zero = plain_sign(part_zero_core());
    let mut out = vec![
        (
            "part 1 differing only in message id, number, digest and body".to_string(),
            zero.clone(),
            plain_sign(later_part_of(&zero, 1)),
            None,
        ),
        (
            "part 2 with another created time and sequence".to_string(),
            zero.clone(),
            {
                let mut c = later_part_of(&zero, 2);
                c.created = 99;
                c.sequence = 99;
                plain_sign(c)
            },
            None,
        ),
        (
            "part 3, the last of three".to_string(),
            zero.clone(),
            plain_sign(later_part_of(&zero, 3)),
            None,
        ),
    ];
    type Change = fn(&mut Core);
    let fields: Vec<(&str, Change)> = vec![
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
    for (name, change) in fields {
        let mut part = later_part_of(&zero, 1);
        change(&mut part);
        out.push((
            format!("{name} differs from part 0"),
            zero.clone(),
            plain_sign(part),
            Some(name.to_string()),
        ));
    }
    let mut wrong_first = later_part_of(&zero, 1);
    wrong_first.result_part.as_mut().unwrap().first = Some(id(1));
    out.push((
        "the part names another digest as part 0's".into(),
        zero.clone(),
        plain_sign(wrong_first),
        Some("first".into()),
    ));
    out.push((
        "the part carries no result part".into(),
        zero.clone(),
        plain_sign(core_with(&[(0xA1, Role::Active)])),
        Some("not-a-result-part".into()),
    ));
    out.push((
        "part 0 is itself numbered 1".into(),
        plain_sign(later_part_of(&zero, 1)),
        plain_sign(later_part_of(&zero, 2)),
        Some("part-zero-is-not-zero".into()),
    ));
    out.push((
        "the part is numbered 0".into(),
        zero.clone(),
        zero.clone(),
        Some("part-number-is-zero".into()),
    ));
    out
}

fn expected_name(e: &ResultPartError) -> String {
    match e {
        ResultPartError::NotAResultPart => "not-a-result-part".into(),
        ResultPartError::PartZeroIsNotZero => "part-zero-is-not-zero".into(),
        ResultPartError::PartNumberIsZero => "part-number-is-zero".into(),
        ResultPartError::FirstDigestMismatch => "first".into(),
        ResultPartError::Differs(name) => (*name).into(),
    }
}

fn result_part_json() -> Value {
    let rows = result_part_cases();
    json!({
        "name": "result-part-consistency",
        "note": "Each case gives a part 0 core and a later part core, both unsigned-checked core records. The part is acceptable only when every core field equals part 0's except message id, part number, the part-0 digest and the body fields.",
        "valid": rows.iter().filter(|r| r.3.is_none()).map(|(why, z, p, _)| json!({
            "label": why, "part_zero_hex": hx(z.bytes()), "part_hex": hx(p.bytes()),
        })).collect::<Vec<_>>(),
        "invalid": rows.iter().filter_map(|(why, z, p, e)| e.as_ref().map(|e| json!({
            "why": why, "reason": e, "part_zero_hex": hx(z.bytes()), "part_hex": hx(p.bytes()),
        }))).collect::<Vec<_>>(),
    })
}

#[test]
fn result_part_vectors_match_the_helper() {
    for (why, zero, part, want) in result_part_cases() {
        let got = part
            .record()
            .check_against_part_zero(&zero)
            .err()
            .map(|e| expected_name(&e));
        assert_eq!(got, want, "{why}");
    }
    let file = load("result-part-consistency");
    let rows = result_part_cases();
    assert_eq!(
        file["valid"].as_array().unwrap().len(),
        rows.iter().filter(|r| r.3.is_none()).count()
    );
    for case in file["invalid"].as_array().unwrap() {
        let zero = Signed::<Core>::decode(&unhex(case["part_zero_hex"].as_str().unwrap())).unwrap();
        let part = Signed::<Core>::decode(&unhex(case["part_hex"].as_str().unwrap())).unwrap();
        let got = part
            .record()
            .check_against_part_zero(&zero)
            .err()
            .map(|e| expected_name(&e));
        assert_eq!(got.as_deref(), case["reason"].as_str(), "{}", case["why"]);
    }
}

// ---- locks on result parts --------------------------------------------------

fn part_envelope_with(number: u16, locks: u8) -> Envelope {
    let nonce = [9u8; 12];
    let ciphertext = vec![0xAB; 1024 + 16];
    let commitment: [u8; 32] = Sha256::new()
        .chain_update(nonce)
        .chain_update(&ciphertext)
        .chain_update([7u8; 32])
        .finalize()
        .into();
    let mut c = core_with(&[(0xA1, Role::Active)]);
    c.body_commitment = commitment;
    if number > 0 {
        c.class = Class::ResultPart;
        c.result_part = Some(ResultPart {
            result: id(40),
            number,
            count: 2,
            total_bytes: 4096,
            first: Some(id(41)),
        });
    }
    let core = plain_sign(c);
    let d = core.digest();
    Envelope {
        locks: (0..locks)
            .map(|_| {
                let mut l = lock(d, 0xA1);
                l.principal = id(0xA1);
                Signed::assemble(l, [1; 32], [2; 64]).unwrap()
            })
            .collect(),
        core,
        nonce,
        ciphertext,
        key_commitment: [7; 32],
    }
}

fn part_envelope_cases() -> Vec<(&'static str, Envelope, Option<&'static str>)> {
    vec![
        (
            "a result part with no locks",
            part_envelope_with(1, 0),
            None,
        ),
        (
            "an ordinary message with its lock",
            part_envelope_with(0, 1),
            None,
        ),
        (
            "a result part with a lock",
            part_envelope_with(1, 1),
            Some("locks-on-a-part"),
        ),
    ]
}

fn part_envelope_json() -> Value {
    let rows = part_envelope_cases();
    json!({
        "name": "result-part-envelope",
        "valid": rows.iter().filter(|r| r.2.is_none()).map(|(why, e, _)| json!({"label": why, "bytes_hex": hx(&encode_unsigned(e).unwrap())})).collect::<Vec<_>>(),
        "invalid": rows.iter().filter_map(|(why, e, r)| r.map(|r| json!({"why": why, "reason": r, "bytes_hex": hx(&encode_unsigned(e).unwrap())}))).collect::<Vec<_>>(),
    })
}

#[test]
fn part_envelope_vectors_match_the_consistency_check() {
    for (why, e, reason) in part_envelope_cases() {
        let got = e
            .check_consistency(&[], false)
            .err()
            .map(|e| format!("{e:?}"));
        assert_eq!(got.as_deref(), reason.map(|_| "LocksOnAPart"), "{why}");
    }
    let file = load("result-part-envelope");
    for case in file["invalid"].as_array().unwrap() {
        let e = decode_unsigned::<Envelope>(&unhex(case["bytes_hex"].as_str().unwrap())).unwrap();
        assert_eq!(
            e.check_consistency(&[], false),
            Err(EnvelopeError::LocksOnAPart),
            "{}",
            case["why"]
        );
    }
    for case in file["valid"].as_array().unwrap() {
        let e = decode_unsigned::<Envelope>(&unhex(case["bytes_hex"].as_str().unwrap())).unwrap();
        e.check_consistency(&[], false).unwrap();
    }
}

// ---- channel frames -----------------------------------------------------------

fn frame_bytes(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend_from_slice(&(body.len() as u32).to_be_bytes());
    b.extend_from_slice(body);
    b
}

fn first_valid(spec: Spec) -> Vec<u8> {
    spec.valid[0].bytes.clone()
}

fn len16(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_be_bytes()[..], b].concat()
}

fn len32(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[..], b].concat()
}

fn bundle_body(certs: usize) -> Vec<u8> {
    let cert = first_valid(cert_spec());
    let mut body = len16(&first_valid(permit_spec()));
    body.extend(len32(&first_valid(envelope_spec())));
    body.extend(len16(&first_valid(directory_spec())));
    body.push(certs as u8);
    for _ in 0..certs {
        body.extend(len16(&cert));
    }
    body
}

/// (label, frame bytes) for each valid frame.
fn valid_frames() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "receive request",
            frame_bytes(1, &first_valid(receive_request_spec())),
        ),
        (
            "delivery bundle with no certificates",
            frame_bytes(2, &bundle_body(0)),
        ),
        (
            "delivery bundle with four certificates",
            frame_bytes(2, &bundle_body(4)),
        ),
        ("no message", frame_bytes(3, &[0x11; 32])),
        (
            "part fetch",
            frame_bytes(4, &[&[0x22; 32][..], &[0, 3]].concat()),
        ),
        (
            "part",
            frame_bytes(
                5,
                &len32(&encode_unsigned(&part_envelope_with(1, 0)).unwrap()),
            ),
        ),
        (
            "refusal, stale counter",
            frame_bytes(6, &[&[0x33; 32][..], &[0, 3]].concat()),
        ),
        (
            "certificate request",
            frame_bytes(7, &[&[0x44; 32][..], &[0, 0, 0, 5]].concat()),
        ),
        ("certificate", frame_bytes(8, &first_valid(cert_spec()))),
        ("session challenge request", frame_bytes(9, &[0x55; 96])),
        (
            "session challenge request from a device, with its signature",
            frame_bytes(9, &[0x55; 160]),
        ),
        (
            "session challenge",
            frame_bytes(10, &first_valid(challenge_spec())),
        ),
        (
            "record submission",
            frame_bytes(11, &len32(&first_valid(cert_spec()))),
        ),
        (
            "record delivery of a receipt",
            frame_bytes(12, &len32(&first_valid(receipt_spec()))),
        ),
        ("statement request", frame_bytes(13, &[0x66; 32])),
        ("committed-answer pull", frame_bytes(14, &[0x77; 32])),
    ]
}

/// (why, bytes, expected error) for each invalid frame.
fn invalid_frames() -> Vec<(&'static str, Vec<u8>, WireError)> {
    let no_message = frame_bytes(3, &[0x11; 32]);
    let bundle = frame_bytes(2, &bundle_body(1));
    let cert_at = bundle.len() - 2 - first_valid(cert_spec()).len() - 1;
    vec![
        (
            "a part frame whose envelope is not a result part",
            frame_bytes(5, &len32(&first_valid(envelope_spec()))),
            WireError::UnknownValue,
        ),
        (
            "kind 0 is not defined",
            set(&no_message, 0, &[0]),
            WireError::UnknownValue,
        ),
        (
            "kind 15 is not defined",
            set(&no_message, 0, &[15]),
            WireError::UnknownValue,
        ),
        (
            "session challenge request body of 95 bytes",
            frame_bytes(9, &[0x55; 95]),
            WireError::Truncated,
        ),
        (
            "session challenge request body of 97 bytes",
            frame_bytes(9, &[0x55; 97]),
            WireError::Truncated,
        ),
        (
            "session challenge request body of 161 bytes",
            frame_bytes(9, &[0x55; 161]),
            WireError::TrailingBytes,
        ),
        (
            "record delivery of a certificate",
            frame_bytes(12, &len32(&first_valid(cert_spec()))),
            WireError::UnknownValue,
        ),
        (
            "record submission with a corrupt record",
            {
                let mut c = first_valid(cert_spec());
                c[0] = b'X';
                frame_bytes(11, &len32(&c))
            },
            WireError::BadMagic,
        ),
        (
            "record submission with an empty record",
            frame_bytes(11, &len32(&[])),
            WireError::Truncated,
        ),
        (
            "record submission with bytes after the record",
            frame_bytes(11, &[len32(&first_valid(cert_spec())), vec![0]].concat()),
            WireError::TrailingBytes,
        ),
        (
            "statement request body of 31 bytes",
            frame_bytes(13, &[0x66; 31]),
            WireError::Truncated,
        ),
        (
            "committed-answer pull body of 33 bytes",
            frame_bytes(14, &[0x77; 33]),
            WireError::TrailingBytes,
        ),
        (
            "body length above 2,300,000",
            set(&no_message, 1, &2_300_001u32.to_be_bytes()),
            WireError::TooLong,
        ),
        (
            "body length 4,294,967,295",
            set(&no_message, 1, &u32::MAX.to_be_bytes()),
            WireError::TooLong,
        ),
        (
            "body length beyond the input",
            set(&no_message, 1, &1000u32.to_be_bytes()),
            WireError::Truncated,
        ),
        (
            "one byte too few",
            no_message[..no_message.len() - 1].to_vec(),
            WireError::Truncated,
        ),
        (
            "header only",
            no_message[..4].to_vec(),
            WireError::Truncated,
        ),
        ("empty input", vec![], WireError::Truncated),
        (
            "one trailing byte",
            [no_message.as_slice(), &[0]].concat(),
            WireError::TrailingBytes,
        ),
        (
            "no-message body of 31 bytes",
            frame_bytes(3, &[0; 31]),
            WireError::Truncated,
        ),
        (
            "no-message body of 33 bytes",
            frame_bytes(3, &[0; 33]),
            WireError::TrailingBytes,
        ),
        (
            "part-fetch body of 35 bytes",
            frame_bytes(4, &[0; 35]),
            WireError::TrailingBytes,
        ),
        (
            "refusal reason 0",
            frame_bytes(6, &[&[1; 32][..], &[0, 0]].concat()),
            WireError::UnknownValue,
        ),
        (
            "refusal reason 10",
            frame_bytes(6, &[&[1; 32][..], &[0, 10]].concat()),
            WireError::UnknownValue,
        ),
        (
            "five certificates in a bundle",
            set(&bundle, cert_at, &[5]),
            WireError::BadCount,
        ),
        (
            "a certificate frame with a corrupt record",
            {
                let mut c = first_valid(cert_spec());
                c[0] = b'X';
                frame_bytes(8, &c)
            },
            WireError::BadMagic,
        ),
    ]
}

fn channel_frames_json() -> Value {
    json!({
        "name": "channel-frames",
        "maximum_body_bytes": 2_300_000,
        "valid": valid_frames().iter().map(|(l, b)| json!({"label": l, "bytes_hex": hx(b)})).collect::<Vec<_>>(),
        "invalid": invalid_frames().iter().map(|(w, b, e)| json!({"why": w, "error": format!("{e:?}"), "bytes_hex": hx(b)})).collect::<Vec<_>>(),
    })
}

#[test]
fn channel_frame_vectors_match_the_codec() {
    let file = load("channel-frames");
    for v in file["valid"].as_array().unwrap() {
        let bytes = unhex(v["bytes_hex"].as_str().unwrap());
        let f = Frame::decode(&bytes).unwrap_or_else(|e| panic!("{}: {e}", v["label"]));
        assert_eq!(f.encode().unwrap(), bytes, "{}", v["label"]);
    }
    let mut wrong = Vec::new();
    for i in file["invalid"].as_array().unwrap() {
        let got = Frame::decode(&unhex(i["bytes_hex"].as_str().unwrap()))
            .err()
            .map_or("accepted".to_string(), |e| format!("{e:?}"));
        if got != i["error"].as_str().unwrap() {
            wrong.push(format!("{}: want {}, got {got}", i["why"], i["error"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- typed approval request ----------------------------------------------------

fn typed_valid() -> Vec<(&'static str, TypedRequest)> {
    let req = |action_code, target: &[u8], op: u8| TypedRequest {
        action_code,
        target: target.to_vec(),
        operation_id: id(op),
    };
    vec![
        ("a short target", req(0x0102, b"host.example/path", 7)),
        (
            "the smallest target and the smallest action code",
            req(1, b"a", 8),
        ),
        ("the largest target", req(0xFFFF, &[b'a'; 256], 9)),
        (
            "every printable character but quote and backslash",
            req(
                1,
                &(0x20u8..=0x7e)
                    .filter(|b| *b != b'"' && *b != b'\\')
                    .collect::<Vec<_>>(),
                10,
            ),
        ),
    ]
}

fn typed_invalid() -> Vec<(&'static str, Vec<u8>, WireError)> {
    let good = typed_valid()[0].1.to_bytes().unwrap();
    vec![
        (
            "a double quote in the target",
            set(&good, 4, b"\""),
            WireError::UnknownValue,
        ),
        (
            "a backslash in the target",
            set(&good, 4, b"\\"),
            WireError::UnknownValue,
        ),
        (
            "a control byte in the target",
            set(&good, 4, &[0x1f]),
            WireError::UnknownValue,
        ),
        (
            "a byte above 0x7e in the target",
            set(&good, 4, &[0x80]),
            WireError::UnknownValue,
        ),
        (
            "target length 257",
            set(&good, 2, &257u16.to_be_bytes()),
            WireError::TooLong,
        ),
        (
            "one byte too few",
            good[..good.len() - 1].to_vec(),
            WireError::Truncated,
        ),
        (
            "one trailing byte",
            [good.as_slice(), &[0]].concat(),
            WireError::TrailingBytes,
        ),
        ("empty input", vec![], WireError::Truncated),
        (
            "an empty target",
            [&[0x01, 0x02, 0, 0][..], &[7; 32]].concat(),
            WireError::UnknownValue,
        ),
        (
            "action code 0",
            set(&good, 0, &[0, 0]),
            WireError::UnknownValue,
        ),
    ]
}

fn typed_request_json() -> Value {
    let mut counter = [0u8; 32];
    counter[31] = 5;
    let ops: Vec<Value> = [(id(1), [2u8; 32]), (id(0xAA), [0u8; 32]), (id(3), counter)]
        .iter()
        .map(|(b, i)| {
            json!({
                "box_identity_hex": hx(b),
                "approval_identifier_hex": hx(i),
                "operation_id_hex": hx(&operation_id(b, i)),
            })
        })
        .collect();
    json!({
        "name": "typed-request",
        "valid": typed_valid().iter().map(|(label, r)| json!({
            "label": label,
            "action_code": r.action_code,
            "target_hex": hx(&r.target),
            "operation_id_hex": hx(&r.operation_id),
            "bytes_hex": hx(&r.to_bytes().unwrap()),
            "digest_hex": hx(&r.digest().unwrap()),
        })).collect::<Vec<_>>(),
        "operation_ids": ops,
        "invalid": typed_invalid().iter().map(|(w, b, e)| json!({"why": w, "error": format!("{e:?}"), "bytes_hex": hx(b)})).collect::<Vec<_>>(),
    })
}

#[test]
fn typed_request_vectors_match_the_helpers() {
    let file = load("typed-request");
    for v in file["valid"].as_array().unwrap() {
        let bytes = unhex(v["bytes_hex"].as_str().unwrap());
        let r = TypedRequest::from_bytes(&bytes).unwrap();
        assert_eq!(r.to_bytes().unwrap(), bytes);
        assert_eq!(hx(&r.digest().unwrap()), v["digest_hex"].as_str().unwrap());
    }
    for o in file["operation_ids"].as_array().unwrap() {
        let b: [u8; 32] = unhex(o["box_identity_hex"].as_str().unwrap())
            .try_into()
            .unwrap();
        let i: [u8; 32] = unhex(o["approval_identifier_hex"].as_str().unwrap())
            .try_into()
            .unwrap();
        assert_eq!(
            hx(&operation_id(&b, &i)),
            o["operation_id_hex"].as_str().unwrap()
        );
    }
    let mut wrong = Vec::new();
    for i in file["invalid"].as_array().unwrap() {
        let got = TypedRequest::from_bytes(&unhex(i["bytes_hex"].as_str().unwrap()))
            .err()
            .map_or("accepted".to_string(), |e| format!("{e:?}"));
        if got != i["error"].as_str().unwrap() {
            wrong.push(format!("{}: want {}, got {got}", i["why"], i["error"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- lock acceptance and byte contexts ------------------------------------

/// An envelope for readers A1 and, when `extra` is set, a lock for A2 that
/// the core does not list.
fn listed_envelope(reply: bool, extra: bool) -> Envelope {
    let mut e = part_envelope_with(0, 1);
    let mut c = e.core.record().clone();
    if reply {
        c.kind = Kind::Reply;
        c.in_reply_to = Some(id(60));
    }
    e.core = plain_sign(c);
    let d = e.core.digest();
    e.locks = [0xA1, 0xA2]
        .iter()
        .take(if extra { 2 } else { 1 })
        .map(|n| {
            let mut l = lock(d, *n);
            l.principal = id(*n);
            Signed::assemble(l, [1; 32], [2; 64]).unwrap()
        })
        .collect();
    e
}

type EnvelopeCase = (
    &'static str,
    Envelope,
    Vec<ReaderSlot>,
    // Whether no standby was enrolled at acceptance.
    bool,
    Option<&'static str>,
);

/// `listed_envelope` with a core naming `A1` under `role`, and one lock per
/// `(principal, role)` given, in order.
fn roles_envelope(reply: bool, core_role: Role, locks: &[(u8, Role)]) -> Envelope {
    let mut e = listed_envelope(reply, false);
    let mut c = e.core.record().clone();
    c.readers[0].role = core_role;
    e.core = plain_sign(c);
    let d = e.core.digest();
    e.locks = locks
        .iter()
        .map(|(n, role)| {
            let mut l = lock(d, *n);
            l.principal = id(*n);
            l.role = *role;
            if matches!(role, Role::Keeper | Role::Investigator) {
                l.boot = None;
            }
            Signed::assemble(l, [1; 32], [2; 64]).unwrap()
        })
        .collect();
    e
}

/// A lock for `n`, naming this core or another one.
fn lock_for(core_digest: [u8; 32], n: u8, this_core: bool) -> Signed<ReaderLock> {
    let mut l = lock(if this_core { core_digest } else { id(7) }, n);
    l.principal = id(n);
    Signed::assemble(l, [1; 32], [2; 64]).unwrap()
}

/// A result part (number 1) that wrongly carries these locks.
fn part_carrying(locks: &[(u8, bool)]) -> Envelope {
    let mut e = part_envelope_with(1, 1);
    let d = e.core.digest();
    e.locks = locks
        .iter()
        .map(|(n, this)| lock_for(d, *n, *this))
        .collect();
    e
}

/// The first lock names an unlisted principal; the second, a listed one,
/// names another core.
fn two_locks_unlisted_then_other_core() -> Envelope {
    let mut e = listed_envelope(false, false);
    let d = e.core.digest();
    e.locks = vec![lock_for(d, 0xA0, true), lock_for(d, 0xA1, false)];
    e
}

fn envelope_cases() -> Vec<EnvelopeCase> {
    use Role::{Active, Investigator, Standby};
    let caller = |role| {
        vec![ReaderSlot {
            principal: id(0xA2),
            role,
        }]
    };
    let ok = || listed_envelope(false, false);
    let altered = |mut e: Envelope| {
        e.key_commitment[0] ^= 1;
        e
    };
    let short = |mut e: Envelope| {
        e.ciphertext.pop();
        e
    };
    let mut other_core = ok();
    let mut l = lock(id(7), 0xA1);
    l.principal = id(0xA1);
    other_core.locks = vec![Signed::assemble(l, [1; 32], [2; 64]).unwrap()];
    let mut no_lock = ok();
    no_lock.locks.clear();
    let case = |why, e, callers: Vec<ReaderSlot>, absent, reason| (why, e, callers, absent, reason);
    vec![
        case(
            "every lock names a listed reader",
            ok(),
            vec![],
            false,
            None,
        ),
        case(
            "a reply's lock for a reader the call's permit named",
            listed_envelope(true, true),
            caller(Active),
            false,
            None,
        ),
        case(
            "a lock for a principal the core does not list",
            listed_envelope(false, true),
            vec![],
            false,
            Some("lock-for-unlisted-reader"),
        ),
        case(
            "permit callers do not count when the core is not a reply",
            listed_envelope(false, true),
            caller(Active),
            false,
            Some("lock-for-unlisted-reader"),
        ),
        case(
            "a reply's lock for a reader nothing names",
            listed_envelope(true, true),
            vec![],
            false,
            Some("lock-for-unlisted-reader"),
        ),
        case(
            "a permit caller under another role",
            listed_envelope(true, true),
            caller(Standby),
            false,
            Some("lock-for-unlisted-role"),
        ),
        case(
            "a standby lock for a listed active principal, none enrolled",
            roles_envelope(false, Active, &[(0xA1, Active), (0xA1, Standby)]),
            vec![],
            true,
            None,
        ),
        case(
            "the same lock when a standby was enrolled",
            roles_envelope(false, Active, &[(0xA1, Active), (0xA1, Standby)]),
            vec![],
            false,
            Some("lock-for-unlisted-role"),
        ),
        case(
            "the standby exception covers only the standby role",
            roles_envelope(false, Active, &[(0xA1, Active), (0xA1, Investigator)]),
            vec![],
            true,
            Some("lock-for-unlisted-role"),
        ),
        case(
            "the standby exception needs a listed active principal",
            roles_envelope(
                false,
                Investigator,
                &[(0xA1, Standby), (0xA1, Investigator)],
            ),
            vec![],
            true,
            Some("lock-for-unlisted-role"),
        ),
        case(
            "listed means listed by the core: no standby exception for a permit caller",
            {
                let mut e = roles_envelope(true, Active, &[(0xA1, Active)]);
                let d = e.core.digest();
                let mut l = lock(d, 0xA2);
                l.principal = id(0xA2);
                l.role = Standby;
                e.locks.push(Signed::assemble(l, [1; 32], [2; 64]).unwrap());
                e
            },
            caller(Active),
            true,
            Some("lock-for-unlisted-role"),
        ),
        case(
            "two faults: an unlisted reader is reported before the commitment",
            altered(listed_envelope(false, true)),
            vec![],
            false,
            Some("lock-for-unlisted-reader"),
        ),
        case(
            "two faults: an unlisted role is reported before the commitment",
            altered(roles_envelope(
                false,
                Active,
                &[(0xA1, Active), (0xA1, Standby)],
            )),
            vec![],
            false,
            Some("lock-for-unlisted-role"),
        ),
        case(
            "two faults: an unlisted role is reported before a missing reader lock",
            roles_envelope(false, Active, &[(0xA1, Standby)]),
            vec![],
            false,
            Some("lock-for-unlisted-role"),
        ),
        case(
            "a result part carries no locks",
            part_carrying(&[(0xA1, true)]),
            vec![],
            false,
            Some("locks-on-a-part"),
        ),
        case(
            "two faults: a lock on a part is reported before its digest and listing",
            part_carrying(&[(0xA0, false)]),
            vec![],
            false,
            Some("locks-on-a-part"),
        ),
        case(
            "two faults: short ciphertext is reported before a lock on a part",
            short(part_carrying(&[(0xA1, true)])),
            vec![],
            false,
            Some("ciphertext-length"),
        ),
        case(
            "two locks: every core digest is checked before any listing",
            two_locks_unlisted_then_other_core(),
            vec![],
            false,
            Some("lock-for-other-core"),
        ),
        case(
            "two locks: the first lock's role is checked before the next lock's principal",
            roles_envelope(false, Active, &[(0xA1, Standby), (0xA2, Active)]),
            vec![],
            false,
            Some("lock-for-unlisted-role"),
        ),
        case(
            "the key commitment was altered",
            altered(ok()),
            vec![],
            false,
            Some("commitment-mismatch"),
        ),
        case(
            "two faults: short ciphertext is reported before the commitment",
            short(ok()),
            vec![],
            false,
            Some("ciphertext-length"),
        ),
        case(
            "two faults: short ciphertext is reported before an unlisted reader",
            short(listed_envelope(false, true)),
            vec![],
            false,
            Some("ciphertext-length"),
        ),
        case(
            "two faults: another core's lock is reported before the commitment",
            altered(other_core),
            vec![],
            false,
            Some("lock-for-other-core"),
        ),
        case(
            "two faults: a missing reader lock is reported before the commitment",
            altered(no_lock),
            vec![],
            false,
            Some("missing-reader-lock"),
        ),
    ]
}

type ReaderCase = (
    &'static str,
    ReaderLock,
    Option<[u8; 32]>,
    [u8; 32],
    Option<[u8; 32]>,
    Option<&'static str>,
);

fn reader_cases() -> Vec<ReaderCase> {
    let l = lock(id(5), 1);
    let mut keeper = l.clone();
    keeper.role = Role::Keeper;
    keeper.boot = None;
    let (boot, key) = (Some(id(40)), id(51));
    vec![
        ("current key", l.clone(), boot, key, None, None),
        ("retiring key", l.clone(), boot, id(90), Some(key), None),
        (
            "a keeper has no boot",
            keeper.clone(),
            None,
            key,
            None,
            None,
        ),
        (
            "a keeper lock offered to a guest with a boot",
            keeper,
            boot,
            key,
            None,
            Some("other-boot"),
        ),
        (
            "another boot",
            l.clone(),
            Some(id(41)),
            key,
            None,
            Some("other-boot"),
        ),
        (
            "a boot for a reader that has none",
            l.clone(),
            None,
            key,
            None,
            Some("other-boot"),
        ),
        (
            "another boot and another key",
            l.clone(),
            Some(id(41)),
            id(90),
            None,
            Some("other-boot"),
        ),
        (
            "neither current nor retiring",
            l,
            boot,
            id(90),
            Some(id(91)),
            Some("other-key"),
        ),
    ]
}

type NewLockCase = (
    &'static str,
    ReaderLock,
    Directory,
    Vec<(ReaderSlot, [u8; 32])>,
    Option<&'static str>,
);

fn new_lock_cases() -> Vec<NewLockCase> {
    let entries = key_pair(0xC1, Role::Active);
    let id_of = |e: &DirectoryEntry| -> [u8; 32] { Sha256::digest(e.key_agreement_key).into() };
    let (current, retiring) = (id_of(&entries[0]), id_of(&entries[1]));
    let directory = Directory {
        mailbox: id(1),
        version: 2,
        entries,
    };
    let to = |n: u8, role: Role, key: [u8; 32], signer| {
        let mut l = lock(id(5), 1);
        l.principal = id(n);
        l.role = role;
        if matches!(role, Role::Keeper | Role::Investigator) {
            l.boot = None;
        }
        if l.boot.is_some() {
            l.boot = Some(id(5));
        }
        l.key_id = key;
        l.signer = signer;
        l
    };
    let plan = |n: u8, role| {
        (
            ReaderSlot {
                principal: id(n),
                role,
            },
            id(0x77),
        )
    };
    let planned = || vec![plan(0xD1, Role::Keeper), plan(0xD2, Role::Investigator)];
    use LockSigner::{Keeper, Sender};
    use Role::{Active, Investigator, Standby};
    let case = |why, l, reason| (why, l, directory.clone(), planned(), reason);
    // One key listed under both roles of a principal, retiring under one.
    let shared = |why, active: KeyState, standby: KeyState| {
        let entry = |role, key_state| DirectoryEntry {
            role,
            key_state,
            ..directory.entries[0].clone()
        };
        let mut d = directory.clone();
        d.entries = vec![entry(Active, active), entry(Standby, standby)];
        let l = to(0xC1, Active, current, Sender);
        (why, l, d, planned(), Some("retiring-key"))
    };
    use KeyState::{Current, Retiring};
    // Another boot on the first of two entries for one key.
    let two_boots = {
        let entry = |role, boot| DirectoryEntry {
            role,
            boot,
            ..directory.entries[0].clone()
        };
        let mut d = directory.clone();
        d.entries = vec![entry(Active, id(40)), entry(Standby, id(5))];
        let l = to(0xC1, Active, current, Sender);
        (
            "another boot under one of two roles",
            l,
            d,
            planned(),
            Some("other-boot"),
        )
    };
    vec![
        two_boots,
        shared(
            "current first, retiring under the other role",
            Current,
            Retiring,
        ),
        shared(
            "retiring first, current under the other role",
            Retiring,
            Current,
        ),
        case(
            "a planned reader with another key",
            to(0xD1, Role::Keeper, id(0x78), Keeper),
            Some("unlisted-key"),
        ),
        case(
            "current key, another boot than the entry's",
            {
                let mut l = to(0xC1, Active, current, Sender);
                l.boot = Some(id(40));
                l
            },
            Some("other-boot"),
        ),
        case(
            "current key, sender",
            to(0xC1, Active, current, Sender),
            None,
        ),
        case(
            "current key, keeper",
            to(0xC1, Active, current, Keeper),
            None,
        ),
        case(
            "the directory role may differ from the role the core named",
            to(0xC1, Standby, current, Sender),
            None,
        ),
        case(
            "retiring key, sender",
            to(0xC1, Active, retiring, Sender),
            Some("retiring-key"),
        ),
        case(
            "retiring key, keeper",
            to(0xC1, Active, retiring, Keeper),
            Some("retiring-key"),
        ),
        case(
            "a key the directory does not list",
            to(0xC1, Active, id(51), Sender),
            Some("unlisted-key"),
        ),
        case(
            "another principal's key",
            to(0xC2, Active, current, Sender),
            Some("unlisted-key"),
        ),
        case(
            "the plan's keeper key",
            to(0xD1, Role::Keeper, id(0x77), Keeper),
            None,
        ),
        case(
            "the plan's investigator key",
            to(0xD2, Investigator, id(0x77), Sender),
            None,
        ),
        case(
            "a keeper reader gets no key from the directory",
            to(0xC1, Role::Keeper, current, Sender),
            Some("unlisted-key"),
        ),
        case(
            "the plan names the reader under the other role",
            to(0xD1, Investigator, id(0x77), Sender),
            Some("unlisted-key"),
        ),
    ]
}

fn envelope_reason(r: Result<(), EnvelopeError>) -> Option<&'static str> {
    r.err().map(|e| match e {
        EnvelopeError::LockForUnlistedReader => "lock-for-unlisted-reader",
        EnvelopeError::LockForUnlistedRole => "lock-for-unlisted-role",
        EnvelopeError::CiphertextLength => "ciphertext-length",
        EnvelopeError::LockForOtherCore => "lock-for-other-core",
        EnvelopeError::LocksOnAPart => "locks-on-a-part",
        EnvelopeError::MissingReaderLock => "missing-reader-lock",
        EnvelopeError::CommitmentMismatch => "commitment-mismatch",
        _ => "other",
    })
}

fn lock_reason(r: Result<(), LockError>) -> Option<&'static str> {
    r.err().map(|e| match e {
        LockError::OtherBoot => "other-boot",
        LockError::OtherKey => "other-key",
        LockError::UnlistedReader => "unlisted-reader",
        LockError::UnlistedRole => "unlisted-role",
        LockError::RetiringKey => "retiring-key",
        LockError::UnlistedKey => "unlisted-key",
    })
}

fn lock_acceptance_json() -> Value {
    let signed = |l: ReaderLock| hx(Signed::assemble(l, [1; 32], [2; 64]).unwrap().bytes());
    json!({
        "name": "lock-acceptance",
        "envelope": envelope_cases().iter().map(|(why, e, callers, absent, reason)| json!({
            "why": why,
            "bytes_hex": hx(&encode_unsigned(e).unwrap()),
            "permit_callers": callers.iter().map(|s| json!({"principal": hx(&s.principal), "role": s.role.to_wire()})).collect::<Vec<_>>(),
            "no_standby_at_acceptance": absent,
            "reason": reason,
        })).collect::<Vec<_>>(),
        "reader": reader_cases().into_iter().map(|(why, l, boot, current, retiring, reason)| json!({
            "why": why,
            "lock_hex": signed(l),
            "boot": boot.map(|b| hx(&b)),
            "current_key_id": hx(&current),
            "retiring_key_id": retiring.map(|k| hx(&k)),
            "reason": reason,
        })).collect::<Vec<_>>(),
        "new_lock": new_lock_cases().into_iter().map(|(why, l, d, plan, reason)| json!({
            "why": why,
            "lock_hex": signed(l),
            "directory_hex": hx(Signed::assemble(d, [1; 32], [2; 64]).unwrap().bytes()),
            "plan_keys": plan.iter().map(|(s, k)| json!({"principal": hx(&s.principal), "role": s.role.to_wire(), "key_id": hx(k)})).collect::<Vec<_>>(),
            "reason": reason,
        })).collect::<Vec<_>>(),
    })
}

fn contexts_json() -> Value {
    let l = lock(id(5), 1);
    let c = Challenge {
        mailbox: id(1),
        principal: id(2),
        boot: id(3),
        host_time: 4,
        encapsulation: Encapsulation::Hybrid,
        encapsulated_key: vec![6; 1120],
        sealed_secret: [7; 48],
    };
    let (key, nonce) = ([8u8; 32], [9u8; 12]);
    json!({
        "name": "contexts",
        "key_commitment": {"key": hx(&key), "nonce": hx(&nonce), "digest_hex": hx(&key_commitment(&key, &nonce))},
        "lock_seal": {"lock_hex": hx(Signed::assemble(l.clone(), [1; 32], [2; 64]).unwrap().bytes()), "context_hex": hx(&l.seal_context())},
        "challenge_seal": {"mailbox": hx(&c.mailbox), "principal": hx(&c.principal), "boot": hx(&c.boot), "context_hex": hx(&c.seal_context())},
        "session_request": {"mailbox": hx(&id(1)), "principal": hx(&id(2)), "boot": hx(&id(3)), "message_hex": hx(&session_request_message(&id(1), &id(2), &id(3)))},
    })
}

#[test]
fn lock_acceptance_vectors_get_their_verdicts() {
    for (why, e, callers, absent, reason) in envelope_cases() {
        assert_eq!(
            envelope_reason(e.check_consistency(&callers, absent)),
            reason,
            "{why}"
        );
    }
    for (why, l, boot, current, retiring, reason) in reader_cases() {
        let got = l.check_reader(boot.as_ref(), &current, retiring.as_ref());
        assert_eq!(lock_reason(got), reason, "{why}");
    }
    for (why, l, d, plan, reason) in new_lock_cases() {
        assert_eq!(
            lock_reason(l.check_new_lock_key(&d, &plan)),
            reason,
            "{why}"
        );
    }
}
