//! Signed V3 records and verifier inputs shared by the verification tests.

#![allow(dead_code, unused_imports)]

use std::sync::LazyLock;

use ed25519_dalek::{Signer, SigningKey};
use mvm_contract::protocol::mailbox::v3::Id;
use mvm_contract::protocol::mailbox::v3::acceptance::{
    AcceptError, LockRules, RetiringSigner, accept_added_lock, accept_envelope,
};
use mvm_contract::protocol::mailbox::v3::chain::{
    ChainError, CurrentDirectory, DirectoryError, Generations, HeldDirectory, Seen, SenderError,
    SenderKeys, Trust, judge_authority, judge_certificate, judge_core, judge_delivery,
    judge_directory, judge_statement,
};
use mvm_contract::protocol::mailbox::v3::core::{
    Class, Core, CoreFlags, Kind, Priority, ReaderSlot, Role,
};
use mvm_contract::protocol::mailbox::v3::delivery::{Receipt, ReceiptOutcome, Tier};
use mvm_contract::protocol::mailbox::v3::envelope::{
    Encapsulation, Envelope, EnvelopeError, LockError, LockSigner, ReaderLock,
};
use mvm_contract::protocol::mailbox::v3::frame::{Record, Signed, key_id, transcript};
use mvm_contract::protocol::mailbox::v3::roster::{
    AnswerError, HeldRoster, RIGHT_ANSWER, RIGHT_APPROVE, RIGHT_SEND, RIGHT_TASK, RosterError,
    RosterPlan, RosterRole, RosterTrust, judge_approval_answer, judge_roster,
};
use mvm_contract::protocol::mailbox::v3::sandbox::{ApprovalAnswer, Decision, Device, Roster};
use mvm_contract::protocol::mailbox::v3::trust::{
    Challenge, Directory, DirectoryEntry, GenerationStatement, KeyState, WorkingKeyCertificate,
};
use mvm_contract::protocol::mailbox::v3::verify::SignatureError;
use sha2::{Digest, Sha256};

pub const LONG_TERM: u8 = 1;
pub const WORKING: u8 = 2;
pub const SENDER: u8 = 3;
pub const KEEPER: u8 = 4;
pub const STRANGER: u8 = 5;

pub const TENANT: Id = [10; 32];
pub const MAILBOX: Id = [11; 32];
pub const HOME: Id = [12; 32];
pub const SENDER_ID: Id = [13; 32];
pub const READER: Id = [14; 32];
pub const AGREEMENT_KEY: [u8; 1216] = [15; 1216];

pub fn signing(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn public(seed: u8) -> Id {
    signing(seed).verifying_key().to_bytes()
}

pub fn sign<R: Record>(seed: u8, record: R) -> Signed<R> {
    let id = key_id(&public(seed));
    let sig = signing(seed)
        .sign(&transcript(&record, &id).unwrap())
        .to_bytes();
    Signed::assemble(record, id, sig).unwrap()
}

/// The same record with one signature bit changed.
pub fn broken<R: Record>(signed: &Signed<R>) -> Signed<R> {
    let mut bytes = signed.bytes().to_vec();
    let n = bytes.len();
    bytes[n - 20] ^= 1;
    Signed::decode(&bytes).unwrap()
}

pub fn certificate_fields() -> WorkingKeyCertificate {
    WorkingKeyCertificate {
        host: [20; 32],
        tenant: TENANT,
        domain: [21; 32],
        mailbox: MAILBOX,
        generation: 3,
        working_key: public(WORKING),
        not_before: 100,
        expires: 200,
        retires_up_to: 1,
    }
}

pub fn certificate() -> Signed<WorkingKeyCertificate> {
    sign(LONG_TERM, certificate_fields())
}

pub fn pinned() -> [Id; 1] {
    [public(LONG_TERM)]
}

pub const HOST: Id = [20; 32];

/// What a verifier holds after judging a certificate of `host` and `mailbox`
/// that retires up to `retired_up_to`, and one of generation `floor`.
pub fn known_for(host: Id, mailbox: Id, retired_up_to: u32, floor: u32) -> Vec<Generations> {
    let pins = pinned();
    let blank = Trust {
        pinned: &pins,
        tenant: TENANT,
        domain: [21; 32],
        generations: &[],
    };
    let mut known = Vec::new();
    for (generation, retires_up_to) in [(retired_up_to + 1, retired_up_to), (floor, 0)] {
        // Nothing to learn from the first when it retires nothing.
        if generation == 0 || (retires_up_to == 0 && generation == 1) {
            continue;
        }
        let mut fields = certificate_fields();
        (fields.host, fields.mailbox) = (host, mailbox);
        (fields.generation, fields.retires_up_to) = (generation, retires_up_to);
        let signed = sign(LONG_TERM, fields);
        let seen = Seen {
            now: 150,
            first_seen: None,
        };
        let c = judge_certificate(&signed, &blank, &mailbox, seen).unwrap();
        Generations::note_certificate(&mut known, &c);
    }
    known
}

pub fn known(host: Id, retired_up_to: u32, floor: u32) -> Vec<Generations> {
    known_for(host, MAILBOX, retired_up_to, floor)
}

pub static KNOWN: LazyLock<Vec<Generations>> = LazyLock::new(|| known(HOST, 1, 3));

pub fn trust(pinned: &[Id]) -> Trust<'_> {
    Trust {
        pinned,
        tenant: TENANT,
        domain: [21; 32],
        generations: &KNOWN,
    }
}

pub const NOW: Seen = Seen {
    now: 150,
    first_seen: None,
};

pub fn cert_verdict(
    cert: &Signed<WorkingKeyCertificate>,
    trust: &Trust<'_>,
    seen: Seen,
) -> Result<(), ChainError> {
    judge_certificate(cert, trust, &MAILBOX, seen).map(|_| ())
}

pub fn statement() -> GenerationStatement {
    GenerationStatement {
        host: [20; 32],
        tenant: TENANT,
        mailbox: MAILBOX,
        nonce: [22; 32],
        generation: 3,
        roster_version: 0,
        roster_digest: [0; 32],
        host_time: 150,
    }
}

/// The core the delivery records here are about.
pub fn named_core() -> Signed<Core> {
    sign(SENDER, core([0; 32], Class::Application))
}

pub fn receipt(generation: u32) -> Receipt {
    Receipt {
        core_digest: named_core().digest(),
        outcome: ReceiptOutcome::Accepted,
        tier: Tier::LocalDurable,
        hosts_holding: 1,
        readers_present: [0x80, 0, 0],
        standby_absent: false,
        observed: 150,
        authority_generation: generation,
    }
}

pub fn challenge(host_time: u64) -> Challenge {
    Challenge {
        mailbox: MAILBOX,
        principal: READER,
        boot: [31; 32],
        host_time,
        encapsulation: Encapsulation::Hybrid,
        encapsulated_key: vec![1; 1120],
        sealed_secret: [2; 48],
    }
}

pub fn entry(principal: Id, signing_key: Id) -> DirectoryEntry {
    DirectoryEntry {
        key_state: KeyState::Current,
        principal,
        role: Role::Active,
        signing_key,
        key_agreement_key: AGREEMENT_KEY,
        enrollment: [32; 32],
        boot: [31; 32],
        epoch: 1,
    }
}

pub fn directory(
    mailbox: Id,
    principal: Id,
    key: Id,
) -> (Signed<Directory>, Signed<WorkingKeyCertificate>) {
    let mut c = certificate_fields();
    c.mailbox = mailbox;
    let d = Directory {
        mailbox,
        version: 1,
        entries: vec![entry(principal, key)],
    };
    (sign(WORKING, d), sign(LONG_TERM, c))
}

pub type Pair = (Signed<Directory>, Signed<WorkingKeyCertificate>);

pub fn judged(
    pair: &Pair,
    now: u64,
    held: Option<HeldDirectory>,
) -> Result<CurrentDirectory<'_>, DirectoryError> {
    let pins = pinned();
    let mailbox = &pair.0.record().mailbox;
    // The directories here carry no generation state of their own.
    let t = Trust {
        generations: &[],
        ..trust(&pins)
    };
    judge_directory(&pair.0, &pair.1, &t, mailbox, now, held)
}

pub fn current(pair: &Pair) -> CurrentDirectory<'_> {
    judged(pair, 150, None).unwrap()
}

pub fn core(commitment: Id, class: Class) -> Core {
    Core {
        tenant: TENANT,
        domain: [21; 32],
        sender: SENDER_ID,
        sender_boot: [4; 32],
        sender_epoch: 5,
        destination: MAILBOX,
        recipient: READER,
        message_id: [8; 32],
        correlation: None,
        kind: Kind::Cast,
        in_reply_to: None,
        return_mailbox: None,
        ordering_scope: vec![],
        sequence: 1,
        created: 110,
        expires: 190,
        capability_id: [9; 32],
        policy_epoch: 1,
        flags: CoreFlags::from_bits(CoreFlags::SAFE_TO_REPEAT).unwrap(),
        operation_id: None,
        priority: Priority::Ordinary,
        group: None,
        result_part: None,
        class,
        readers: vec![ReaderSlot {
            principal: READER,
            role: Role::Active,
        }],
        body_id: [33; 32],
        key_fingerprint: [34; 32],
        padded_size: 1024,
        body_commitment: commitment,
    }
}

pub fn lock(core_digest: Id, signer: LockSigner) -> ReaderLock {
    ReaderLock {
        core_digest,
        principal: READER,
        role: Role::Active,
        boot: Some([31; 32]),
        key_id: key_id(&AGREEMENT_KEY),
        encapsulation: Encapsulation::Hybrid,
        encapsulated_key: vec![1; 1120],
        sealed_key: [2; 48],
        signer,
    }
}

pub fn envelope_signed(core_seed: u8, class: Class) -> Envelope {
    let nonce = [9u8; 12];
    let ciphertext = vec![0xAB; 1024 + 16];
    let commitment: Id = Sha256::new()
        .chain_update(nonce)
        .chain_update(&ciphertext)
        .chain_update([7u8; 32])
        .finalize()
        .into();
    let core = sign(core_seed, core(commitment, class));
    Envelope {
        locks: vec![sign(core_seed, lock(core.digest(), LockSigner::Sender))],
        core,
        nonce,
        ciphertext,
        key_commitment: [7; 32],
    }
}

pub fn envelope() -> Envelope {
    envelope_signed(SENDER, Class::Application)
}

pub type Verdict = Result<(), AcceptError<&'static str>>;

/// The usual sender's keys, from its home directory.
pub fn enrolled<'a>(directory: &'a CurrentDirectory<'a>) -> SenderKeys<'a> {
    SenderKeys::Enrolled {
        directory,
        home: HOME,
        supervisor: None,
    }
}

/// Run `f` with the destination's usual rules.
pub fn with_rules<T>(f: impl FnOnce(LockRules<'_>) -> T) -> T {
    let senders = directory(HOME, SENDER_ID, public(SENDER));
    let readers = directory(MAILBOX, READER, public(STRANGER));
    let senders = current(&senders);
    let readers = current(&readers);
    let keeper = public(KEEPER);
    f(LockRules {
        sender: enrolled(&senders),
        keeper_key: Some(&keeper),
        permit_callers: &[],
        no_standby_at_acceptance: false,
        readers: &readers,
        roster: None,
        plan_keys: &[],
    })
}

pub fn slots() -> Vec<ReaderSlot> {
    envelope().core.record().readers.clone()
}

pub fn accept(e: &Envelope, rules: &LockRules<'_>) -> Verdict {
    accept_envelope(e, rules, &slots(), |_| Ok(())).map(|a| assert_eq!(a.envelope(), e))
}

/// The sender rotated: its old signing key is the retiring entry beside the
/// new current one.
pub fn rotated_senders() -> (Signed<Directory>, Signed<WorkingKeyCertificate>) {
    let (_, cert) = directory(HOME, SENDER_ID, public(SENDER));
    let mut old = entry(SENDER_ID, public(SENDER));
    old.key_state = KeyState::Retiring;
    let mut new = entry(SENDER_ID, public(STRANGER));
    new.key_agreement_key = [16; 1216];
    let mut entries = vec![old, new];
    entries.sort_by_key(|e| key_id(&e.key_agreement_key));
    let d = Directory {
        mailbox: HOME,
        version: 1,
        entries,
    };
    (sign(WORKING, d), cert)
}

pub const OWNER: u8 = 30;
pub const DEVICE: u8 = 31;
pub const DEVICE_ID: Id = [32; 32];
pub const SUPERVISOR_ID: Id = SENDER_ID;
pub const BOX: Id = [33; 32];
pub const DEVICE_AGREEMENT_KEY: [u8; 1216] = [34; 1216];

pub fn roster_fields(rights: u16) -> Roster {
    Roster {
        box_id: BOX,
        version: 5,
        owner_key: public(OWNER),
        recovery_key: public(STRANGER),
        recovery_wait: 1000,
        sandbox_supervisor: SUPERVISOR_ID,
        host_authority_keys: vec![public(LONG_TERM)],
        devices: vec![Device {
            principal: DEVICE_ID,
            signing_key: public(DEVICE),
            key_agreement_key: DEVICE_AGREEMENT_KEY,
            rights,
        }],
    }
}

pub fn roster(rights: u16) -> Signed<Roster> {
    sign(OWNER, roster_fields(rights))
}

/// A held roster at `version` that is none of the ones judged here.
pub fn other_roster(version: u64) -> HeldRoster {
    HeldRoster {
        version,
        digest: [0xEE; 32],
        owner: public(OWNER),
    }
}

/// A guest or device holding a roster at `version`.
pub fn held(version: Option<u64>) -> RosterTrust<'static> {
    RosterTrust {
        owner: public(OWNER),
        box_id: BOX,
        held: version.map(other_roster),
        role: RosterRole::Holder(None),
    }
}

pub fn answer() -> ApprovalAnswer {
    ApprovalAnswer {
        mailbox: MAILBOX,
        device: DEVICE_ID,
        box_call_digest: [0; 32],
        approval_core_digest: [1; 32],
        operation_id: [2; 32],
        request_digest: [3; 32],
        decision: Decision::Approve,
        answered: 150,
    }
}

/// An envelope from the device, locked to the usual reader.
pub fn device_envelope(class: Class, kind: Kind) -> Envelope {
    let mut e = envelope();
    let mut c = e.core.record().clone();
    c.sender = DEVICE_ID;
    c.class = class;
    c.kind = kind;
    c.in_reply_to = (kind == Kind::Reply).then_some([40; 32]);
    c.return_mailbox = (kind == Kind::Call).then_some(HOME);
    e.core = sign(DEVICE, c);
    e.locks = vec![sign(DEVICE, lock(e.core.digest(), LockSigner::Sender))];
    e
}

/// Two devices, so a key or a lock can be one device's under another's name.
pub fn two_devices() -> Signed<Roster> {
    let mut fields = roster_fields(31);
    let mut second = fields.devices[0].clone();
    second.principal = [35; 32];
    second.signing_key = public(36);
    second.key_agreement_key = [37; 1216];
    fields.devices.push(second);
    sign(OWNER, fields)
}
