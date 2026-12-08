//! V3 mailbox verification vectors under `tests/fixtures/mailbox_v3/verify-*`:
//! each case is the bytes and the verifier's state, with the one verdict. The
//! verdict is computed from the JSON alone, as another implementation would,
//! and must be the one the case was written for.
//!
//! Regenerate after an intentional change with
//! `MVM_V3_REGEN=1 cargo nextest run -p mvm-contract -E 'binary(mailbox_v3_verify_vectors)'`.
//! Every key here is a fixed test key and must never sign anything real.

use std::collections::BTreeSet;
use std::path::PathBuf;

use mvm_contract::protocol::mailbox::v3::Id;
use mvm_contract::protocol::mailbox::v3::acceptance::{
    LockRules, RetiringSigner, accept_added_lock, accept_envelope,
};
use mvm_contract::protocol::mailbox::v3::chain::{
    AuthorityRecord, Certificate, CurrentDirectory, DeliveryRecord, Generations, HeldDirectory,
    Seen, SenderKeys, Trust, judge_authority, judge_certificate, judge_delivery, judge_directory,
    judge_statement,
};
use mvm_contract::protocol::mailbox::v3::core::{Class, Core, Kind, ReaderSlot, ResultPart, Role};
use mvm_contract::protocol::mailbox::v3::delivery::{
    Acknowledgement, Disposition, Permit, ReasonCode, Receipt,
};
use mvm_contract::protocol::mailbox::v3::envelope::{Envelope, LockSigner, ReaderLock};
use mvm_contract::protocol::mailbox::v3::frame::{
    Record, Signed, decode_unsigned, encode_unsigned, key_id,
};
use mvm_contract::protocol::mailbox::v3::roster::{
    HeldRoster, JudgedRoster, RosterPlan, RosterRole, RosterTrust, judge_approval_answer,
    judge_roster,
};
use mvm_contract::protocol::mailbox::v3::sandbox::{ApprovalAnswer, Roster};
use mvm_contract::protocol::mailbox::v3::trust::{
    Challenge, Directory, GenerationStatement, KeyState, WorkingKeyCertificate,
};
use mvm_contract::protocol::mailbox::v3::verify::judge;
use serde_json::{Value, json};

mod mailbox_v3_support;
use mailbox_v3_support::*;

const NONCE: Id = [22; 32];

// Relative to the package, where cargo runs tests: the wasm runner grants only that.
fn dir() -> PathBuf {
    PathBuf::from("tests/fixtures/mailbox_v3")
}

fn hx(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not hex: {v}"));
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn id(v: &Value) -> Id {
    bytes(v).try_into().unwrap()
}

fn signed<R: Record>(v: &Value) -> Signed<R> {
    Signed::decode(&bytes(v)).unwrap()
}

fn verdict<T, E: std::fmt::Debug>(r: Result<T, E>) -> String {
    r.map_or_else(|e| format!("{e:?}"), |_| "accept".into())
}

// ---- what a case holds -----------------------------------------------------

/// (host, mailbox, retired up to, floor)
type Row = (Id, Id, u32, u32);

const KNOWN_ROWS: [Row; 1] = [(HOST, MAILBOX, 1, 3)];

fn row(host: Id, retired_up_to: u32, floor: u32) -> Row {
    (host, MAILBOX, retired_up_to, floor)
}

fn trust_json(generations: &[Row]) -> Value {
    json!({
        "pinned_hex": [hx(&public(LONG_TERM))],
        "tenant_hex": hx(&TENANT),
        "domain_hex": hx(&[21; 32]),
        "generations": generations.iter().map(|(host, mailbox, retired_up_to, floor)| json!({
            "host_hex": hx(host),
            "mailbox_hex": hx(mailbox),
            "retired_up_to": retired_up_to,
            "floor": floor,
        })).collect::<Vec<_>>(),
    })
}

struct OwnedTrust {
    pinned: Vec<Id>,
    tenant: Id,
    domain: Id,
    generations: Vec<Generations>,
}

impl OwnedTrust {
    fn read(v: &Value) -> Self {
        Self {
            pinned: v["pinned_hex"].as_array().unwrap().iter().map(id).collect(),
            tenant: id(&v["tenant_hex"]),
            domain: id(&v["domain_hex"]),
            generations: v["generations"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|g| {
                    known_for(
                        id(&g["host_hex"]),
                        id(&g["mailbox_hex"]),
                        g["retired_up_to"].as_u64().unwrap() as u32,
                        g["floor"].as_u64().unwrap() as u32,
                    )
                })
                .collect(),
        }
    }

    fn get(&self) -> Trust<'_> {
        Trust {
            pinned: &self.pinned,
            tenant: self.tenant,
            domain: self.domain,
            generations: &self.generations,
        }
    }
}

fn seen(case: &Value) -> Seen {
    Seen {
        now: case["now"].as_u64().unwrap(),
        first_seen: case["first_seen"].as_u64(),
    }
}

fn slot_json(s: &ReaderSlot) -> Value {
    json!({ "principal_hex": hx(&s.principal), "role": s.role.to_wire() })
}

fn slot(v: &Value) -> ReaderSlot {
    ReaderSlot {
        principal: id(&v["principal_hex"]),
        role: Role::from_wire(v["role"].as_u64().unwrap() as u8).unwrap(),
    }
}

/// `base` with the members of `change` replaced.
fn with(base: &Value, change: Value) -> Value {
    let mut out = base.clone();
    for (k, v) in change.as_object().unwrap() {
        out[k] = v.clone();
    }
    out
}

fn case(base: &Value, why: &str, expected: &str, change: Value) -> Value {
    with(
        &with(base, change),
        json!({ "why": why, "verdict": expected }),
    )
}

// ---- signatures ------------------------------------------------------------

/// y = 3 written as p + 3: on the curve, not canonical, not small order.
const NON_CANONICAL: Id = {
    let mut b = [0xff; 32];
    b[0] = 0xf0;
    b[31] = 0x7f;
    b
};
/// y = 2 is not on the curve.
const OFF_CURVE: Id = {
    let mut b = [0; 32];
    b[0] = 2;
    b
};
const IDENTITY: Id = {
    let mut b = [0; 32];
    b[0] = 1;
    b
};
/// The group order, little-endian.
const L: Id = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn acknowledgement() -> Acknowledgement {
    Acknowledgement {
        permit_digest: [1; 32],
        outcome: mvm_contract::protocol::mailbox::v3::delivery::AckOutcome::Processed,
        reason: ReasonCode::None,
    }
}

fn signature_cases() -> Vec<Value> {
    let good = sign(SENDER, acknowledgement());
    let n = good.bytes().len();
    let base = json!({ "public_key_hex": hx(&public(SENDER)), "record_hex": hx(good.bytes()) });
    // The same record with the signer identifier of `key` and a signature
    // changed in one half.
    let altered = |key: &Id, r: Option<Id>, s: Option<Id>| {
        let mut b = good.bytes().to_vec();
        b[n - 96..n - 64].copy_from_slice(&key_id(key));
        if let Some(r) = r {
            b[n - 64..n - 32].copy_from_slice(&r);
        }
        if let Some(s) = s {
            b[n - 32..].copy_from_slice(&s);
        }
        json!({ "public_key_hex": hx(key), "record_hex": hx(&b) })
    };
    let own = public(SENDER);
    let c = |why, expected, change| case(&base, why, expected, change);
    vec![
        c("a sound signature", "accept", json!({})),
        c(
            "another key than the signer identifier names",
            "KeyIdMismatch",
            json!({ "public_key_hex": hx(&public(STRANGER)) }),
        ),
        c(
            "the key is not on the curve",
            "Strict(KeyNotOnCurve)",
            altered(&OFF_CURVE, None, None),
        ),
        c(
            "the key encoding is not canonical",
            "Strict(NonCanonicalKey)",
            altered(&NON_CANONICAL, None, None),
        ),
        c(
            "the key is of small order",
            "Strict(SmallOrderKey)",
            altered(&IDENTITY, None, None),
        ),
        c(
            "R is not on the curve",
            "Strict(RNotOnCurve)",
            altered(&own, Some(OFF_CURVE), None),
        ),
        c(
            "R is not canonical",
            "Strict(NonCanonicalR)",
            altered(&own, Some(NON_CANONICAL), None),
        ),
        c(
            "R is of small order",
            "Strict(SmallOrderR)",
            altered(&own, Some(IDENTITY), None),
        ),
        c(
            "S equals the group order",
            "Strict(NonCanonicalS)",
            altered(&own, None, Some(L)),
        ),
        c(
            "a changed signature bit",
            "Strict(Invalid)",
            json!({ "record_hex": hx(broken(&good).bytes()) }),
        ),
        c(
            "an off-curve key and an off-curve R: the key is named",
            "Strict(KeyNotOnCurve)",
            altered(&OFF_CURVE, Some(OFF_CURVE), None),
        ),
        c(
            "a small-order R and S at the group order: R is named",
            "Strict(SmallOrderR)",
            altered(&own, Some(IDENTITY), Some(L)),
        ),
    ]
}

fn signature_verdict(case: &Value) -> String {
    let s: Signed<Acknowledgement> = signed(&case["record_hex"]);
    verdict(judge(&s, &id(&case["public_key_hex"])))
}

// ---- certificates and statements -------------------------------------------

fn cert_with(change: impl FnOnce(&mut WorkingKeyCertificate)) -> Value {
    let mut c = certificate_fields();
    change(&mut c);
    json!(hx(sign(LONG_TERM, c).bytes()))
}

fn certificate_cases() -> Vec<Value> {
    let base = json!({
        "kind": "certificate",
        "record_hex": hx(certificate().bytes()),
        "trust": trust_json(&KNOWN_ROWS),
        "mailbox_hex": hx(&MAILBOX),
        "now": 150,
        "first_seen": null,
    });
    let c = |why, expected, change| case(&base, why, expected, change);
    let record = |v: Value| json!({ "record_hex": v });
    let five = json!({ "pinned_hex": vec![hx(&public(LONG_TERM)); 5] });
    let mut out = vec![
        c("in force and pinned", "accept", json!({})),
        c(
            "five pinned keys",
            "PinnedKeys",
            json!({ "trust": with(&trust_json(&KNOWN_ROWS), five) }),
        ),
        c(
            "signed by a key that is not pinned",
            "UnpinnedSigner",
            record(json!(hx(sign(STRANGER, certificate_fields()).bytes()))),
        ),
        c(
            "a changed signature bit",
            "CertificateSignature(Strict(Invalid))",
            record(json!(hx(broken(&certificate()).bytes()))),
        ),
        c(
            "another tenant",
            "OtherTenant",
            record(cert_with(|c| c.tenant = [0; 32])),
        ),
        c(
            "another authorization domain",
            "OtherDomain",
            record(cert_with(|c| c.domain = [0; 32])),
        ),
        c(
            "another mailbox",
            "OtherMailbox",
            record(cert_with(|c| c.mailbox = [0; 32])),
        ),
        c("before not-before", "NotYetValid", json!({ "now": 99 })),
        c("at not-before", "accept", json!({ "now": 100 })),
        c("just before expiry", "accept", json!({ "now": 199 })),
        c("at expiry", "Expired", json!({ "now": 200 })),
        c(
            "a repeat first seen in force",
            "accept",
            json!({ "now": 900, "first_seen": 150 }),
        ),
        c(
            "a repeat first seen at expiry",
            "Expired",
            json!({ "now": 900, "first_seen": 200 }),
        ),
        c(
            "generation retired before first sight",
            "Retired",
            json!({ "trust": trust_json(&[row(HOST, 3, 0)]) }),
        ),
        c(
            "generation retired after first sight",
            "accept",
            json!({ "trust": trust_json(&[row(HOST, 3, 9)]), "first_seen": 150 }),
        ),
        c(
            "generation below the floor",
            "BelowFloor",
            json!({ "trust": trust_json(&[row(HOST, 0, 4)]) }),
        ),
        c(
            "another host's floor and retirement",
            "accept",
            json!({ "trust": trust_json(&[row([23; 32], 3, 9)]) }),
        ),
    ];
    let statement_base = with(
        &base,
        json!({
            "kind": "statement",
            "record_hex": hx(sign(LONG_TERM, statement()).bytes()),
            "nonce_hex": hx(&NONCE),
            "host_hex": hx(&HOST),
        }),
    );
    let s = |why, expected, change| case(&statement_base, why, expected, change);
    let stated = |change: fn(&mut GenerationStatement)| {
        let mut fields = statement();
        change(&mut fields);
        json!({ "record_hex": hx(sign(LONG_TERM, fields).bytes()) })
    };
    out.extend([
        s("a statement for the chosen nonce", "accept", json!({})),
        s(
            "a statement by a working key",
            "UnpinnedSigner",
            json!({ "record_hex": hx(sign(WORKING, statement()).bytes()) }),
        ),
        s(
            "a statement for another tenant",
            "OtherTenant",
            stated(|s| s.tenant = [0; 32]),
        ),
        s(
            "a statement for another host",
            "OtherHost",
            stated(|s| s.host = [0; 32]),
        ),
        s(
            "a statement for another mailbox",
            "OtherMailbox",
            stated(|s| s.mailbox = [0; 32]),
        ),
        s(
            "a statement for another nonce",
            "OtherNonce",
            stated(|s| s.nonce = [0; 32]),
        ),
    ]);
    out
}

fn certificate_verdict(case: &Value) -> String {
    let t = OwnedTrust::read(&case["trust"]);
    let mailbox = id(&case["mailbox_hex"]);
    match case["kind"].as_str().unwrap() {
        "certificate" => verdict(judge_certificate(
            &signed(&case["record_hex"]),
            &t.get(),
            &mailbox,
            seen(case),
        )),
        "statement" => verdict(judge_statement(
            &signed(&case["record_hex"]),
            &t.get(),
            &id(&case["host_hex"]),
            &mailbox,
            &id(&case["nonce_hex"]),
        )),
        k => panic!("{k}"),
    }
}

// ---- authority records -----------------------------------------------------

fn permit(generation: u32, issued: u64) -> Permit {
    let doc: Value = serde_json::from_str(include_str!("fixtures/mailbox_v3/permit.json")).unwrap();
    let mut p = signed::<Permit>(&doc["valid"][0]["bytes_hex"])
        .record()
        .clone();
    p.core_digest = named_core().digest();
    p.authority_generation = generation;
    p.issued = issued;
    p.deadline = issued + 10;
    p
}

fn disposition(generation: u32) -> Disposition {
    let doc: Value =
        serde_json::from_str(include_str!("fixtures/mailbox_v3/disposition.json")).unwrap();
    let mut d = signed::<Disposition>(&doc["valid"][0]["bytes_hex"])
        .record()
        .clone();
    d.core_digest = named_core().digest();
    d.authority_generation = generation;
    d.observed = 900;
    d
}

fn chain_cases() -> Vec<Value> {
    let record = |name: &str, bytes: &[u8]| json!({ "record": name, "record_hex": hx(bytes) });
    let base = with(
        &record("receipt", sign(WORKING, receipt(3)).bytes()),
        json!({
            "certificate_hex": hx(certificate().bytes()),
            "trust": trust_json(&KNOWN_ROWS),
            "mailbox_hex": hx(&MAILBOX),
            "core_hex": hx(named_core().bytes()),
            "now": 150,
            "first_seen": null,
        }),
    );
    let c = |why, expected, change| case(&base, why, expected, change);
    let r = |bytes: &[u8]| record("receipt", bytes);
    let ch = |c: Challenge| record("challenge", sign(WORKING, c).bytes());
    let mut elsewhere = challenge(150);
    elsewhere.mailbox = HOME;
    let mut other_core = receipt(3);
    other_core.core_digest = [0; 32];
    let away = {
        let mut core = named_core().record().clone();
        core.destination = HOME;
        sign(SENDER, core)
    };
    let mut for_away = receipt(3);
    for_away.core_digest = away.digest();
    // A receipt naming the usual core with one field changed.
    let of_core = |edit: fn(&mut Core)| {
        let mut core = named_core().record().clone();
        edit(&mut core);
        let core = sign(SENDER, core);
        let mut named = receipt(3);
        named.core_digest = core.digest();
        with(
            &r(sign(WORKING, named).bytes()),
            json!({ "core_hex": hx(core.bytes()) }),
        )
    };
    vec![
        c("a receipt under the certified key", "accept", json!({})),
        c(
            "a held receipt after the certificate expired",
            "accept",
            json!({ "now": 900, "first_seen": 150 }),
        ),
        c(
            "a certificate that has expired",
            "Expired",
            json!({ "now": 200 }),
        ),
        c(
            "a core destined for another mailbox than the one expected",
            "OtherMailbox",
            with(
                &r(sign(WORKING, for_away).bytes()),
                json!({ "core_hex": hx(away.bytes()) }),
            ),
        ),
        c(
            "a certificate for another mailbox than the one expected",
            "OtherMailbox",
            json!({ "mailbox_hex": hx(&HOME) }),
        ),
        c(
            "a core of another tenant",
            "OtherTenant",
            of_core(|c| c.tenant = HOME),
        ),
        c(
            "a core of another authorization domain",
            "OtherDomain",
            of_core(|c| c.domain = HOME),
        ),
        c(
            "a receipt naming another core than the one held",
            "OtherCore",
            r(sign(WORKING, other_core).bytes()),
        ),
        c(
            "a record by another key",
            "OtherWorkingKey",
            r(sign(STRANGER, receipt(3)).bytes()),
        ),
        c(
            "a changed record signature",
            "RecordSignature(Strict(Invalid))",
            r(broken(&sign(WORKING, receipt(3))).bytes()),
        ),
        c(
            "a receipt of another generation",
            "GenerationMismatch",
            r(sign(WORKING, receipt(4)).bytes()),
        ),
        c(
            "a challenge at the certificate's expiry",
            "accept",
            ch(challenge(200)),
        ),
        c(
            "a challenge past the certificate's expiry",
            "TimeBeyondCertificate",
            ch(challenge(201)),
        ),
        c(
            "a challenge naming another mailbox",
            "OtherMailbox",
            ch(elsewhere),
        ),
        c(
            "a permit",
            "accept",
            record("permit", sign(WORKING, permit(3, 150)).bytes()),
        ),
        c(
            "a permit issued past the certificate's expiry",
            "TimeBeyondCertificate",
            record("permit", sign(WORKING, permit(3, 201)).bytes()),
        ),
        c(
            "a permit of another generation",
            "GenerationMismatch",
            record("permit", sign(WORKING, permit(2, 150)).bytes()),
        ),
        c(
            "a disposition observed after the certificate's expiry",
            "accept",
            record("disposition", sign(WORKING, disposition(3)).bytes()),
        ),
        c(
            "a disposition of another generation",
            "GenerationMismatch",
            record("disposition", sign(WORKING, disposition(4)).bytes()),
        ),
    ]
}

fn authority_verdict<R: AuthorityRecord>(case: &Value) -> String {
    let t = OwnedTrust::read(&case["trust"]);
    verdict(judge_authority::<R>(
        &signed(&case["record_hex"]),
        &signed(&case["certificate_hex"]),
        &t.get(),
        &id(&case["mailbox_hex"]),
        seen(case),
    ))
}

fn delivery_verdict<R: DeliveryRecord>(case: &Value) -> String {
    let t = OwnedTrust::read(&case["trust"]);
    verdict(judge_delivery::<R>(
        &signed(&case["record_hex"]),
        &signed(&case["core_hex"]),
        &id(&case["mailbox_hex"]),
        &signed(&case["certificate_hex"]),
        &t.get(),
        seen(case),
    ))
}

fn chain_verdict(case: &Value) -> String {
    match case["record"].as_str().unwrap() {
        "receipt" => delivery_verdict::<Receipt>(case),
        "permit" => delivery_verdict::<Permit>(case),
        "disposition" => delivery_verdict::<Disposition>(case),
        "challenge" => authority_verdict::<Challenge>(case),
        k => panic!("{k}"),
    }
}

// ---- directories -----------------------------------------------------------

fn directory_at(version: u64, generation: u32, edit: impl FnOnce(&mut Directory)) -> Value {
    let (d, c) = directory(MAILBOX, READER, public(STRANGER));
    let mut d = d.record().clone();
    d.version = version;
    edit(&mut d);
    let mut c = c.record().clone();
    c.generation = generation;
    json!({
        "directory_hex": hx(sign(WORKING, d).bytes()),
        "certificate_hex": hx(sign(LONG_TERM, c).bytes()),
    })
}

fn directory_cases() -> Vec<Value> {
    let first = directory_at(5, 3, |_| {});
    let digest = signed::<Directory>(&first["directory_hex"]).digest();
    let base = with(
        &first,
        json!({
            "trust": trust_json(&[]),
            "mailbox_hex": hx(&MAILBOX),
            "now": 150,
            "held": null,
        }),
    );
    let c = |why, expected, change| case(&base, why, expected, change);
    let held = json!({ "generation": 3, "version": 5, "digest_hex": hx(&digest) });
    let after = |version, generation| {
        with(
            &directory_at(version, generation, |_| {}),
            json!({ "held": held }),
        )
    };
    let role = |r: Role| directory_at(5, 3, |d| d.entries[0].role = r);
    vec![
        c("a first directory", "accept", json!({})),
        c(
            "judged at the current time",
            "Chain(Expired)",
            json!({ "now": 200 }),
        ),
        c("a keeper entry", "RoleNotListed", role(Role::Keeper)),
        c(
            "an investigator entry",
            "RoleNotListed",
            role(Role::Investigator),
        ),
        c("a device entry", "RoleNotListed", role(Role::Device)),
        c("the held directory again", "accept", after(5, 3)),
        c("a later version", "accept", after(6, 3)),
        c("a version after a gap", "accept", after(9, 3)),
        c("a new generation's first version", "accept", after(1, 4)),
        c("an older version", "NotNewer", after(4, 3)),
        c("an older generation", "NotNewer", after(9, 2)),
        c(
            "the held version with other content",
            "Conflicting",
            with(
                &directory_at(5, 3, |d| d.entries[0].epoch = 2),
                json!({ "held": held }),
            ),
        ),
    ]
}

fn read_directory<'a>(
    d: &'a Signed<Directory>,
    c: &Signed<WorkingKeyCertificate>,
    t: &OwnedTrust,
    now: u64,
    held: Option<HeldDirectory>,
) -> Result<CurrentDirectory<'a>, mvm_contract::protocol::mailbox::v3::chain::DirectoryError> {
    let mailbox = d.record().mailbox;
    judge_directory(d, c, &t.get(), &mailbox, now, held)
}

fn directory_verdict(case: &Value) -> String {
    let t = OwnedTrust::read(&case["trust"]);
    let d: Signed<Directory> = signed(&case["directory_hex"]);
    let held = (!case["held"].is_null()).then(|| HeldDirectory {
        generation: case["held"]["generation"].as_u64().unwrap() as u32,
        version: case["held"]["version"].as_u64().unwrap(),
        digest: id(&case["held"]["digest_hex"]),
    });
    verdict(judge_directory(
        &d,
        &signed(&case["certificate_hex"]),
        &t.get(),
        &id(&case["mailbox_hex"]),
        case["now"].as_u64().unwrap(),
        held,
    ))
}

// ---- rosters and approval answers ------------------------------------------

fn stated(version: u64, digest: Id) -> Value {
    let mut s = statement();
    s.roster_version = version;
    s.roster_digest = digest;
    json!(hx(sign(LONG_TERM, s).bytes()))
}

fn held_json(version: u64, digest: Id) -> Value {
    json!({ "version": version, "digest_hex": hx(&digest), "owner_hex": hx(&public(OWNER)) })
}

fn roster_cases() -> Vec<Value> {
    let r = roster(0);
    let base = json!({
        "kind": "roster",
        "roster_hex": hx(r.bytes()),
        "owner_hex": hx(&public(OWNER)),
        "box_hex": hx(&BOX),
        "held": held_json(4, [0xEE; 32]),
        "role": "holder",
        "statement_hex": null,
        "plan": null,
        "trust": trust_json(&[]),
        "mailbox_hex": hx(&MAILBOX),
        "nonce_hex": hx(&NONCE),
        "host_hex": hx(&HOST),
    });
    let c = |why, expected, change| case(&base, why, expected, change);
    let plan = |supervisor: Id, key: Id, floor: u64| {
        json!({ "role": "authority", "plan": {
            "supervisor_hex": hx(&supervisor),
            "authority_keys_hex": [hx(&key)],
            "recovery_wait_floor": floor,
        }})
    };
    let long_term = public(LONG_TERM);
    let other = |version| held_json(version, [0xEE; 32]);
    let named = |version, digest, held: Option<u64>| json!({ "statement_hex": stated(version, digest), "held": held.map(other) });
    let mut out = vec![
        c("the next version", "accept", json!({})),
        c(
            "signed by another than the current owner",
            "OwnerSignature(KeyIdMismatch)",
            json!({ "owner_hex": hx(&public(STRANGER)) }),
        ),
        c("another box", "OtherBox", json!({ "box_hex": hx(&HOME) })),
        c("a gap", "VersionNotNext", json!({ "held": other(3) })),
        c(
            "the roster already held",
            "accept",
            json!({ "held": held_json(5, r.digest()) }),
        ),
        c(
            "the held version with other content",
            "Conflicting",
            json!({ "held": other(5) }),
        ),
        c(
            "a holder with no roster and no statement",
            "VersionNotNext",
            json!({ "held": null }),
        ),
        c(
            "a holder with no roster and a statement naming this one",
            "accept",
            named(5, r.digest(), None),
        ),
        c(
            "a gap the statement covers",
            "accept",
            named(5, r.digest(), Some(2)),
        ),
        c(
            "a statement naming another digest",
            "VersionNotNext",
            named(5, [1; 32], None),
        ),
        c(
            "a statement naming a version below the one held",
            "VersionNotNext",
            named(5, r.digest(), Some(6)),
        ),
        c(
            "what the plan fixes",
            "accept",
            plan(SUPERVISOR_ID, long_term, 1000),
        ),
        c(
            "another supervisor than the plan's",
            "OtherSupervisor",
            plan(HOME, long_term, 1000),
        ),
        c(
            "other authority keys than the plan's",
            "OtherAuthorityKeys",
            plan(SUPERVISOR_ID, public(STRANGER), 1000),
        ),
        c(
            "a recovery wait below the floor",
            "RecoveryWaitBelowFloor",
            plan(SUPERVISOR_ID, long_term, 1001),
        ),
    ];
    let second_at_version = named(5, r.digest(), Some(5));
    // The held roster was accepted under an owner since rotated away.
    let rotated = |held: Value, change: Value| {
        with(
            &json!({ "owner_hex": hx(&public(STRANGER)), "held": held }),
            change,
        )
    };
    let next_by_old_owner = {
        let mut fields = roster_fields(0);
        fields.version = 6;
        json!({ "roster_hex": hx(sign(OWNER, fields).bytes()) })
    };
    out.extend([
        c(
            "the held roster again after its owner was rotated away",
            "accept",
            rotated(held_json(5, r.digest()), json!({})),
        ),
        c(
            "the next roster from a rotated-away owner",
            "OwnerSignature(KeyIdMismatch)",
            rotated(held_json(5, r.digest()), next_by_old_owner),
        ),
    ]);
    let first = {
        let mut fields = roster_fields(0);
        fields.version = 1;
        json!(hx(sign(OWNER, fields).bytes()))
    };
    out.push(c(
        "a holder with no roster and no statement, given version 1",
        "VersionNotNext",
        json!({ "held": null, "roster_hex": first }),
    ));
    let authority = |change: Value| with(&plan(SUPERVISOR_ID, long_term, 1000), change);
    out.extend([
        c(
            "a statement naming another roster at the held version",
            "Conflicting",
            second_at_version,
        ),
        c(
            "the authority's first roster",
            "accept",
            authority(json!({ "roster_hex": first, "held": null })),
        ),
        c(
            "the authority holding none, given a later version",
            "VersionNotNext",
            authority(json!({ "held": null })),
        ),
        c(
            "the authority's held roster again",
            "accept",
            authority(json!({ "held": held_json(5, r.digest()) })),
        ),
        c(
            "the authority takes no statement across a gap",
            "VersionNotNext",
            with(
                &named(5, r.digest(), Some(2)),
                plan(SUPERVISOR_ID, long_term, 1000),
            ),
        ),
    ]);
    let good = sign(DEVICE, answer());
    let approving = roster(1 << 4);
    let answer_base = with(
        &base,
        json!({
            "kind": "approval",
            "roster_hex": hx(approving.bytes()),
            "answer_hex": hx(good.bytes()),
        }),
    );
    let a = |why, expected, change| case(&answer_base, why, expected, change);
    let mut other = answer();
    other.device = HOME;
    out.extend([
        a("a device with the approve right", "accept", json!({})),
        a(
            "a device with every other right",
            "NoApproveRight",
            json!({ "roster_hex": hx(roster(0b0_1111).bytes()) }),
        ),
        a(
            "a device the roster does not list",
            "UnknownDevice",
            json!({ "answer_hex": hx(sign(DEVICE, other).bytes()) }),
        ),
        a(
            "an answer signed by another key",
            "Signature(KeyIdMismatch)",
            json!({ "answer_hex": hx(sign(STRANGER, answer()).bytes()) }),
        ),
    ]);
    out
}

fn roster_trust<'a>(case: &Value) -> RosterTrust<'a> {
    let held = &case["held"];
    RosterTrust {
        owner: id(&case["owner_hex"]),
        box_id: id(&case["box_hex"]),
        held: (!held.is_null()).then(|| HeldRoster {
            version: held["version"].as_u64().unwrap(),
            digest: id(&held["digest_hex"]),
            owner: id(&held["owner_hex"]),
        }),
        role: RosterRole::Holder(None),
    }
}

fn roster_verdict(case: &Value) -> String {
    let r: Signed<Roster> = signed(&case["roster_hex"]);
    if case["kind"] == "approval" {
        let judged = judge_roster(&r, &roster_trust(case)).unwrap();
        let a: Signed<ApprovalAnswer> = signed(&case["answer_hex"]);
        return verdict(judge_approval_answer(&a, &judged));
    }
    let t = OwnedTrust::read(&case["trust"]);
    let statement: Option<Signed<GenerationStatement>> =
        (!case["statement_hex"].is_null()).then(|| signed(&case["statement_hex"]));
    let statement = statement.as_ref().map(|s| {
        judge_statement(
            s,
            &t.get(),
            &id(&case["host_hex"]),
            &id(&case["mailbox_hex"]),
            &id(&case["nonce_hex"]),
        )
        .unwrap()
    });
    let plan = &case["plan"];
    let keys: Vec<Id> = plan["authority_keys_hex"]
        .as_array()
        .map(|a| a.iter().map(id).collect())
        .unwrap_or_default();
    let role = match case["role"].as_str().unwrap() {
        "authority" => RosterRole::Authority(RosterPlan {
            supervisor: id(&plan["supervisor_hex"]),
            authority_keys: &keys,
            recovery_wait_floor: plan["recovery_wait_floor"].as_u64().unwrap(),
        }),
        "holder" => RosterRole::Holder(statement.as_ref()),
        k => panic!("{k}"),
    };
    let trust = RosterTrust {
        role,
        ..roster_trust(case)
    };
    verdict(judge_roster(&r, &trust))
}

// ---- envelope and added-lock acceptance ------------------------------------

fn pair_json(p: &Pair) -> Value {
    json!({ "directory_hex": hx(p.0.bytes()), "certificate_hex": hx(p.1.bytes()) })
}

fn envelope_hex(e: &Envelope) -> Value {
    json!({ "envelope_hex": hx(&encode_unsigned(e).unwrap()) })
}

fn acceptance_cases() -> Vec<Value> {
    let senders = directory(HOME, SENDER_ID, public(SENDER));
    let readers = directory(MAILBOX, READER, public(STRANGER));
    let good = envelope();
    let from_directory = |p: &Pair| {
        with(
            &json!({ "from": "directory", "home_hex": hx(&HOME), "supervisor_hex": null }),
            pair_json(p),
        )
    };
    let base = with(
        &envelope_hex(&good),
        json!({
            "kind": "submission",
            "sender": from_directory(&senders),
            "readers": pair_json(&readers),
            "roster_hex": null,
            "keeper_key_hex": hx(&public(KEEPER)),
            "permit_callers": [],
            "no_standby_at_acceptance": false,
            "plan_keys": [],
            "required_readers": slots().iter().map(slot_json).collect::<Vec<_>>(),
            "admission": "pass",
        }),
    );
    let c = |why, expected, change| case(&base, why, expected, change);
    let digest = good.core.digest();
    let locked = |locks: Vec<Signed<ReaderLock>>| {
        let mut e = good.clone();
        e.locks = locks;
        envelope_hex(&e)
    };
    let one = |seed: u8, edit: fn(&mut ReaderLock)| {
        let mut l = lock(digest, LockSigner::Sender);
        edit(&mut l);
        locked(vec![sign(seed, l)])
    };
    let mut tampered = good.clone();
    tampered.ciphertext[0] ^= 1;
    let mut short = good.clone();
    short.ciphertext.pop();
    let mut forged = good.clone();
    forged.core = broken(&forged.core);

    let mut retiring_pair = readers.clone();
    let mut d = retiring_pair.0.record().clone();
    d.entries[0].key_state = KeyState::Retiring;
    retiring_pair.0 = sign(WORKING, d);

    let supervision = envelope_signed(WORKING, Class::Supervision);
    let supervisor = |principal: Id| {
        json!({ "sender": {
            "from": "supervisor",
            "principal_hex": hx(&principal),
            "certificate_hex": hx(certificate().bytes()),
        }})
    };

    let device = device_envelope(Class::SandboxCommand, Kind::Cast);
    let device_from = |rights: u16| {
        with(
            &envelope_hex(&device),
            json!({ "sender": { "from": "roster", "roster_hex": hx(roster(rights).bytes()) } }),
        )
    };

    let mut out = vec![
        c("a sound envelope", "accept", json!({})),
        c(
            "a keeper's lock",
            "accept",
            locked(vec![sign(KEEPER, lock(digest, LockSigner::Keeper))]),
        ),
        c(
            "a changed core signature",
            "Sender(Signature(Strict(Invalid)))",
            envelope_hex(&forged),
        ),
        c(
            "a core signed by a key the sender does not hold",
            "Sender(UnknownKey)",
            envelope_hex(&envelope_signed(STRANGER, Class::Application)),
        ),
        c(
            "a core under the sender's retiring key",
            "Sender(RetiringKey)",
            json!({ "sender": from_directory(&rotated_senders()) }),
        ),
        c(
            "the caller's checks refuse before any lock is judged",
            "Admission(\"refused\")",
            with(
                &locked(vec![broken(&good.locks[0])]),
                json!({ "admission": "refuse" }),
            ),
        ),
        c(
            "a reader directory of another mailbox",
            "OtherDirectory",
            json!({ "readers": pair_json(&directory(HOME, READER, public(STRANGER))) }),
        ),
        c(
            "a sender directory of another mailbox than its home",
            "Sender(OtherHome)",
            json!({ "sender": from_directory(&directory(MAILBOX, SENDER_ID, public(SENDER))) }),
        ),
        c(
            "the supervisor's core against a directory",
            "Sender(SupervisorKeyOnly)",
            json!({ "sender": with(
                &from_directory(&senders),
                json!({ "supervisor_hex": hx(&SENDER_ID) }),
            ) }),
        ),
        c(
            "a ciphertext one byte short",
            "Envelope(CiphertextLength)",
            envelope_hex(&short),
        ),
        c(
            "a changed lock signature",
            "LockSender(Signature(Strict(Invalid)))",
            locked(vec![broken(&good.locks[0])]),
        ),
        c(
            "a lock by a key the sender does not hold",
            "LockSender(UnknownKey)",
            one(STRANGER, |_| {}),
        ),
        c(
            "a keeper lock not signed by the keeper",
            "LockKeeper(Some(KeyIdMismatch))",
            locked(vec![sign(SENDER, lock(digest, LockSigner::Keeper))]),
        ),
        c(
            "a keeper lock with no keeper",
            "LockKeeper(None)",
            with(
                &locked(vec![sign(KEEPER, lock(digest, LockSigner::Keeper))]),
                json!({ "keeper_key_hex": null }),
            ),
        ),
        c(
            "a lock for another core",
            "Envelope(LockForOtherCore)",
            one(SENDER, |l| l.core_digest = [0; 32]),
        ),
        c(
            "a lock for an unlisted principal",
            "Envelope(LockForUnlistedReader)",
            one(SENDER, |l| l.principal = [0; 32]),
        ),
        c(
            "a lock for an unlisted role",
            "Envelope(LockForUnlistedRole)",
            one(SENDER, |l| l.role = Role::Standby),
        ),
        c(
            "a lock for a key the directory does not give the reader",
            "LockKey(UnlistedKey)",
            one(SENDER, |l| l.key_id = [0; 32]),
        ),
        c(
            "a lock for the reader's retiring key",
            "LockKey(RetiringKey)",
            json!({ "readers": pair_json(&retiring_pair) }),
        ),
        c(
            "a required reader without a lock",
            "Envelope(MissingReaderLock)",
            locked(vec![]),
        ),
        c(
            "readers other than the destination derives",
            "ReaderSet",
            json!({ "required_readers": [] }),
        ),
        c(
            "a changed ciphertext",
            "Envelope(CommitmentMismatch)",
            envelope_hex(&tampered),
        ),
        c(
            "a supervisor's supervision message",
            "accept",
            with(&envelope_hex(&supervision), supervisor(SENDER_ID)),
        ),
        c(
            "the exception for another principal",
            "Sender(NotSupervision)",
            with(&envelope_hex(&supervision), supervisor(READER)),
        ),
        c(
            "the exception for an application message",
            "Sender(NotSupervision)",
            with(
                &envelope_hex(&envelope_signed(WORKING, Class::Application)),
                supervisor(SENDER_ID),
            ),
        ),
        c(
            "a supervision message without the exception",
            "Sender(UnknownKey)",
            envelope_hex(&supervision),
        ),
        c("a device with the send right", "accept", device_from(1)),
        c(
            "a device without the send right",
            "Sender(NoRight)",
            device_from(0b1_1110),
        ),
    ];

    // The usual envelope with its core and its one lock edited.
    let shaped = |edit_core: &dyn Fn(&mut Core), edit_lock: &dyn Fn(&mut ReaderLock)| {
        let mut c = good.core.record().clone();
        edit_core(&mut c);
        let mut e = good.clone();
        e.core = sign(SENDER, c);
        let mut l = lock(e.core.digest(), LockSigner::Sender);
        edit_lock(&mut l);
        e.locks = vec![sign(SENDER, l)];
        let required: Vec<Value> = e.core.record().readers.iter().map(slot_json).collect();
        with(&envelope_hex(&e), json!({ "required_readers": required }))
    };
    let reader_of = |role: Role| ReaderSlot {
        principal: DEVICE_ID,
        role,
    };
    let to = |role: Role, key: Id| {
        shaped(&|c| c.readers = vec![reader_of(role)], &|l| {
            l.principal = DEVICE_ID;
            l.role = role;
            l.key_id = key;
            if matches!(role, Role::Keeper | Role::Investigator) {
                l.boot = None;
            }
        })
    };
    let planned = |role: Role, key: Id| {
        json!({ "plan_keys": [with(
            &slot_json(&reader_of(role)),
            json!({ "key_id_hex": hx(&key) }),
        )] })
    };
    let device_key = key_id(&DEVICE_AGREEMENT_KEY);
    let listed = json!({ "roster_hex": hx(roster(0).bytes()) });
    out.extend([
        c(
            "a keeper reader with the plan's key",
            "accept",
            with(&to(Role::Keeper, [50; 32]), planned(Role::Keeper, [50; 32])),
        ),
        c(
            "an investigator reader with another key than the plan's",
            "LockKey(UnlistedKey)",
            with(
                &to(Role::Investigator, [50; 32]),
                planned(Role::Investigator, [51; 32]),
            ),
        ),
        c(
            "a device reader with the roster's key",
            "accept",
            with(&to(Role::Device, device_key), listed.clone()),
        ),
        c(
            "a device reader with another key than the roster's",
            "LockKey(UnlistedKey)",
            with(&to(Role::Device, [50; 32]), listed),
        ),
        c(
            "a device reader with no roster",
            "LockKey(UnlistedKey)",
            to(Role::Device, device_key),
        ),
    ]);
    // The device's key listed in a directory under another role still is not
    // the roster's word.
    let mut listing = directory(MAILBOX, DEVICE_ID, public(STRANGER));
    let mut d = listing.0.record().clone();
    d.entries[0].key_agreement_key = DEVICE_AGREEMENT_KEY;
    listing.0 = sign(WORKING, d);
    out.push(c(
        "a device reader with no roster whose key a directory lists",
        "LockKey(UnlistedKey)",
        with(
            &to(Role::Device, device_key),
            json!({ "readers": pair_json(&listing) }),
        ),
    ));
    // A standby lock for the active reader, beside the active one.
    let with_standby = {
        let mut standby = lock(digest, LockSigner::Sender);
        standby.role = Role::Standby;
        locked(vec![good.locks[0].clone(), sign(SENDER, standby)])
    };
    let reply = {
        let mut c = good.core.record().clone();
        c.kind = Kind::Reply;
        c.in_reply_to = Some([40; 32]);
        let mut e = good.clone();
        e.core = sign(SENDER, c);
        e.locks = vec![sign(SENDER, lock(e.core.digest(), LockSigner::Sender))];
        envelope_hex(&e)
    };
    let callers = |slots: &[ReaderSlot]| json!({ "permit_callers": slots.iter().map(slot_json).collect::<Vec<_>>() });
    let reader = slots()[0];
    let another = reader_of(Role::Device);
    let part = |number: u16, locks: bool| {
        let mut c = good.core.record().clone();
        c.class = Class::ResultPart;
        c.result_part = Some(ResultPart {
            result: [60; 32],
            number,
            count: 3,
            total_bytes: 4096,
            first: Some([61; 32]),
        });
        let mut e = good.clone();
        e.core = sign(SENDER, c);
        e.locks = if locks {
            vec![sign(SENDER, lock(e.core.digest(), LockSigner::Sender))]
        } else {
            vec![]
        };
        envelope_hex(&e)
    };
    let of_other = |edit: fn(&mut Core)| shaped(&|c| edit(c), &|_| {});
    out.extend([
        c(
            "a core of another tenant",
            "Sender(OtherTenant)",
            of_other(|c| c.tenant = HOME),
        ),
        c(
            "a core of another authorization domain",
            "Sender(OtherDomain)",
            of_other(|c| c.domain = HOME),
        ),
        c(
            "a lock naming another boot than the directory entry's",
            "LockKey(OtherBoot)",
            one(SENDER, |l| l.boot = Some([99; 32])),
        ),
        c(
            "a standby lock when none was enrolled at acceptance",
            "accept",
            with(&with_standby, json!({ "no_standby_at_acceptance": true })),
        ),
        c(
            "a standby lock when one was enrolled",
            "Envelope(LockForUnlistedRole)",
            with_standby,
        ),
        c(
            "a reply listing the permit's caller readers",
            "accept",
            with(
                &reply,
                with(&callers(&[reader]), json!({ "required_readers": [] })),
            ),
        ),
        c(
            "a reply omitting a caller the permit named",
            "ReaderSet",
            with(&reply, callers(&[reader, another])),
        ),
        c(
            "a reply to a reader no permit named",
            "ReaderSet",
            with(&reply, callers(&[another])),
        ),
        c(
            "a later result part without locks",
            "accept",
            part(1, false),
        ),
        c(
            "a later result part with a lock",
            "Envelope(LocksOnAPart)",
            part(1, true),
        ),
    ]);

    let rotated = rotated_senders();
    let added = with(
        &base,
        json!({
            "kind": "added-lock",
            "envelope_hex": null,
            "required_readers": null,
            "admission": null,
            "core_hex": hx(good.core.bytes()),
            "lock_hex": hx(good.locks[0].bytes()),
            "retiring_signer_allowed": false,
        }),
    );
    let a = |why, expected, change| case(&added, why, expected, change);
    let mut other_core = lock([0; 32], LockSigner::Sender);
    other_core.signer = LockSigner::Sender;
    let part_core = {
        let e: Envelope = decode_unsigned(&bytes(&part(1, false)["envelope_hex"])).unwrap();
        e.core
    };
    let zero_core = {
        let mut c = good.core.record().clone();
        c.result_part = Some(ResultPart {
            result: [60; 32],
            number: 0,
            count: 3,
            total_bytes: 4096,
            first: None,
        });
        sign(SENDER, c)
    };
    out.extend([
        a("an added lock", "accept", json!({})),
        a(
            "an added lock on part 0 of a result",
            "accept",
            json!({
                "core_hex": hx(zero_core.bytes()),
                "lock_hex": hx(sign(SENDER, lock(zero_core.digest(), LockSigner::Sender)).bytes()),
            }),
        ),
        a(
            "an added lock on a result part",
            "Envelope(LocksOnAPart)",
            json!({
                "core_hex": hx(part_core.bytes()),
                "lock_hex": hx(sign(SENDER, lock(part_core.digest(), LockSigner::Sender)).bytes()),
            }),
        ),
        a(
            "an added lock under a retiring key, by default",
            "LockSender(RetiringKey)",
            json!({ "sender": from_directory(&rotated) }),
        ),
        a(
            "an added lock under a retiring key for an earlier message",
            "accept",
            json!({ "sender": from_directory(&rotated), "retiring_signer_allowed": true }),
        ),
        a(
            "an added lock for another core",
            "Envelope(LockForOtherCore)",
            json!({ "lock_hex": hx(sign(SENDER, other_core).bytes()) }),
        ),
    ]);
    out
}

fn acceptance_verdict(case: &Value) -> String {
    // Every directory and certificate here is in force under this.
    let t = OwnedTrust::read(&trust_json(&[]));
    let pair = |v: &Value| -> Pair { (signed(&v["directory_hex"]), signed(&v["certificate_hex"])) };
    let sender = &case["sender"];
    let from = sender["from"].as_str().unwrap();
    let sender_pair = (from == "directory").then(|| pair(sender));
    let sender_directory = sender_pair
        .as_ref()
        .map(|p| read_directory(&p.0, &p.1, &t, 150, None).unwrap());
    let sender_roster: Option<Signed<Roster>> =
        (from == "roster").then(|| signed(&sender["roster_hex"]));
    let judged_roster = |r: &'_ Signed<Roster>| -> RosterTrust<'static> {
        RosterTrust {
            owner: public(OWNER),
            box_id: r.record().box_id,
            held: Some(other_roster(r.record().version - 1)),
            role: RosterRole::Holder(None),
        }
    };
    let sender_roster: Option<JudgedRoster<'_>> = sender_roster
        .as_ref()
        .map(|r| judge_roster(r, &judged_roster(r)).unwrap());
    let supervisor_cert: Option<Signed<WorkingKeyCertificate>> =
        (from == "supervisor").then(|| signed(&sender["certificate_hex"]));
    let supervisor_cert: Option<Certificate<'_>> = supervisor_cert.as_ref().map(|c| {
        let now = Seen {
            now: 150,
            first_seen: None,
        };
        judge_certificate(c, &t.get(), &c.record().mailbox, now).unwrap()
    });
    let keys = match from {
        "directory" => SenderKeys::Enrolled {
            directory: sender_directory.as_ref().unwrap(),
            home: id(&sender["home_hex"]),
            supervisor: (!sender["supervisor_hex"].is_null())
                .then(|| id(&sender["supervisor_hex"])),
        },
        "roster" => SenderKeys::Device(sender_roster.as_ref().unwrap()),
        "supervisor" => SenderKeys::Supervisor {
            principal: id(&sender["principal_hex"]),
            certificate: supervisor_cert.unwrap(),
        },
        k => panic!("{k}"),
    };
    let readers_pair = pair(&case["readers"]);
    let readers = read_directory(&readers_pair.0, &readers_pair.1, &t, 150, None).unwrap();
    let list = |v: &Value| v.as_array().unwrap().iter().map(slot).collect::<Vec<_>>();
    let callers = list(&case["permit_callers"]);
    let plan_keys: Vec<(ReaderSlot, Id)> = case["plan_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (slot(v), id(&v["key_id_hex"])))
        .collect();
    let keeper = (!case["keeper_key_hex"].is_null()).then(|| id(&case["keeper_key_hex"]));
    let roster: Option<Signed<Roster>> =
        (!case["roster_hex"].is_null()).then(|| signed(&case["roster_hex"]));
    let roster: Option<JudgedRoster<'_>> = roster
        .as_ref()
        .map(|r| judge_roster(r, &judged_roster(r)).unwrap());
    let rules = LockRules {
        sender: keys,
        keeper_key: keeper.as_ref(),
        permit_callers: &callers,
        no_standby_at_acceptance: case["no_standby_at_acceptance"].as_bool().unwrap(),
        readers: &readers,
        roster: roster.as_ref(),
        plan_keys: &plan_keys,
    };
    if case["kind"] == "added-lock" {
        let retiring = if case["retiring_signer_allowed"].as_bool().unwrap() {
            RetiringSigner::IssuedBeforeRotation
        } else {
            RetiringSigner::Refuse
        };
        return verdict(accept_added_lock(
            &signed::<ReaderLock>(&case["lock_hex"]),
            &signed::<Core>(&case["core_hex"]),
            &rules,
            retiring,
        ));
    }
    let envelope: Envelope = decode_unsigned(&bytes(&case["envelope_hex"])).unwrap();
    verdict(accept_envelope(
        &envelope,
        &rules,
        &list(&case["required_readers"]),
        |_| match case["admission"].as_str().unwrap() {
            "pass" => Ok(()),
            _ => Err("refused"),
        },
    ))
}

// ---- the files -------------------------------------------------------------

type Set = (&'static str, fn() -> Vec<Value>, fn(&Value) -> String);

const SETS: [Set; 6] = [
    ("verify-signature", signature_cases, signature_verdict),
    ("verify-certificate", certificate_cases, certificate_verdict),
    ("verify-chain", chain_cases, chain_verdict),
    ("verify-directory", directory_cases, directory_verdict),
    ("verify-roster", roster_cases, roster_verdict),
    ("verify-acceptance", acceptance_cases, acceptance_verdict),
];

#[test]
fn every_case_gets_the_verdict_it_was_written_for_and_the_files_are_current() {
    let regen = std::env::var_os("MVM_V3_REGEN").is_some();
    let mut wrong = Vec::new();
    for (name, cases, evaluate) in SETS {
        let cases = cases();
        let mut whys = BTreeSet::new();
        for case in &cases {
            assert!(whys.insert(case["why"].as_str().unwrap()), "{name}: twice");
            let got = evaluate(case);
            if got != case["verdict"].as_str().unwrap() {
                wrong.push(format!("{name}: {}: {got}", case["why"]));
            }
        }
        let text =
            serde_json::to_string_pretty(&json!({ "name": name, "cases": cases })).unwrap() + "\n";
        let path = dir().join(format!("{name}.json"));
        if regen {
            std::fs::write(&path, &text).unwrap();
        } else {
            assert!(
                std::fs::read_to_string(&path).unwrap_or_default() == text,
                "{name} is stale; regenerate with MVM_V3_REGEN=1"
            );
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
