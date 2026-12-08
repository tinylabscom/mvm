//! V3 mailbox: strict Ed25519 verification, one test per refusal reason.

use ed25519_dalek::{Signer, SigningKey};
use mvm_contract::crypto::{StrictRefusal, ed25519_verify_strict as verify_strict};
use mvm_contract::protocol::mailbox::v3::core::Core;
use mvm_contract::protocol::mailbox::v3::delivery::{
    AckOutcome, Acknowledgement, Disposition, Permit, ReasonCode, Receipt, ReceiveRequest,
};
use mvm_contract::protocol::mailbox::v3::envelope::ReaderLock;
use mvm_contract::protocol::mailbox::v3::frame::{Record, Signed, key_id, transcript};
use mvm_contract::protocol::mailbox::v3::policy::{Capability, RevocationSnapshot};
use mvm_contract::protocol::mailbox::v3::sandbox::{
    ApprovalAnswer, OwnerRecovery, RecoveryCancellation, RecoveryEffective, Roster,
};
use mvm_contract::protocol::mailbox::v3::trust::{
    Challenge, Directory, Enrollment, GenerationStatement, RotationRequest, WorkingKeyCertificate,
};
use mvm_contract::protocol::mailbox::v3::verify::{SignatureError, judge};

/// The group order, little-endian.
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
const IDENTITY: [u8; 32] = {
    let mut b = [0; 32];
    b[0] = 1;
    b
};
/// y = 3 written as p + 3: on the curve, not canonical, not small order.
const NON_CANONICAL: [u8; 32] = {
    let mut b = [0xff; 32];
    b[0] = 0xf0;
    b[31] = 0x7f;
    b
};
/// y = 2 is not on the curve.
const OFF_CURVE: [u8; 32] = {
    let mut b = [0; 32];
    b[0] = 2;
    b
};
/// A point of order eight, canonically encoded.
const ORDER_EIGHT: [u8; 32] = [
    0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
    0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
];
/// A point of order two.
const ORDER_TWO: [u8; 32] = {
    let mut b = [0xff; 32];
    b[0] = 0xec;
    b[31] = 0x7f;
    b
};

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn sign(msg: &[u8]) -> ([u8; 32], [u8; 64]) {
    let k = key();
    (k.verifying_key().to_bytes(), k.sign(msg).to_bytes())
}

fn with_r(sig: &[u8; 64], r: [u8; 32]) -> [u8; 64] {
    let mut s = *sig;
    s[..32].copy_from_slice(&r);
    s
}

/// `a + b` over 256 bits, little-endian.
fn add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
    out
}

#[test]
fn a_valid_signature_verifies() {
    let (pk, sig) = sign(b"message");
    assert_eq!(verify_strict(&pk, b"message", &sig), Ok(()));
}

#[test]
fn a_changed_message_is_invalid() {
    let (pk, sig) = sign(b"message");
    assert_eq!(
        verify_strict(&pk, b"messagE", &sig),
        Err(StrictRefusal::Invalid)
    );
}

#[test]
fn another_key_is_invalid() {
    let (_, sig) = sign(b"message");
    let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
    assert_eq!(
        verify_strict(&other, b"message", &sig),
        Err(StrictRefusal::Invalid)
    );
}

#[test]
fn a_flipped_bit_in_either_half_is_invalid() {
    let (pk, sig) = sign(b"message");
    for byte in [0usize, 31, 32, 40] {
        let mut s = sig;
        s[byte] ^= 1;
        let r = verify_strict(&pk, b"message", &s);
        assert!(r.is_err(), "byte {byte}");
    }
}

#[test]
fn a_key_that_is_not_on_the_curve_is_refused() {
    let (_, sig) = sign(b"m");
    assert_eq!(
        verify_strict(&OFF_CURVE, b"m", &sig),
        Err(StrictRefusal::KeyNotOnCurve)
    );
}

#[test]
fn a_non_canonical_key_encoding_is_refused() {
    let (_, sig) = sign(b"m");
    assert_eq!(
        verify_strict(&NON_CANONICAL, b"m", &sig),
        Err(StrictRefusal::NonCanonicalKey)
    );
}

#[test]
fn a_small_order_key_is_refused() {
    let (_, sig) = sign(b"m");
    for a in [IDENTITY, ORDER_TWO, ORDER_EIGHT, [0; 32]] {
        assert_eq!(
            verify_strict(&a, b"m", &sig),
            Err(StrictRefusal::SmallOrderKey),
            "{a:?}"
        );
    }
}

#[test]
fn an_r_that_is_not_on_the_curve_is_refused() {
    let (pk, sig) = sign(b"m");
    assert_eq!(
        verify_strict(&pk, b"m", &with_r(&sig, OFF_CURVE)),
        Err(StrictRefusal::RNotOnCurve)
    );
}

#[test]
fn a_non_canonical_r_encoding_is_refused() {
    let (pk, sig) = sign(b"m");
    assert_eq!(
        verify_strict(&pk, b"m", &with_r(&sig, NON_CANONICAL)),
        Err(StrictRefusal::NonCanonicalR)
    );
}

#[test]
fn a_small_order_r_is_refused() {
    let (pk, sig) = sign(b"m");
    for r in [IDENTITY, ORDER_TWO, ORDER_EIGHT] {
        assert_eq!(
            verify_strict(&pk, b"m", &with_r(&sig, r)),
            Err(StrictRefusal::SmallOrderR),
            "{r:?}"
        );
    }
}

#[test]
fn an_s_at_or_above_the_group_order_is_refused() {
    let (pk, sig) = sign(b"m");
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..]);
    // s + L verifies as the same signature under the lax rule.
    let mut lifted = sig;
    lifted[32..].copy_from_slice(&add(&s, &L));
    assert_eq!(
        verify_strict(&pk, b"m", &lifted),
        Err(StrictRefusal::NonCanonicalS)
    );
    let mut at_l = sig;
    at_l[32..].copy_from_slice(&L);
    assert_eq!(
        verify_strict(&pk, b"m", &at_l),
        Err(StrictRefusal::NonCanonicalS)
    );
    let mut high = sig;
    high[32..].copy_from_slice(&[0xff; 32]);
    assert_eq!(
        verify_strict(&pk, b"m", &high),
        Err(StrictRefusal::NonCanonicalS)
    );
}

fn verdict(pk: &[u8; 32], s: &Signed<Acknowledgement>) -> Result<(), SignatureError> {
    judge(s, pk).map(|v| assert_eq!(v.bytes(), s.bytes()))
}

fn ack() -> Acknowledgement {
    Acknowledgement {
        permit_digest: [1; 32],
        outcome: AckOutcome::Processed,
        reason: ReasonCode::None,
    }
}

fn signed_ack() -> (Signed<Acknowledgement>, [u8; 32]) {
    let k = key();
    let pk = k.verifying_key().to_bytes();
    let id = key_id(&pk);
    let sig = k.sign(&transcript(&ack(), &id).unwrap()).to_bytes();
    (Signed::assemble(ack(), id, sig).unwrap(), pk)
}

#[test]
fn a_signed_record_verifies_under_its_key() {
    let (s, pk) = signed_ack();
    assert_eq!(verdict(&pk, &s), Ok(()));
}

#[test]
fn a_key_whose_hash_is_not_the_signer_identifier_is_refused() {
    let (s, _) = signed_ack();
    let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
    assert_eq!(verdict(&other, &s), Err(SignatureError::KeyIdMismatch));
}

#[test]
fn a_signature_over_another_record_name_is_invalid() {
    // Sign the same bytes under a different record name.
    let k = key();
    let pk = k.verifying_key().to_bytes();
    let id = key_id(&pk);
    let mut msg = transcript(&ack(), &id).unwrap();
    let name = b"mvm.mailbox.v3.acknowledgement\0";
    assert!(msg.starts_with(name));
    msg.splice(
        ..name.len(),
        b"mvm.mailbox.v3.disposition\0".iter().copied(),
    );
    let s = Signed::assemble(ack(), id, k.sign(&msg).to_bytes()).unwrap();
    assert_eq!(
        verdict(&pk, &s),
        Err(SignatureError::Strict(StrictRefusal::Invalid))
    );
}

#[test]
fn a_signature_without_the_label_is_invalid() {
    let k = key();
    let pk = k.verifying_key().to_bytes();
    let id = key_id(&pk);
    let msg = transcript(&ack(), &id).unwrap();
    let bare = &msg[b"mvm.mailbox.v3.".len()..];
    let s = Signed::assemble(ack(), id, k.sign(bare).to_bytes()).unwrap();
    assert_eq!(
        verdict(&pk, &s),
        Err(SignatureError::Strict(StrictRefusal::Invalid))
    );
}

#[test]
fn a_flipped_bit_anywhere_in_the_record_is_invalid() {
    let (s, pk) = signed_ack();
    let n = s.bytes().len() - 98;
    for i in 0..n {
        let mut b = s.bytes().to_vec();
        b[i] ^= 1;
        let Ok(t) = Signed::<Acknowledgement>::decode(&b) else {
            continue;
        };
        assert_eq!(
            verdict(&pk, &t),
            Err(SignatureError::Strict(StrictRefusal::Invalid)),
            "byte {i}"
        );
    }
}

fn unhex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Every valid fixture of one record type verifies under its own key and no
/// other.
fn judged<R: Record>(json: &str) {
    let doc: serde_json::Value = serde_json::from_str(json).unwrap();
    // A seed no fixture signs with.
    let other = SigningKey::from_bytes(&[200; 32])
        .verifying_key()
        .to_bytes();
    let cases = doc["valid"].as_array().unwrap();
    assert!(!cases.is_empty(), "{}", R::NAME);
    for case in cases {
        let signed = Signed::<R>::decode(&unhex(&case["bytes_hex"])).unwrap();
        let key: [u8; 32] = unhex(&case["public_key_hex"]).try_into().unwrap();
        assert!(judge(&signed, &key).is_ok(), "{}", R::NAME);
        assert_eq!(
            judge(&signed, &other).map(|_| ()),
            Err(SignatureError::KeyIdMismatch),
            "{}",
            R::NAME
        );
    }
}

#[test]
fn each_of_the_twenty_signed_records_verifies_under_its_key_only() {
    macro_rules! each {
        ($($record:ident: $file:literal),+ $(,)?) => {
            $(judged::<$record>(include_str!(concat!("fixtures/mailbox_v3/", $file, ".json")));)+
        };
    }
    each!(
        Acknowledgement: "acknowledgement",
        ApprovalAnswer: "approval-answer",
        Capability: "capability",
        Challenge: "challenge",
        Core: "core",
        Directory: "directory",
        Disposition: "disposition",
        Enrollment: "enrollment",
        GenerationStatement: "generation-statement",
        OwnerRecovery: "owner-recovery",
        Permit: "permit",
        ReaderLock: "reader-lock",
        Receipt: "receipt",
        ReceiveRequest: "receive-request",
        RecoveryCancellation: "recovery-cancellation",
        RecoveryEffective: "recovery-effective",
        RevocationSnapshot: "revocation-snapshot",
        Roster: "roster",
        RotationRequest: "rotation-request",
        WorkingKeyCertificate: "working-key-certificate",
    );
}

#[test]
fn every_strictness_vector_is_refused_for_its_own_rule() {
    let doc: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/mailbox_v3/signature-strictness.json"
    ))
    .unwrap();
    let got: Vec<_> = doc["invalid"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| {
            let signed = Signed::<Core>::decode(&unhex(&case["bytes_hex"])).unwrap();
            let key: [u8; 32] = unhex(&case["public_key_hex"]).try_into().unwrap();
            judge(&signed, &key).map(|_| ()).unwrap_err()
        })
        .collect();
    assert_eq!(
        got,
        [
            StrictRefusal::NonCanonicalS,
            StrictRefusal::SmallOrderR,
            StrictRefusal::SmallOrderKey,
        ]
        .map(SignatureError::Strict)
    );
}

/// Why the explicit checks exist: the library's own key parsing takes a
/// non-canonical encoding, and its strict mode reports every refusal as one
/// opaque error, so neither the reason nor that rule comes from it.
#[test]
fn the_library_alone_accepts_a_non_canonical_key_encoding() {
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&NON_CANONICAL).is_ok());
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&OFF_CURVE).is_err());
}
