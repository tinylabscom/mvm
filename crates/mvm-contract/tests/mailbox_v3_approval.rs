//! V3 mailbox: the typed approval request and its digests.

use mvm_contract::protocol::mailbox::v3::approval::{TypedRequest, operation_id, valid_target};
use mvm_contract::protocol::mailbox::v3::wire::WireError;
use sha2::{Digest, Sha256};

fn request(target: &[u8]) -> TypedRequest {
    TypedRequest {
        action_code: 0x0102,
        target: target.to_vec(),
        operation_id: [7; 32],
    }
}

#[test]
fn the_bytes_are_code_target_length_target_operation_id() {
    let r = request(b"host.example/path");
    let b = r.to_bytes().unwrap();
    assert_eq!(&b[..2], &[0x01, 0x02]);
    assert_eq!(&b[2..4], &(17u16).to_be_bytes());
    assert_eq!(&b[4..21], b"host.example/path");
    assert_eq!(&b[21..], &[7; 32]);
    assert_eq!(TypedRequest::from_bytes(&b).unwrap(), r);
}

#[test]
fn the_digest_is_sha256_of_the_domain_and_the_bytes() {
    let r = request(b"x");
    let mut h = Sha256::new();
    h.update(b"mvm.approval.request");
    h.update(r.to_bytes().unwrap());
    let want: [u8; 32] = h.finalize().into();
    assert_eq!(r.digest().unwrap(), want);
}

#[test]
fn targets_are_printable_ascii_without_quote_or_backslash_and_at_most_256_bytes() {
    assert!(!valid_target(b""), "a target is at least one byte");
    assert!(valid_target(&[b'a'; 256]));
    assert!(!valid_target(&[b'a'; 257]));
    for bad in [b'"', b'\\', 0x1f, 0x7f, 0x80] {
        assert!(!valid_target(&[b'a', bad]), "{bad}");
        assert_eq!(
            request(&[b'a', bad]).to_bytes().err(),
            Some(WireError::UnknownValue)
        );
    }
    assert_eq!(
        request(&[b'a'; 257]).to_bytes().err(),
        Some(WireError::TooLong)
    );
    assert!(valid_target(b" ~"));
}

#[test]
fn an_empty_target_and_action_code_zero_are_refused() {
    assert_eq!(request(b"").to_bytes().err(), Some(WireError::UnknownValue));
    let zero = TypedRequest {
        action_code: 0,
        ..request(b"a")
    };
    assert_eq!(zero.to_bytes().err(), Some(WireError::UnknownValue));
    let mut good = request(b"a").to_bytes().unwrap();
    good[..2].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        TypedRequest::from_bytes(&good).err(),
        Some(WireError::UnknownValue)
    );
    let mut empty = vec![0x01, 0x02, 0, 0];
    empty.extend_from_slice(&[7; 32]);
    assert_eq!(
        TypedRequest::from_bytes(&empty).err(),
        Some(WireError::UnknownValue)
    );
}

#[test]
fn from_bytes_is_strict() {
    let good = request(b"abc").to_bytes().unwrap();
    assert_eq!(
        TypedRequest::from_bytes(&good[..good.len() - 1]).err(),
        Some(WireError::Truncated)
    );
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        TypedRequest::from_bytes(&trailing).err(),
        Some(WireError::TrailingBytes)
    );
    let mut quote = good.clone();
    quote[4] = b'"';
    assert_eq!(
        TypedRequest::from_bytes(&quote).err(),
        Some(WireError::UnknownValue)
    );
    let mut long = good;
    long[2..4].copy_from_slice(&257u16.to_be_bytes());
    assert_eq!(
        TypedRequest::from_bytes(&long).err(),
        Some(WireError::TooLong)
    );
}

#[test]
fn the_operation_id_binds_the_box_and_the_identifier() {
    let a = operation_id(&[1; 32], &[2; 32]);
    let mut h = Sha256::new();
    h.update(b"mvm.approval.operation");
    h.update([1u8; 32]);
    h.update([2u8; 32]);
    let want: [u8; 32] = h.finalize().into();
    assert_eq!(a, want);
    assert_ne!(a, operation_id(&[3; 32], &[2; 32]));
    assert_ne!(a, operation_id(&[1; 32], &[3; 32]));
}
