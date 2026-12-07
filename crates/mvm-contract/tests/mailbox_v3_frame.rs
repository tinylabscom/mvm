//! V3 mailbox: common prefix, signature trailer, digest and signing transcript.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use mvm_contract::protocol::mailbox::v3::frame::{
    Record, RecordType, Signed, decode_unsigned, digest, encode_unsigned, key_id, transcript,
};
use mvm_contract::protocol::mailbox::v3::wire::{Reader, WireError, Writer};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Pair {
    a: u8,
    b: [u8; 4],
}

impl Record for Pair {
    const TYPE: RecordType = RecordType::Core;
    const NAME: &'static str = "test-pair";
    const MAX_BYTES: usize = 200;
    fn write(&self, w: &mut Writer) -> Result<(), WireError> {
        w.u8(self.a);
        w.bytes(&self.b);
        Ok(())
    }
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            a: r.u8()?,
            b: r.array()?,
        })
    }
}

fn pair() -> Pair {
    Pair {
        a: 7,
        b: [1, 2, 3, 4],
    }
}

// Test key only.
fn key() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

fn signed(sk: &SigningKey) -> Signed<Pair> {
    let id = key_id(sk.verifying_key().as_bytes());
    let sig = sk.sign(&transcript(&pair(), &id).unwrap());
    Signed::assemble(pair(), id, sig.to_bytes()).unwrap()
}

#[test]
fn unsigned_bytes_start_with_the_prefix() {
    let b = encode_unsigned(&pair()).unwrap();
    assert_eq!(&b[..9], b"MVM3\x01\x00\x03\x00\x01");
    assert_eq!(decode_unsigned::<Pair>(&b).unwrap(), pair());
}

#[test]
fn digest_ignores_signer_and_signature() {
    let a = Signed::assemble(pair(), [1; 32], [2; 64]).unwrap();
    let b = Signed::assemble(pair(), [3; 32], [4; 64]).unwrap();
    assert_ne!(a.bytes(), b.bytes());
    assert_eq!(a.digest(), b.digest());
    assert_eq!(a.digest(), digest(&pair()).unwrap());
}

#[test]
fn transcript_covers_signer() {
    let t1 = transcript(&pair(), &[1; 32]).unwrap();
    let t2 = transcript(&pair(), &[2; 32]).unwrap();
    assert_ne!(t1, t2);
    assert!(t1.starts_with(b"mvm.mailbox.v3.test-pair\0MVM3"));
}

#[test]
fn signed_message_uses_received_bytes() {
    let s = signed(&key());
    let d = Signed::<Pair>::decode(s.bytes()).unwrap();
    assert_eq!(d.signed_message(), transcript(&pair(), d.signer()).unwrap());
    assert_eq!(d.bytes(), s.bytes());
    assert_eq!(d.record(), &pair());
}

#[test]
fn refuses_wrong_prefix_and_algorithm() {
    let good = signed(&key()).bytes().to_vec();
    let n = good.len();
    let cases: [(usize, u8, WireError); 6] = [
        (0, b'X', WireError::BadMagic),
        (4, 2, WireError::UnknownValue),
        (6, 4, WireError::UnknownValue),
        (8, 2, WireError::UnknownValue),
        (n - 98 + 1, 2, WireError::UnknownValue),
        (n - 98, 1, WireError::UnknownValue),
    ];
    for (i, v, want) in cases {
        let mut bad = good.clone();
        bad[i] = v;
        assert_eq!(Signed::<Pair>::decode(&bad).err(), Some(want), "byte {i}");
    }
}

#[test]
fn refuses_trailing_and_short_input() {
    let mut good = signed(&key()).bytes().to_vec();
    assert_eq!(
        Signed::<Pair>::decode(&good[..good.len() - 1]).err(),
        Some(WireError::Truncated)
    );
    good.push(0);
    assert_eq!(
        Signed::<Pair>::decode(&good).err(),
        Some(WireError::TrailingBytes)
    );
}

#[test]
fn refuses_over_max_bytes_before_decoding_fields() {
    // Garbage past the maximum: refused as too long, not as bad magic.
    assert_eq!(
        Signed::<Pair>::decode(&[0u8; 201]).err(),
        Some(WireError::TooLong)
    );
    assert_eq!(
        decode_unsigned::<Pair>(&[0u8; 201]).err(),
        Some(WireError::TooLong)
    );
}

#[test]
fn strict_signature_round_trip() {
    let sk = key();
    let s = Signed::<Pair>::decode(signed(&sk).bytes()).unwrap();
    let vk: VerifyingKey = sk.verifying_key();
    assert_eq!(*s.signer(), key_id(vk.as_bytes()));
    let sig = ed25519_dalek::Signature::from_bytes(s.signature());
    vk.verify_strict(&s.signed_message(), &sig).unwrap();
    // A different record under the same signature must not verify.
    let other = Signed::assemble(
        Pair {
            a: 8,
            b: [1, 2, 3, 4],
        },
        *s.signer(),
        *s.signature(),
    )
    .unwrap();
    assert!(vk.verify_strict(&other.signed_message(), &sig).is_err());
}
