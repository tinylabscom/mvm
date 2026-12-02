//! Known-answer tests for the backend trait family, run against whichever
//! backend this build selected as `backend::Selected`.
//!
//! A default build exercises the software backend on every platform; a
//! Linux build with `--features fips` runs the identical vectors against the
//! validated-module backend, so both implementations answer to the same
//! published vectors (SHA-256, RFC 4231, RFC 5869, RFC 8032) rather than to
//! each other.

use mvm_crypto::backend::{
    AeadBackend, Backend, HashBackend, HkdfBackend, HmacBackend, Selected, SigningBackend,
};

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd-length hex");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn unhex_array<const N: usize>(text: &str) -> [u8; N] {
    unhex(text)
        .try_into()
        .expect("hex decodes to the expected length")
}

#[test]
fn selected_backend_is_ready() {
    assert_eq!(Selected::ready(), Ok(()));
}

#[test]
fn sha256_known_answers() {
    assert_eq!(
        Selected::sha256(b"").unwrap(),
        unhex_array("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        Selected::sha256(b"abc").unwrap(),
        unhex_array("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}

#[test]
fn hmac_sha256_rfc4231_cases_1_and_2() {
    // Case 1: key = 20 × 0x0b, data = "Hi There".
    let tag = Selected::hmac_sha256(&[0x0b; 20], b"Hi There").unwrap();
    assert_eq!(
        tag,
        unhex_array("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    assert_eq!(
        Selected::verify_hmac_sha256(&[0x0b; 20], b"Hi There", &tag),
        Ok(())
    );

    // Case 2: key = "Jefe", data = "what do ya want for nothing?".
    let tag = Selected::hmac_sha256(b"Jefe", b"what do ya want for nothing?").unwrap();
    assert_eq!(
        tag,
        unhex_array("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    let mut wrong = tag;
    wrong[31] ^= 1;
    assert!(
        Selected::verify_hmac_sha256(b"Jefe", b"what do ya want for nothing?", &wrong).is_err()
    );
    assert!(Selected::verify_hmac_sha256(b"Jefe", b"what do ya want for nothing!", &tag).is_err());
}

#[test]
fn hkdf_sha256_rfc5869_cases_1_and_2() {
    // Case 1: basic extract-and-expand.
    let okm = Selected::hkdf_sha256(
        &unhex("000102030405060708090a0b0c"),
        &[0x0b; 22],
        &unhex("f0f1f2f3f4f5f6f7f8f9"),
        42,
    )
    .unwrap();
    assert_eq!(
        okm,
        unhex(
            "3cb25f25faacd57a90434f64d0362f2a\
               2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
               34007208d5b887185865"
        )
    );

    // Case 2: 80-octet salt, IKM, and info; 82-octet output.
    let okm = Selected::hkdf_sha256(
        &unhex(
            "606162636465666768696a6b6c6d6e6f\
             707172737475767778797a7b7c7d7e7f\
             808182838485868788898a8b8c8d8e8f\
             909192939495969798999a9b9c9d9e9f\
             a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        ),
        &unhex(
            "000102030405060708090a0b0c0d0e0f\
             101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f\
             303132333435363738393a3b3c3d3e3f\
             404142434445464748494a4b4c4d4e4f",
        ),
        &unhex(
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
             c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
             d0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
             e0e1e2e3e4e5e6e7e8e9eaebecedeeef\
             f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        ),
        82,
    )
    .unwrap();
    assert_eq!(
        okm,
        unhex(
            "b11e398dc80327a1c8e7f78c596a4934\
               4f012eda2d4efad8a050cc4c19afa97c\
               59045a99cac7827271cb41c65e590e09\
               da3275600c2f09b8367793a9aca3db71\
               cc30c58179ec3e87c14c01d5c1f3434f\
               1d87"
        )
    );
}

#[test]
fn ed25519_rfc8032_vectors() {
    // (seed, public key, message, signature) — RFC 8032 §7.1 TEST 1–3.
    let cases: [(&str, &str, &str, &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];
    for (seed, public, message, signature) in cases {
        let seed = unhex_array(seed);
        let public = unhex_array(public);
        let message = unhex(message);
        let signature = unhex_array(signature);

        assert_eq!(Selected::ed25519_public_key(&seed).unwrap(), public);
        assert_eq!(Selected::ed25519_sign(&seed, &message).unwrap(), signature);
        assert_eq!(
            Selected::ed25519_verify(&public, &message, &signature),
            Ok(())
        );

        let mut tampered = signature;
        tampered[0] ^= 1;
        assert!(
            Selected::ed25519_verify(&public, &message, &tampered).is_err(),
            "tampered signature must not verify"
        );
    }
}

#[test]
fn aead_round_trip_through_the_selected_backend() {
    let key = [42; 32];
    for plaintext in [b"".as_slice(), b"payload".as_slice()] {
        let framed = Selected::seal(&key, plaintext, b"context").unwrap();
        assert_eq!(
            Selected::open(&key, &framed, b"context").unwrap(),
            plaintext
        );
        // Wrong key, wrong associated data, and any tampered byte fail closed.
        assert!(Selected::open(&[0; 32], &framed, b"context").is_err());
        assert!(Selected::open(&key, &framed, b"other").is_err());
        let mut tampered = framed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(Selected::open(&key, &tampered, b"context").is_err());
    }
    // A fresh nonce per seal: identical inputs never produce identical frames.
    let a = Selected::seal(&key, b"same", &[]).unwrap();
    let b = Selected::seal(&key, b"same", &[]).unwrap();
    assert_ne!(a, b);
}
