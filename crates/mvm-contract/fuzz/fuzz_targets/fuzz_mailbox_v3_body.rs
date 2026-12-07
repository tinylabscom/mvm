//! Fuzz the V3 mailbox body plaintext decoder.
//!
//! This is the plaintext a receiver gets after opening a body, still chosen by
//! the sender. For any input the decoder must never panic, must accept only the
//! one padded form (smallest fitting power of two, zero padding), and must
//! re-encode an accepted body to exactly the bytes it was given.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mvm_contract::protocol::mailbox::v3::core::BodyPlaintext;

fuzz_target!(|data: &[u8]| {
    if let Ok(body) = BodyPlaintext::decode(data) {
        let padded = u32::try_from(data.len()).expect("an accepted body is at most 2 MiB");
        assert_eq!(
            body.encode(padded).expect("a decoded body encodes"),
            data,
            "body re-encodes differently"
        );
    }
});
