//! Fuzz the V3 mailbox envelope decoder.
//!
//! Also fuzz the channel frame decoder, which wraps envelopes and records in a
//! frame of up to 2,300,000 bytes: it must never panic and must re-encode an
//! accepted frame to exactly its input.
//!
//! The envelope nests a core and up to eighteen locks and ends in a ciphertext
//! of up to 2 MiB, all from an untrusted sender. For any input the decoder must
//! never panic or allocate past its bounds, must re-encode an accepted envelope
//! to exactly the bytes it was given, and the consistency check on an accepted
//! envelope must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mvm_contract::protocol::mailbox::v3::channel::Frame;
use mvm_contract::protocol::mailbox::v3::envelope::Envelope;
use mvm_contract::protocol::mailbox::v3::frame::{decode_unsigned, encode_unsigned};

fuzz_target!(|data: &[u8]| {
    if let Ok(env) = decode_unsigned::<Envelope>(data) {
        assert_eq!(
            encode_unsigned(&env).expect("a decoded envelope encodes"),
            data,
            "envelope re-encodes differently"
        );
        let _ = env.check_consistency(&[], false);
    }
    if let Ok(frame) = Frame::decode(data) {
        assert_eq!(
            frame.encode().expect("a decoded frame encodes"),
            data,
            "frame re-encodes differently"
        );
    }
});
