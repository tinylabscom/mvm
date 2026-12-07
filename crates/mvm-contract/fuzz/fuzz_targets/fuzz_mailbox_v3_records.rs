//! Fuzz every V3 mailbox record decoder except the envelope.
//!
//! The bytes are untrusted. For any input each decoder must:
//!
//! - never panic and never allocate more than its record bound allows;
//! - when it accepts, re-encode to exactly the bytes it was given, so no
//!   second byte form of a record exists.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mvm_contract::protocol::mailbox::v3::any::validate_record;
use mvm_contract::protocol::mailbox::v3::approval::TypedRequest;
use mvm_contract::protocol::mailbox::v3::core::Core;
use mvm_contract::protocol::mailbox::v3::delivery::{
    Acknowledgement, Disposition, Permit, ReceiveRequest, Receipt,
};
use mvm_contract::protocol::mailbox::v3::envelope::ReaderLock;
use mvm_contract::protocol::mailbox::v3::frame::{Record, Signed, decode_unsigned, encode_unsigned};
use mvm_contract::protocol::mailbox::v3::policy::{Capability, Manifest, RevocationSnapshot};
use mvm_contract::protocol::mailbox::v3::sandbox::{
    ApprovalAnswer, OwnerRecovery, RecoveryCancellation, RecoveryEffective, Roster,
};
use mvm_contract::protocol::mailbox::v3::trust::{
    Challenge, Directory, Enrollment, EnrollmentRequest, GenerationStatement, RotationRequest,
    WorkingKeyCertificate,
};

fn signed<R: Record + Clone>(data: &[u8]) {
    if let Ok(s) = Signed::<R>::decode(data) {
        let again = Signed::assemble(s.record().clone(), *s.signer(), *s.signature())
            .expect("a decoded record encodes");
        assert_eq!(again.bytes(), data, "{} re-encodes differently", R::NAME);
        assert_eq!(s.digest().len(), 32);
        let _ = s.signed_message();
    }
}

fn unsigned<R: Record>(data: &[u8]) {
    if let Ok(r) = decode_unsigned::<R>(data) {
        assert_eq!(
            encode_unsigned(&r).expect("a decoded record encodes"),
            data,
            "{} re-encodes differently",
            R::NAME
        );
    }
}

fuzz_target!(|data: &[u8]| {
    signed::<Core>(data);
    signed::<ReaderLock>(data);
    signed::<Receipt>(data);
    signed::<Permit>(data);
    signed::<Acknowledgement>(data);
    signed::<Disposition>(data);
    signed::<WorkingKeyCertificate>(data);
    signed::<Enrollment>(data);
    signed::<Roster>(data);
    signed::<OwnerRecovery>(data);
    signed::<Challenge>(data);
    signed::<Directory>(data);
    signed::<Capability>(data);
    signed::<RecoveryCancellation>(data);
    signed::<ReceiveRequest>(data);
    signed::<GenerationStatement>(data);
    signed::<RevocationSnapshot>(data);
    signed::<RecoveryEffective>(data);
    signed::<RotationRequest>(data);
    signed::<ApprovalAnswer>(data);
    // Any record by its prefix, and the typed approval request.
    let _ = validate_record(data);
    if let Ok(r) = TypedRequest::from_bytes(data) {
        assert_eq!(
            r.to_bytes().expect("a parsed request encodes"),
            data,
            "typed request re-encodes differently"
        );
    }
    unsigned::<Manifest>(data);
    unsigned::<EnrollmentRequest>(data);
});
