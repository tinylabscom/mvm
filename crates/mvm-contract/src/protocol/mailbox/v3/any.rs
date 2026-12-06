//! Validate bytes as one whole V3 record of any type.

use super::core::Core;
use super::delivery::{Acknowledgement, Disposition, Permit, Receipt, ReceiveRequest};
use super::envelope::{Envelope, ReaderLock};
use super::frame::{PREFIX_LEN, Record, RecordType, Signed, decode_unsigned};
use super::policy::{Capability, Manifest, RevocationSnapshot};
use super::sandbox::{
    ApprovalAnswer, OwnerRecovery, RecoveryCancellation, RecoveryEffective, Roster,
};
use super::trust::{
    Challenge, Directory, Enrollment, EnrollmentRequest, GenerationStatement, RotationRequest,
    WorkingKeyCertificate,
};
use super::wire::WireError;

fn signed<R: Record>(bytes: &[u8]) -> Result<(), WireError> {
    Signed::<R>::decode(bytes).map(|_| ())
}

fn unsigned<R: Record>(bytes: &[u8]) -> Result<(), WireError> {
    decode_unsigned::<R>(bytes).map(|_| ())
}

/// Decode `bytes` as exactly one record of whatever type its prefix names, and
/// say which type it was.
pub fn validate_record(bytes: &[u8]) -> Result<RecordType, WireError> {
    let type_byte = *bytes.get(4).ok_or(WireError::Truncated)?;
    if bytes.len() < PREFIX_LEN {
        return Err(WireError::Truncated);
    }
    let ty = RecordType::try_from(type_byte)?;
    match ty {
        RecordType::Core => signed::<Core>(bytes),
        RecordType::ReaderLock => signed::<ReaderLock>(bytes),
        RecordType::Envelope => unsigned::<Envelope>(bytes),
        RecordType::Receipt => signed::<Receipt>(bytes),
        RecordType::Permit => signed::<Permit>(bytes),
        RecordType::Acknowledgement => signed::<Acknowledgement>(bytes),
        RecordType::Disposition => signed::<Disposition>(bytes),
        RecordType::WorkingKeyCertificate => signed::<WorkingKeyCertificate>(bytes),
        RecordType::Enrollment => signed::<Enrollment>(bytes),
        RecordType::Roster => signed::<Roster>(bytes),
        RecordType::OwnerRecovery => signed::<OwnerRecovery>(bytes),
        RecordType::Manifest => unsigned::<Manifest>(bytes),
        RecordType::Challenge => signed::<Challenge>(bytes),
        RecordType::Directory => signed::<Directory>(bytes),
        RecordType::Capability => signed::<Capability>(bytes),
        RecordType::RecoveryCancellation => signed::<RecoveryCancellation>(bytes),
        RecordType::ReceiveRequest => signed::<ReceiveRequest>(bytes),
        RecordType::EnrollmentRequest => unsigned::<EnrollmentRequest>(bytes),
        RecordType::GenerationStatement => signed::<GenerationStatement>(bytes),
        RecordType::RevocationSnapshot => signed::<RevocationSnapshot>(bytes),
        RecordType::RecoveryEffective => signed::<RecoveryEffective>(bytes),
        RecordType::RotationRequest => signed::<RotationRequest>(bytes),
        RecordType::ApprovalAnswer => signed::<ApprovalAnswer>(bytes),
    }?;
    Ok(ty)
}
