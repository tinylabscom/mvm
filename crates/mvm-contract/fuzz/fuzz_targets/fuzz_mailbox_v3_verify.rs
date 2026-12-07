//! Fuzz V3 verification: signatures, the chain to a pinned key, directories,
//! rosters and envelope acceptance, over bytes an untrusted party chose.
//!
//! The input is a pinned key, a second key, then three length-prefixed parts: a
//! certificate, a record and an envelope. The expected tenant, domain, mailbox
//! and time are taken from the certificate so that a mutated seed reaches the
//! rules past them. Nothing may panic, and a verdict may not change when the
//! record is decoded again from its own bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mvm_contract::protocol::mailbox::v3::acceptance::{
    LockRules, RetiringSigner, accept_added_lock, accept_envelope,
};
use mvm_contract::protocol::mailbox::v3::chain::{
    AuthorityRecord, DeliveryRecord, Seen, SenderKeys, Trust, judge_authority, judge_certificate,
    judge_delivery, judge_directory, judge_statement,
};
use mvm_contract::protocol::mailbox::v3::core::Core;
use mvm_contract::protocol::mailbox::v3::delivery::{Disposition, Permit, Receipt};
use mvm_contract::protocol::mailbox::v3::envelope::Envelope;
use mvm_contract::protocol::mailbox::v3::frame::{Record, Signed, decode_unsigned};
use mvm_contract::protocol::mailbox::v3::roster::{
    HeldRoster, RosterRole, RosterTrust, judge_approval_answer, judge_roster,
};
use mvm_contract::protocol::mailbox::v3::sandbox::{ApprovalAnswer, Roster};
use mvm_contract::protocol::mailbox::v3::trust::{
    Challenge, Directory, GenerationStatement, WorkingKeyCertificate,
};
use mvm_contract::protocol::mailbox::v3::verify::judge;

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = data.split_at_checked(n)?;
    *data = tail;
    Some(head)
}

fn part<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = take(data, 2)?;
    take(data, usize::from(u16::from_be_bytes([n[0], n[1]])))
}

fn same<R: Record>(signed: &Signed<R>, key: &[u8; 32]) {
    let again = Signed::<R>::decode(signed.bytes()).expect("its own bytes decode");
    assert_eq!(
        judge(signed, key).map(|_| ()),
        judge(&again, key).map(|_| ())
    );
}

fn authority<R: AuthorityRecord>(
    bytes: &[u8],
    certificate: &Signed<WorkingKeyCertificate>,
    trust: &Trust<'_>,
    seen: Seen,
) {
    if let Ok(record) = Signed::<R>::decode(bytes) {
        let c = certificate.record();
        same(&record, &c.working_key);
        let _ = judge_authority(&record, certificate, trust, &c.mailbox, seen);
    }
}

fn delivery<R: DeliveryRecord>(
    bytes: &[u8],
    core: &Signed<Core>,
    certificate: &Signed<WorkingKeyCertificate>,
    trust: &Trust<'_>,
    seen: Seen,
) {
    if let Ok(record) = Signed::<R>::decode(bytes) {
        same(&record, &certificate.record().working_key);
        let mailbox = &certificate.record().mailbox;
        let _ = judge_delivery(&record, core, mailbox, certificate, trust, seen);
    }
}

fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let (Some(pinned), Some(key)) = (take(&mut data, 32), take(&mut data, 32)) else {
        return;
    };
    let pinned = [<[u8; 32]>::try_from(pinned).expect("32 bytes")];
    let key: [u8; 32] = key.try_into().expect("32 bytes");
    let (Some(certificate), Some(record)) = (part(&mut data), part(&mut data)) else {
        return;
    };
    let envelope = part(&mut data).unwrap_or_default();
    let Ok(certificate) = Signed::<WorkingKeyCertificate>::decode(certificate) else {
        return;
    };
    same(&certificate, &pinned[0]);
    let c = certificate.record().clone();
    let trust = Trust {
        pinned: &pinned,
        tenant: c.tenant,
        domain: c.domain,
        generations: &[],
    };
    let seen = Seen {
        now: c.not_before,
        first_seen: None,
    };
    let _ = judge_certificate(&certificate, &trust, &c.mailbox, seen);
    // A delivery record is judged against the core the envelope carries.
    if let Ok(held) = decode_unsigned::<Envelope>(envelope) {
        delivery::<Receipt>(record, &held.core, &certificate, &trust, seen);
        delivery::<Permit>(record, &held.core, &certificate, &trust, seen);
        delivery::<Disposition>(record, &held.core, &certificate, &trust, seen);
    }
    authority::<Challenge>(record, &certificate, &trust, seen);
    if let Ok(statement) = Signed::<GenerationStatement>::decode(record) {
        let nonce = statement.record().nonce;
        let host = statement.record().host;
        let _ = judge_statement(&statement, &trust, &host, &c.mailbox, &nonce);
    }

    let roster = Signed::<Roster>::decode(record).ok();
    let roster = roster.as_ref().and_then(|r| {
        let trust = RosterTrust {
            owner: key,
            box_id: r.record().box_id,
            held: r.record().version.checked_sub(1).map(|version| HeldRoster {
                version,
                digest: [0; 32],
                owner: key,
            }),
            role: RosterRole::Holder(None),
        };
        judge_roster(r, &trust).ok()
    });
    if let (Some(roster), Ok(answer)) = (&roster, Signed::<ApprovalAnswer>::decode(envelope)) {
        let _ = judge_approval_answer(&answer, roster);
    }

    let Ok(directory) = Signed::<Directory>::decode(record) else {
        return;
    };
    let Ok(directory) =
        judge_directory(&directory, &certificate, &trust, &c.mailbox, seen.now, None)
    else {
        return;
    };
    let Ok(envelope) = decode_unsigned::<Envelope>(envelope) else {
        return;
    };
    let core = envelope.core.record();
    let rules = LockRules {
        sender: SenderKeys::Enrolled {
            directory: &directory,
            home: c.mailbox,
            supervisor: None,
        },
        keeper_key: Some(&key),
        permit_callers: &[],
        no_standby_at_acceptance: false,
        readers: &directory,
        roster: roster.as_ref(),
        plan_keys: &[],
    };
    let _ = accept_envelope(&envelope, &rules, &core.readers, |_| Ok::<_, ()>(()));
    for lock in &envelope.locks {
        let _ = accept_added_lock(lock, &envelope.core, &rules, RetiringSigner::Refuse);
    }
});
