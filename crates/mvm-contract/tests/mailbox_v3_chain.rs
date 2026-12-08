//! V3 mailbox: chaining to pinned keys, the sender rule and the one way an
//! envelope or an added lock is accepted.

use mvm_contract::protocol::mailbox::v3::acceptance::{
    AcceptError, LockRules, RetiringSigner, accept_added_lock, accept_envelope,
};
use mvm_contract::protocol::mailbox::v3::chain::{
    ChainError, DirectoryError, Generations, Seen, SenderError, SenderKeys, Trust, judge_authority,
    judge_certificate, judge_core, judge_delivery, judge_statement,
};
use mvm_contract::protocol::mailbox::v3::core::{Class, Core, Kind, ReaderSlot, ResultPart, Role};
use mvm_contract::protocol::mailbox::v3::delivery::{
    Disposition, DispositionKind, ReasonCode, Receipt,
};
use mvm_contract::protocol::mailbox::v3::envelope::{
    EnvelopeError, LockError, LockSigner, ReaderLock,
};
use mvm_contract::protocol::mailbox::v3::frame::{Signed, key_id};
use mvm_contract::protocol::mailbox::v3::roster::{
    AnswerError, HeldRoster, RIGHT_ANSWER, RIGHT_APPROVE, RIGHT_SEND, RIGHT_TASK, RosterError,
    RosterPlan, RosterRole, RosterTrust, judge_approval_answer, judge_roster,
};
use mvm_contract::protocol::mailbox::v3::sandbox::{ApprovalAnswer, Roster};
use mvm_contract::protocol::mailbox::v3::trust::{
    Challenge, GenerationStatement, KeyState, WorkingKeyCertificate,
};
use mvm_contract::protocol::mailbox::v3::verify::SignatureError;

mod mailbox_v3_support;
use mailbox_v3_support::*;

#[test]
fn a_certificate_chains_to_any_pinned_key() {
    let four = [public(6), public(7), public(8), public(LONG_TERM)];
    assert_eq!(cert_verdict(&certificate(), &trust(&four), NOW), Ok(()));
}

#[test]
fn each_certificate_rule_has_its_reason() {
    let pins = pinned();
    let t = trust(&pins);
    let with = |f: fn(&mut WorkingKeyCertificate)| {
        let mut c = certificate_fields();
        f(&mut c);
        cert_verdict(&sign(LONG_TERM, c), &t, NOW)
    };
    let five = [public(1); 5];
    for pins in [&five[..], &[]] {
        assert_eq!(
            cert_verdict(&certificate(), &trust(pins), NOW),
            Err(ChainError::PinnedKeys)
        );
    }
    assert_eq!(
        cert_verdict(&sign(STRANGER, certificate_fields()), &t, NOW),
        Err(ChainError::UnpinnedSigner)
    );
    assert!(matches!(
        cert_verdict(&broken(&certificate()), &t, NOW),
        Err(ChainError::CertificateSignature(SignatureError::Strict(_)))
    ));
    assert_eq!(with(|c| c.tenant = [0; 32]), Err(ChainError::OtherTenant));
    assert_eq!(with(|c| c.mailbox = [0; 32]), Err(ChainError::OtherMailbox));
    assert_eq!(with(|c| c.not_before = 151), Err(ChainError::NotYetValid));
    assert_eq!(with(|c| c.not_before = 150), Ok(()));
    assert_eq!(with(|c| c.expires = 150), Err(ChainError::Expired));
    assert_eq!(with(|c| c.expires = 151), Ok(()));
    assert_eq!(with(|c| c.domain = [0; 32]), Err(ChainError::OtherDomain));
    let retired = Trust {
        generations: &known(HOST, 3, 0),
        ..t
    };
    assert_eq!(
        cert_verdict(&certificate(), &retired, NOW),
        Err(ChainError::Retired)
    );
    let newer = Trust {
        generations: &known(HOST, 0, 4),
        ..t
    };
    assert_eq!(
        cert_verdict(&certificate(), &newer, NOW),
        Err(ChainError::BelowFloor)
    );
}

#[test]
fn a_repeat_is_judged_when_it_was_first_seen() {
    let pins = pinned();
    let later = Trust {
        generations: &known(HOST, 9, 9),
        ..trust(&pins)
    };
    let repeat = |first_seen| Seen {
        now: 10_000,
        first_seen: Some(first_seen),
    };
    assert_eq!(cert_verdict(&certificate(), &later, repeat(150)), Ok(()));
    assert_eq!(
        cert_verdict(&certificate(), &later, repeat(200)),
        Err(ChainError::Expired)
    );
}

#[test]
fn a_statement_is_the_long_term_keys_own() {
    let pins = pinned();
    let t = trust(&pins);
    let verdict = |s: &Signed<GenerationStatement>| {
        judge_statement(s, &t, &HOST, &MAILBOX, &[22; 32]).map(|_| ())
    };
    assert_eq!(verdict(&sign(LONG_TERM, statement())), Ok(()));
    assert_eq!(
        verdict(&sign(WORKING, statement())),
        Err(ChainError::UnpinnedSigner)
    );
    let mut other = statement();
    other.tenant = [0; 32];
    assert_eq!(
        verdict(&sign(LONG_TERM, other)),
        Err(ChainError::OtherTenant)
    );
    let mut other = statement();
    other.nonce = [0; 32];
    assert_eq!(
        verdict(&sign(LONG_TERM, other)),
        Err(ChainError::OtherNonce)
    );
    let mut other = statement();
    other.host = [0; 32];
    assert_eq!(verdict(&sign(LONG_TERM, other)), Err(ChainError::OtherHost));
    let mut other = statement();
    other.mailbox = [0; 32];
    assert_eq!(
        verdict(&sign(LONG_TERM, other)),
        Err(ChainError::OtherMailbox)
    );
}

#[test]
fn each_record_rule_has_its_reason() {
    let pins = pinned();
    let t = trust(&pins);
    let cert = certificate();
    let core = named_core();
    let verdict =
        |r: &Signed<Receipt>| judge_delivery(r, &core, &MAILBOX, &cert, &t, NOW).map(|_| ());
    assert_eq!(verdict(&sign(WORKING, receipt(3))), Ok(()));
    assert_eq!(
        verdict(&sign(STRANGER, receipt(3))),
        Err(ChainError::OtherWorkingKey)
    );
    assert!(matches!(
        verdict(&broken(&sign(WORKING, receipt(3)))),
        Err(ChainError::RecordSignature(SignatureError::Strict(_)))
    ));
    assert_eq!(
        verdict(&sign(WORKING, receipt(4))),
        Err(ChainError::GenerationMismatch)
    );
    let mut other = receipt(3);
    other.core_digest = [0; 32];
    assert_eq!(verdict(&sign(WORKING, other)), Err(ChainError::OtherCore));
    // A certificate for another mailbox than the core's destination cannot
    // sign for it.
    let mut elsewhere = core.record().clone();
    elsewhere.destination = HOME;
    let elsewhere = sign(SENDER, elsewhere);
    let mut named = receipt(3);
    named.core_digest = elsewhere.digest();
    assert_eq!(
        judge_delivery(&sign(WORKING, named), &elsewhere, &MAILBOX, &cert, &t, NOW).map(|_| ()),
        Err(ChainError::OtherMailbox)
    );
    let challenged =
        |c: Challenge| judge_authority(&sign(WORKING, c), &cert, &t, &MAILBOX, NOW).map(|_| ());
    assert_eq!(challenged(challenge(200)), Ok(()));
    assert_eq!(
        challenged(challenge(201)),
        Err(ChainError::TimeBeyondCertificate)
    );
    let mut elsewhere = challenge(150);
    elsewhere.mailbox = HOME;
    assert_eq!(challenged(elsewhere), Err(ChainError::OtherMailbox));
}

#[test]
fn a_directory_is_judged_at_the_current_time() {
    let pair = directory(MAILBOX, READER, public(STRANGER));
    assert_eq!(
        judged(&pair, 200, None).map(|_| ()),
        Err(DirectoryError::Chain(ChainError::Expired))
    );
}

#[test]
fn a_directory_lists_no_keeper_investigator_or_device() {
    for role in [Role::Keeper, Role::Investigator, Role::Device] {
        let mut pair = directory(MAILBOX, READER, public(STRANGER));
        let mut d = pair.0.record().clone();
        d.entries[0].role = role;
        pair.0 = sign(WORKING, d);
        assert_eq!(
            judged(&pair, 150, None).map(|_| ()),
            Err(DirectoryError::RoleNotListed),
            "{role:?}"
        );
    }
}

#[test]
fn directories_are_ordered_by_generation_then_version() {
    let at = |version, generation| {
        let (d, mut c) = directory(MAILBOX, READER, public(STRANGER));
        let mut d = d.record().clone();
        d.version = version;
        let mut fields = c.record().clone();
        fields.generation = generation;
        c = sign(LONG_TERM, fields);
        (sign(WORKING, d), c)
    };
    let held = current(&at(5, 3)).held();
    let against = |pair: &Pair| judged(pair, 150, Some(held)).map(|_| ());
    assert_eq!(against(&at(5, 3)), Ok(()));
    assert_eq!(against(&at(6, 3)), Ok(()));
    assert_eq!(against(&at(1, 4)), Ok(()));
    assert_eq!(against(&at(4, 3)), Err(DirectoryError::NotNewer));
    assert_eq!(against(&at(9, 2)), Err(DirectoryError::NotNewer));
    let (d, c) = at(5, 3);
    let mut other = d.record().clone();
    other.entries[0].epoch = 2;
    assert_eq!(
        against(&(sign(WORKING, other), c)),
        Err(DirectoryError::Conflicting)
    );
}

#[test]
fn a_sound_envelope_is_accepted_with_a_sender_or_keeper_lock() {
    with_rules(|rules| {
        assert_eq!(accept(&envelope(), &rules), Ok(()));
        let mut e = envelope();
        e.locks[0] = sign(KEEPER, lock(e.core.digest(), LockSigner::Keeper));
        assert_eq!(accept(&e, &rules), Ok(()));
    });
}

#[test]
fn the_core_is_authenticated_before_the_callers_checks_run() {
    with_rules(|rules| {
        let mut e = envelope();
        e.core = broken(&e.core);
        let mut ran = false;
        let got = accept_envelope(&e, &rules, &slots(), |_| {
            ran = true;
            Ok::<_, ()>(())
        });
        assert!(matches!(
            got.map(|_| ()),
            Err(AcceptError::Sender(SenderError::Signature(_)))
        ));
        assert!(!ran);
        assert_eq!(
            accept(&envelope_signed(STRANGER, Class::Application), &rules),
            Err(AcceptError::Sender(SenderError::UnknownKey))
        );
        // A refusal of the caller's comes before any lock is judged.
        let mut e = envelope();
        e.locks[0] = broken(&e.locks[0]);
        assert_eq!(
            accept_envelope(&e, &rules, &slots(), |_| Err("quota")).map(|_| ()),
            Err(AcceptError::Admission("quota"))
        );
    });
}

#[test]
fn each_lock_rule_refuses_at_submission() {
    with_rules(|rules| {
        let good = envelope();
        let digest = good.core.digest();
        let with = |l: Signed<ReaderLock>| {
            let mut e = good.clone();
            e.locks = vec![l];
            accept(&e, &rules)
        };
        let signed = |f: fn(&mut ReaderLock)| {
            let mut l = lock(digest, LockSigner::Sender);
            f(&mut l);
            with(sign(SENDER, l))
        };
        assert!(matches!(
            with(broken(&good.locks[0])),
            Err(AcceptError::LockSender(SenderError::Signature(_)))
        ));
        assert_eq!(
            with(sign(STRANGER, lock(digest, LockSigner::Sender))),
            Err(AcceptError::LockSender(SenderError::UnknownKey))
        );
        assert_eq!(
            with(sign(SENDER, lock(digest, LockSigner::Keeper))),
            Err(AcceptError::LockKeeper(Some(SignatureError::KeyIdMismatch)))
        );
        assert_eq!(
            accept(
                &{
                    let mut e = good.clone();
                    e.locks = vec![sign(KEEPER, lock(digest, LockSigner::Keeper))];
                    e
                },
                &LockRules {
                    keeper_key: None,
                    ..rules
                }
            ),
            Err(AcceptError::LockKeeper(None))
        );
        assert_eq!(
            signed(|l| l.core_digest = [0; 32]),
            Err(EnvelopeError::LockForOtherCore.into())
        );
        assert_eq!(
            signed(|l| l.principal = [0; 32]),
            Err(EnvelopeError::LockForUnlistedReader.into())
        );
        assert_eq!(
            signed(|l| l.role = Role::Standby),
            Err(EnvelopeError::LockForUnlistedRole.into())
        );
        assert_eq!(
            signed(|l| l.key_id = [0; 32]),
            Err(AcceptError::LockKey(LockError::UnlistedKey))
        );
        let mut none = good.clone();
        none.locks.clear();
        assert_eq!(
            accept(&none, &rules),
            Err(EnvelopeError::MissingReaderLock.into())
        );
    });
}

#[test]
fn a_retiring_key_takes_no_lock_at_submission() {
    let mut pair = directory(MAILBOX, READER, public(STRANGER));
    let mut d = pair.0.record().clone();
    d.entries[0].key_state = KeyState::Retiring;
    pair.0 = sign(WORKING, d);
    let readers = current(&pair);
    with_rules(|rules| {
        let rules = LockRules {
            readers: &readers,
            ..rules
        };
        assert_eq!(
            accept(&envelope(), &rules),
            Err(AcceptError::LockKey(LockError::RetiringKey))
        );
    });
}

#[test]
fn the_reader_set_and_directory_are_the_destinations() {
    with_rules(|rules| {
        for required in [vec![], [slots(), slots()].concat()] {
            assert_eq!(
                accept_envelope(&envelope(), &rules, &required, |_| Ok::<_, ()>(())).map(|_| ()),
                Err(AcceptError::ReaderSet)
            );
        }
        let mut tampered = envelope();
        tampered.ciphertext[0] ^= 1;
        assert_eq!(
            accept(&tampered, &rules),
            Err(EnvelopeError::CommitmentMismatch.into())
        );
    });
    let pair = directory(HOME, READER, public(STRANGER));
    let readers = current(&pair);
    with_rules(|rules| {
        let rules = LockRules {
            readers: &readers,
            ..rules
        };
        assert_eq!(
            accept(&envelope(), &rules),
            Err(AcceptError::OtherDirectory)
        );
    });
}

#[test]
fn an_added_lock_meets_the_same_rules() {
    with_rules(|rules| {
        let e = envelope();
        let add = |l: &Signed<ReaderLock>| {
            accept_added_lock(l, &e.core, &rules, RetiringSigner::default())
        };
        assert_eq!(add(&e.locks[0]), Ok(()));
        assert!(matches!(
            add(&broken(&e.locks[0])),
            Err(AcceptError::LockSender(_))
        ));
        assert_eq!(
            add(&sign(SENDER, lock([0; 32], LockSigner::Sender))),
            Err(EnvelopeError::LockForOtherCore.into())
        );
        let mut l = lock(e.core.digest(), LockSigner::Sender);
        l.principal = [0; 32];
        assert_eq!(
            add(&sign(SENDER, l)),
            Err(EnvelopeError::LockForUnlistedReader.into())
        );
        let mut l = lock(e.core.digest(), LockSigner::Sender);
        l.key_id = [0; 32];
        assert_eq!(
            add(&sign(SENDER, l)),
            Err(AcceptError::LockKey(LockError::UnlistedKey))
        );
    });
}

#[test]
fn only_a_supervisors_supervision_message_uses_the_working_key() {
    let cert = certificate();
    let pins = pinned();
    let certificate = judge_certificate(&cert, &trust(&pins), &MAILBOX, NOW).unwrap();
    with_rules(|rules| {
        let supervisor = |principal| LockRules {
            sender: SenderKeys::Supervisor {
                principal,
                certificate,
            },
            ..rules
        };
        let supervision = envelope_signed(WORKING, Class::Supervision);
        assert_eq!(accept(&supervision, &supervisor(SENDER_ID)), Ok(()));
        // Not without the exception.
        assert_eq!(
            accept(&supervision, &rules),
            Err(AcceptError::Sender(SenderError::UnknownKey))
        );
        let refused = Err(AcceptError::Sender(SenderError::NotSupervision));
        assert_eq!(accept(&supervision, &supervisor(READER)), refused);
        assert_eq!(
            accept(
                &envelope_signed(WORKING, Class::Application),
                &supervisor(SENDER_ID)
            ),
            refused
        );
        assert_eq!(
            accept(
                &envelope_signed(SENDER, Class::Supervision),
                &supervisor(SENDER_ID)
            ),
            Err(AcceptError::Sender(SenderError::UnknownKey))
        );
    });
}

#[test]
fn the_exception_stays_within_the_certificates_mailbox_and_tenant() {
    for change in [
        (|c| c.mailbox = HOME) as fn(&mut WorkingKeyCertificate),
        |c| c.tenant = HOME,
        |c| c.domain = HOME,
    ] {
        let mut fields = certificate_fields();
        change(&mut fields);
        let (mailbox, tenant, domain) = (fields.mailbox, fields.tenant, fields.domain);
        let cert = sign(LONG_TERM, fields);
        let pins = pinned();
        let t = Trust {
            tenant,
            domain,
            ..trust(&pins)
        };
        let certificate = judge_certificate(&cert, &t, &mailbox, NOW).unwrap();
        with_rules(|rules| {
            let rules = LockRules {
                sender: SenderKeys::Supervisor {
                    principal: SENDER_ID,
                    certificate,
                },
                ..rules
            };
            assert_eq!(
                accept(&envelope_signed(WORKING, Class::Supervision), &rules),
                Err(AcceptError::Sender(SenderError::NotSupervision))
            );
        });
    }
}

#[test]
fn another_principals_enrolled_key_does_not_sign_for_the_sender() {
    let pair = directory(HOME, READER, public(SENDER));
    let senders = current(&pair);
    with_rules(|rules| {
        let rules = LockRules {
            sender: enrolled(&senders),
            ..rules
        };
        assert_eq!(
            accept(&envelope(), &rules),
            Err(AcceptError::Sender(SenderError::UnknownKey))
        );
    });
}

#[test]
fn a_required_set_of_the_same_size_must_hold_the_same_readers() {
    with_rules(|rules| {
        let other = [ReaderSlot {
            principal: HOME,
            role: Role::Active,
        }];
        assert_eq!(
            accept_envelope(&envelope(), &rules, &other, |_| Ok::<_, ()>(())).map(|_| ()),
            Err(AcceptError::ReaderSet)
        );
    });
}

/// Every lock's signature is judged before any is matched to a reader, and
/// every lock is matched before any key is judged.
#[test]
fn locks_are_judged_rule_by_rule_across_the_list() {
    with_rules(|rules| {
        let good = envelope();
        let digest = good.core.digest();
        let locks = |a: ReaderLock, b: Signed<ReaderLock>| {
            let mut e = good.clone();
            e.locks = vec![sign(SENDER, a), b];
            accept(&e, &rules)
        };
        let mut unlisted = lock(digest, LockSigner::Sender);
        unlisted.principal = [0; 32];
        assert!(matches!(
            locks(unlisted, broken(&good.locks[0])),
            Err(AcceptError::LockSender(_))
        ));
        let mut bad_key = lock(digest, LockSigner::Sender);
        bad_key.key_id = [0; 32];
        let mut standby = lock(digest, LockSigner::Sender);
        standby.role = Role::Standby;
        assert_eq!(
            locks(bad_key, sign(SENDER, standby)),
            Err(EnvelopeError::LockForUnlistedRole.into())
        );
    });
}

#[test]
fn a_retiring_key_signs_no_core_and_no_lock_of_a_new_submission() {
    let pair = rotated_senders();
    let senders = current(&pair);
    with_rules(|rules| {
        let rules = LockRules {
            sender: enrolled(&senders),
            ..rules
        };
        assert_eq!(
            accept(&envelope(), &rules),
            Err(AcceptError::Sender(SenderError::RetiringKey))
        );
        // A core under the current key with a lock under the retiring one.
        let mut e = envelope_signed(STRANGER, Class::Application);
        e.locks = vec![sign(SENDER, lock(e.core.digest(), LockSigner::Sender))];
        assert_eq!(
            accept(&e, &rules),
            Err(AcceptError::LockSender(SenderError::RetiringKey))
        );
    });
}

#[test]
fn a_retiring_key_adds_a_lock_only_to_an_earlier_message_when_told_so() {
    let pair = rotated_senders();
    let senders = current(&pair);
    with_rules(|rules| {
        let rules = LockRules {
            sender: enrolled(&senders),
            ..rules
        };
        let e = envelope();
        let add = |signer| accept_added_lock(&e.locks[0], &e.core, &rules, signer);
        assert_eq!(RetiringSigner::default(), RetiringSigner::Refuse);
        assert_eq!(
            add(RetiringSigner::Refuse),
            Err(AcceptError::LockSender(SenderError::RetiringKey))
        );
        assert_eq!(add(RetiringSigner::IssuedBeforeRotation), Ok(()));
    });
}

#[test]
fn what_is_known_of_one_hosts_generations_says_nothing_of_anothers() {
    let pins = pinned();
    let other_host = [23; 32];
    for generations in [known(HOST, 3, 0), known(HOST, 0, 4)] {
        let t = Trust {
            generations: &generations,
            ..trust(&pins)
        };
        let mut fields = certificate_fields();
        assert!(cert_verdict(&sign(LONG_TERM, fields.clone()), &t, NOW).is_err());
        fields.host = other_host;
        assert_eq!(cert_verdict(&sign(LONG_TERM, fields), &t, NOW), Ok(()));
    }
    // Nor does one mailbox's say anything of another's.
    let generations = [known_for(HOST, HOME, 3, 4), known(other_host, 3, 4)].concat();
    let t = Trust {
        generations: &generations,
        ..trust(&pins)
    };
    assert_eq!(cert_verdict(&certificate(), &t, NOW), Ok(()));
}

#[test]
fn a_roster_is_the_current_owners_for_this_box_at_the_next_version() {
    let r = roster(0);
    let verdict = |t: &RosterTrust<'_>| judge_roster(&r, t).map(|_| ());
    assert_eq!(verdict(&held(Some(4))), Ok(()));
    for version in [None, Some(3), Some(6)] {
        assert_eq!(
            verdict(&held(version)),
            Err(RosterError::VersionNotNext),
            "{version:?}"
        );
    }
    assert_eq!(verdict(&held(Some(5))), Err(RosterError::Conflicting));
    assert!(matches!(
        verdict(&RosterTrust {
            owner: public(STRANGER),
            ..held(Some(4))
        }),
        Err(RosterError::OwnerSignature(_))
    ));
    assert_eq!(
        verdict(&RosterTrust {
            box_id: HOME,
            ..held(Some(4))
        }),
        Err(RosterError::OtherBox)
    );
}

#[test]
fn a_statement_admits_the_roster_it_names_after_a_gap() {
    let r = roster(0);
    let stated = |version, digest, held_version| {
        let mut fields = statement();
        fields.roster_version = version;
        fields.roster_digest = digest;
        let signed = sign(LONG_TERM, fields);
        let pins = pinned();
        let s = judge_statement(&signed, &trust(&pins), &HOST, &MAILBOX, &[22; 32]).unwrap();
        judge_roster(
            &r,
            &RosterTrust {
                role: RosterRole::Holder(Some(&s)),
                ..held(held_version)
            },
        )
        .map(|_| ())
    };
    assert_eq!(stated(5, r.digest(), None), Ok(()));
    assert_eq!(stated(5, r.digest(), Some(2)), Ok(()));
    let refused = Err(RosterError::VersionNotNext);
    assert_eq!(stated(5, [1; 32], None), refused);
    assert_eq!(stated(6, r.digest(), None), refused);
    // Never back to a version below the one held, and no second roster at it.
    assert_eq!(stated(5, r.digest(), Some(6)), refused);
    assert_eq!(
        stated(5, r.digest(), Some(5)),
        Err(RosterError::Conflicting)
    );
}

#[test]
fn the_held_roster_is_accepted_again_by_holder_and_authority() {
    let r = roster(0);
    let keys = [public(LONG_TERM)];
    let authority = RosterRole::Authority(RosterPlan {
        supervisor: SUPERVISOR_ID,
        authority_keys: &keys,
        recovery_wait_floor: 0,
    });
    let first = judge_roster(&r, &held(Some(4))).unwrap().held();
    assert_eq!(
        first,
        HeldRoster {
            version: 5,
            digest: r.digest(),
            owner: public(OWNER),
        }
    );
    for role in [RosterRole::Holder(None), authority] {
        let verdict = |signed: &Signed<_>, held| {
            let t = RosterTrust {
                held: Some(held),
                role,
                ..self::held(None)
            };
            judge_roster(signed, &t).map(|_| ())
        };
        assert_eq!(verdict(&r, first), Ok(()));
        assert_eq!(verdict(&roster(1), first), Err(RosterError::Conflicting));
        assert_eq!(
            verdict(&r, other_roster(6)),
            Err(RosterError::VersionNotNext)
        );
    }
}

#[test]
fn the_authority_holds_a_roster_to_the_plan() {
    let r = roster(0);
    let keys = [public(LONG_TERM)];
    let plan = RosterPlan {
        supervisor: SUPERVISOR_ID,
        authority_keys: &keys,
        recovery_wait_floor: 1000,
    };
    let verdict = |plan| {
        judge_roster(
            &r,
            &RosterTrust {
                role: RosterRole::Authority(plan),
                ..held(Some(4))
            },
        )
        .map(|_| ())
    };
    assert_eq!(verdict(plan), Ok(()));
    assert_eq!(
        verdict(RosterPlan {
            supervisor: HOME,
            ..plan
        }),
        Err(RosterError::OtherSupervisor)
    );
    let other = [public(STRANGER)];
    assert_eq!(
        verdict(RosterPlan {
            authority_keys: &other,
            ..plan
        }),
        Err(RosterError::OtherAuthorityKeys)
    );
    assert_eq!(
        verdict(RosterPlan {
            recovery_wait_floor: 1001,
            ..plan
        }),
        Err(RosterError::RecoveryWaitBelowFloor)
    );
}

#[test]
fn an_approval_answer_needs_a_listed_device_with_the_approve_right() {
    let verdict = |rights, answer: &Signed<ApprovalAnswer>| {
        let r = roster(rights);
        let r = judge_roster(&r, &held(Some(4))).unwrap();
        judge_approval_answer(answer, &r).map(|_| ())
    };
    let good = sign(DEVICE, answer());
    assert_eq!(verdict(RIGHT_APPROVE, &good), Ok(()));
    assert_eq!(
        verdict(RIGHT_ANSWER | RIGHT_SEND | RIGHT_TASK, &good),
        Err(AnswerError::NoApproveRight)
    );
    assert!(matches!(
        verdict(RIGHT_APPROVE, &sign(STRANGER, answer())),
        Err(AnswerError::Signature(_))
    ));
    let mut other = answer();
    other.device = HOME;
    assert_eq!(
        verdict(RIGHT_APPROVE, &sign(DEVICE, other)),
        Err(AnswerError::UnknownDevice)
    );
}

#[test]
fn a_device_sends_only_what_its_rights_cover() {
    let cases = [
        (Class::SandboxCommand, Kind::Cast, RIGHT_SEND),
        (Class::SandboxCommand, Kind::Call, RIGHT_SEND),
        (Class::SandboxTask, Kind::Cast, RIGHT_TASK),
        (Class::SandboxQuestion, Kind::Reply, RIGHT_ANSWER),
    ];
    let never = [
        (Class::SandboxTask, Kind::Call),
        (Class::SandboxQuestion, Kind::Call),
        (Class::Application, Kind::Cast),
        (Class::Supervision, Kind::Cast),
    ];
    let verdict = |rights, class, kind| {
        let r = roster(rights);
        let r = judge_roster(&r, &held(Some(4))).unwrap();
        with_rules(|rules| {
            // The permit that allowed a reply named these readers.
            let callers = slots();
            let rules = LockRules {
                sender: SenderKeys::Device(&r),
                permit_callers: &callers,
                ..rules
            };
            accept(&device_envelope(class, kind), &rules)
        })
    };
    let refused = Err(AcceptError::Sender(SenderError::NoRight));
    for (class, kind, right) in cases {
        assert_eq!(verdict(right, class, kind), Ok(()), "{class:?} {kind:?}");
        assert_eq!(verdict(31 & !right, class, kind), refused);
    }
    for (class, kind) in never {
        assert_eq!(verdict(31, class, kind), refused, "{class:?} {kind:?}");
    }
    // A key the roster does not list for the sender.
    let r = roster(31);
    let r = judge_roster(&r, &held(Some(4))).unwrap();
    with_rules(|rules| {
        let rules = LockRules {
            sender: SenderKeys::Device(&r),
            ..rules
        };
        assert_eq!(
            accept(&device_envelope_from(STRANGER), &rules),
            Err(AcceptError::Sender(SenderError::UnknownKey))
        );
        // The supervisor's name is never judged as a device's.
        assert_eq!(
            accept(&envelope(), &rules),
            Err(AcceptError::Sender(SenderError::SupervisorKeyOnly))
        );
    });
}

fn device_envelope_from(seed: u8) -> mvm_contract::protocol::mailbox::v3::envelope::Envelope {
    let mut e = device_envelope(Class::SandboxCommand, Kind::Cast);
    e.core = sign(seed, e.core.record().clone());
    e
}

#[test]
fn a_device_readers_key_comes_from_the_roster_alone() {
    let mut e = envelope();
    let mut c = e.core.record().clone();
    c.readers = vec![ReaderSlot {
        principal: DEVICE_ID,
        role: Role::Device,
    }];
    let required = c.readers.clone();
    e.core = sign(SENDER, c);
    let mut l = lock(e.core.digest(), LockSigner::Sender);
    l.principal = DEVICE_ID;
    l.role = Role::Device;
    l.key_id = key_id(&DEVICE_AGREEMENT_KEY);
    e.locks = vec![sign(SENDER, l)];
    let r = roster(0);
    let r = judge_roster(&r, &held(Some(4))).unwrap();
    with_rules(|rules| {
        let verdict = |rules: &LockRules<'_>| {
            accept_envelope(&e, rules, &required, |_| Ok::<_, ()>(())).map(|_| ())
        };
        let unlisted = Err(AcceptError::LockKey(LockError::UnlistedKey));
        assert_eq!(verdict(&rules), unlisted);
        assert_eq!(
            verdict(&LockRules {
                roster: Some(&r),
                ..rules
            }),
            Ok(())
        );
    });
}

/// The supervisor's name comes from the roster, and the certificate from one
/// of the roster's authority keys.
#[test]
fn a_device_takes_the_supervisor_from_the_roster() {
    let r = roster(0);
    let r = judge_roster(&r, &held(Some(4))).unwrap();
    let cert = certificate();
    let t = trust(&r.fields().host_authority_keys);
    let certificate = judge_certificate(&cert, &t, &MAILBOX, NOW).unwrap();
    let e = envelope_signed(WORKING, Class::Supervision);
    let keys = SenderKeys::Supervisor {
        principal: r.fields().sandbox_supervisor,
        certificate,
    };
    assert!(judge_core(&e.core, &keys).is_ok());
}

#[test]
fn one_devices_key_does_not_speak_or_receive_for_another() {
    let r = two_devices();
    let r = judge_roster(&r, &held(Some(4))).unwrap();
    with_rules(|rules| {
        let mut e = device_envelope(Class::SandboxCommand, Kind::Cast);
        e.core = sign(36, e.core.record().clone());
        let sender = LockRules {
            sender: SenderKeys::Device(&r),
            ..rules
        };
        assert_eq!(
            accept(&e, &sender),
            Err(AcceptError::Sender(SenderError::UnknownKey))
        );

        let mut c = envelope().core.record().clone();
        c.readers = vec![ReaderSlot {
            principal: DEVICE_ID,
            role: Role::Device,
        }];
        let core = sign(SENDER, c);
        let rules = LockRules {
            roster: Some(&r),
            ..rules
        };
        let add = |agreement_key: &[u8; 1216]| {
            let mut l = lock(core.digest(), LockSigner::Sender);
            l.principal = DEVICE_ID;
            l.role = Role::Device;
            l.key_id = key_id(agreement_key);
            accept_added_lock(&sign(SENDER, l), &core, &rules, RetiringSigner::Refuse)
        };
        assert_eq!(add(&DEVICE_AGREEMENT_KEY), Ok(()));
        let unlisted = Err(AcceptError::LockKey(LockError::UnlistedKey));
        // The second device's key, then no device's key.
        assert_eq!(add(&[37; 1216]), unlisted);
        assert_eq!(add(&[38; 1216]), unlisted);
    });
}

/// The authority holds the newest roster itself: it starts at version 1 and
/// takes only the next.
#[test]
fn the_authority_starts_at_version_one_and_takes_only_the_next() {
    let keys = [public(LONG_TERM)];
    let plan = RosterPlan {
        supervisor: SUPERVISOR_ID,
        authority_keys: &keys,
        recovery_wait_floor: 0,
    };
    let verdict = |version, held_version| {
        let mut fields = roster_fields(0);
        fields.version = version;
        let t = RosterTrust {
            role: RosterRole::Authority(plan),
            ..held(held_version)
        };
        judge_roster(&sign(OWNER, fields), &t).map(|_| ())
    };
    assert_eq!(verdict(1, None), Ok(()));
    assert_eq!(verdict(5, None), Err(RosterError::VersionNotNext));
    assert_eq!(verdict(6, Some(4)), Err(RosterError::VersionNotNext));
}

/// A reply lists exactly the readers the call's permit named, whatever the
/// caller of acceptance passes for the others.
#[test]
fn a_replys_readers_are_the_permits() {
    let mut e = envelope();
    let mut c = e.core.record().clone();
    c.kind = Kind::Reply;
    c.in_reply_to = Some([40; 32]);
    e.core = sign(SENDER, c);
    e.locks = vec![sign(SENDER, lock(e.core.digest(), LockSigner::Sender))];
    let other = ReaderSlot {
        principal: DEVICE_ID,
        role: Role::Device,
    };
    with_rules(|rules| {
        let verdict = |permit_callers: &[ReaderSlot]| {
            let rules = LockRules {
                permit_callers,
                ..rules
            };
            accept(&e, &rules)
        };
        assert_eq!(verdict(&slots()), Ok(()));
        let refused = Err(AcceptError::ReaderSet);
        assert_eq!(verdict(&[]), refused);
        assert_eq!(verdict(&[slots()[0], other]), refused);
        assert_eq!(verdict(&[other]), refused);
    });
}

#[test]
fn a_result_part_takes_no_added_lock() {
    with_rules(|rules| {
        let mut c = envelope().core.record().clone();
        c.class = Class::ResultPart;
        c.result_part = Some(ResultPart {
            result: [60; 32],
            number: 1,
            count: 3,
            total_bytes: 4096,
            first: Some([61; 32]),
        });
        let core = sign(SENDER, c);
        let l = sign(SENDER, lock(core.digest(), LockSigner::Sender));
        assert_eq!(
            accept_added_lock(&l, &core, &rules, RetiringSigner::Refuse),
            Err(EnvelopeError::LocksOnAPart.into())
        );
    });
}

#[test]
fn a_core_of_another_tenant_or_domain_is_refused() {
    for change in [(|c| c.tenant = HOME) as fn(&mut Core), |c| c.domain = HOME] {
        let mut e = envelope();
        let mut c = e.core.record().clone();
        change(&mut c);
        e.core = sign(SENDER, c);
        e.locks = vec![sign(SENDER, lock(e.core.digest(), LockSigner::Sender))];
        with_rules(|rules| {
            assert!(matches!(
                accept(&e, &rules),
                Err(AcceptError::Sender(
                    SenderError::OtherTenant | SenderError::OtherDomain
                ))
            ));
            // The destination's directory refuses it too, whoever signed.
            let l = sign(SENDER, lock(e.core.digest(), LockSigner::Sender));
            assert_eq!(
                accept_added_lock(&l, &e.core, &rules, RetiringSigner::Refuse),
                Err(AcceptError::OtherDirectory)
            );
        });
    }
}

#[test]
fn a_lock_names_its_directory_entrys_boot() {
    with_rules(|rules| {
        let mut e = envelope();
        let mut l = lock(e.core.digest(), LockSigner::Sender);
        l.boot = Some([99; 32]);
        e.locks = vec![sign(SENDER, l)];
        assert_eq!(
            accept(&e, &rules),
            Err(AcceptError::LockKey(LockError::OtherBoot))
        );
    });
}

#[test]
fn an_enrolled_sender_is_verified_from_its_home_directory_only() {
    let pair = directory(MAILBOX, SENDER_ID, public(SENDER));
    let elsewhere = current(&pair);
    with_rules(|rules| {
        let rules = LockRules {
            sender: enrolled(&elsewhere),
            ..rules
        };
        assert_eq!(
            accept(&envelope(), &rules),
            Err(AcceptError::Sender(SenderError::OtherHome))
        );
    });
}

#[test]
fn the_supervisors_core_is_never_verified_from_a_directory() {
    let pair = directory(HOME, SENDER_ID, public(SENDER));
    let senders = current(&pair);
    let keys = SenderKeys::Enrolled {
        directory: &senders,
        home: HOME,
        supervisor: Some(SENDER_ID),
    };
    for class in [Class::Supervision, Class::Application] {
        assert_eq!(
            judge_core(&envelope_signed(SENDER, class).core, &keys).map(|_| ()),
            Err(SenderError::SupervisorKeyOnly),
            "{class:?}"
        );
    }
}

#[test]
fn a_disposition_with_a_forwarded_reply_is_judged_against_the_call() {
    let pins = pinned();
    let t = trust(&pins);
    let mut call = named_core().record().clone();
    call.kind = Kind::Call;
    call.return_mailbox = Some(HOME);
    let call = sign(SENDER, call);
    let mut reply = call.record().clone();
    reply.kind = Kind::Reply;
    reply.in_reply_to = Some(call.digest());
    reply.destination = HOME;
    let reply = sign(SENDER, reply);
    let d = sign(
        WORKING,
        Disposition {
            core_digest: call.digest(),
            kind: DispositionKind::Replied,
            reason: ReasonCode::None,
            epoch: 1,
            observed: 150,
            authority_generation: 3,
            reply_core_digest: Some(reply.digest()),
        },
    );
    let against = |core| judge_delivery(&d, core, &MAILBOX, &certificate(), &t, NOW).map(|_| ());
    assert_eq!(against(&call), Ok(()));
    // The disposition names the call, not the reply.
    assert_eq!(against(&reply), Err(ChainError::OtherCore));
    // The caller knows which mailbox it called.
    assert_eq!(
        judge_delivery(&d, &call, &HOME, &certificate(), &t, NOW).map(|_| ()),
        Err(ChainError::OtherMailbox)
    );
}

#[test]
fn what_is_noted_from_statements_and_certificates_only_rises() {
    let pins = pinned();
    let blank = Trust {
        generations: &[],
        ..trust(&pins)
    };
    let mut known = Vec::new();
    let note_statement = |known: &mut Vec<Generations>, generation| {
        let mut fields = statement();
        fields.generation = generation;
        let signed = sign(LONG_TERM, fields);
        let s = judge_statement(&signed, &blank, &HOST, &MAILBOX, &[22; 32]).unwrap();
        Generations::note_statement(known, &s);
    };
    let verdict = |known: &[Generations], generation, seen| {
        let mut fields = certificate_fields();
        fields.generation = generation;
        let t = Trust {
            generations: known,
            ..blank
        };
        cert_verdict(&sign(LONG_TERM, fields), &t, seen)
    };
    assert_eq!(verdict(&known, 3, NOW), Ok(()));
    note_statement(&mut known, 4);
    assert_eq!(verdict(&known, 3, NOW), Err(ChainError::BelowFloor));
    assert_eq!(verdict(&known, 4, NOW), Ok(()));
    // A repeat already held is not subject to the floor.
    let repeat = Seen {
        now: 150,
        first_seen: Some(150),
    };
    assert_eq!(verdict(&known, 3, repeat), Ok(()));
    // An older statement lowers nothing.
    note_statement(&mut known, 2);
    assert_eq!(verdict(&known, 3, NOW), Err(ChainError::BelowFloor));
    let mut fields = certificate_fields();
    (fields.generation, fields.retires_up_to) = (5, 3);
    let signed = sign(LONG_TERM, fields);
    let newer = judge_certificate(&signed, &blank, &MAILBOX, NOW).unwrap();
    Generations::note_certificate(&mut known, &newer);
    assert_eq!(verdict(&known, 3, NOW), Err(ChainError::Retired));
    assert_eq!(verdict(&known, 4, NOW), Err(ChainError::BelowFloor));
    assert_eq!(known.len(), 1);
}

#[test]
fn a_cores_tenant_is_judged_only_once_its_signature_holds() {
    let mut c = envelope().core.record().clone();
    c.tenant = HOME;
    let core = broken(&sign(SENDER, c));
    with_rules(|rules| {
        assert!(matches!(
            judge_core(&core, &rules.sender),
            Err(SenderError::Signature(_))
        ));
    });
}

#[test]
fn a_delivery_record_is_for_the_expected_mailbox_tenant_and_domain() {
    let pins = pinned();
    let t = trust(&pins);
    let cert = certificate();
    // A record naming `core`, judged by a verifier that expects `mailbox`.
    let verdict = |core: &Signed<Core>, mailbox| {
        let mut r = receipt(3);
        r.core_digest = core.digest();
        judge_delivery(&sign(WORKING, r), core, mailbox, &cert, &t, NOW).map(|_| ())
    };
    let with = |change: fn(&mut Core)| {
        let mut c = named_core().record().clone();
        change(&mut c);
        sign(SENDER, c)
    };
    assert_eq!(verdict(&named_core(), &MAILBOX), Ok(()));
    assert_eq!(verdict(&named_core(), &HOME), Err(ChainError::OtherMailbox));
    assert_eq!(
        verdict(&with(|c| c.destination = HOME), &MAILBOX),
        Err(ChainError::OtherMailbox)
    );
    assert_eq!(
        verdict(&with(|c| c.tenant = HOME), &MAILBOX),
        Err(ChainError::OtherTenant)
    );
    assert_eq!(
        verdict(&with(|c| c.domain = HOME), &MAILBOX),
        Err(ChainError::OtherDomain)
    );
}

#[test]
fn a_rotated_away_owner_signs_only_the_roster_accepted_under_it() {
    // Accepted under the old owner, which this roster rotates away from.
    let mut fields = roster_fields(0);
    fields.owner_key = public(STRANGER);
    let r = sign(OWNER, fields.clone());
    let accepted = judge_roster(&r, &held(Some(4))).unwrap().held();
    assert_eq!(accepted.owner, public(OWNER));
    let now = RosterTrust {
        owner: public(STRANGER),
        held: Some(accepted),
        ..held(None)
    };
    let verdict = |signed: &Signed<Roster>| judge_roster(signed, &now).map(|j| j.held().owner);
    assert_eq!(verdict(&r), Ok(public(OWNER)));
    fields.version = 6;
    assert!(matches!(
        verdict(&sign(OWNER, fields.clone())),
        Err(RosterError::OwnerSignature(_))
    ));
    assert_eq!(
        verdict(&sign(STRANGER, fields.clone())),
        Ok(public(STRANGER))
    );
    // Other content at the held version is not the held roster.
    fields.version = 5;
    fields.recovery_wait = 2000;
    assert!(matches!(
        verdict(&sign(OWNER, fields)),
        Err(RosterError::OwnerSignature(_))
    ));
}

#[test]
fn a_holder_with_no_roster_takes_none_without_a_statement() {
    let mut fields = roster_fields(0);
    fields.version = 1;
    assert_eq!(
        judge_roster(&sign(OWNER, fields), &held(None)).map(|_| ()),
        Err(RosterError::VersionNotNext)
    );
}

/// One state holds several scopes: neither the host nor the mailbox alone
/// names one.
#[test]
fn what_is_noted_for_one_host_and_mailbox_stays_there() {
    let pins = pinned();
    let blank = Trust {
        generations: &[],
        ..trust(&pins)
    };
    let certificate_of = |host, mailbox, generation, retires_up_to| {
        let mut fields = certificate_fields();
        (fields.host, fields.mailbox) = (host, mailbox);
        (fields.generation, fields.retires_up_to) = (generation, retires_up_to);
        sign(LONG_TERM, fields)
    };
    let other_host = [23; 32];
    let mut known = Vec::new();
    let note = |known: &mut Vec<Generations>, host, mailbox, generation, retires| {
        let signed = certificate_of(host, mailbox, generation, retires);
        let c = judge_certificate(&signed, &blank, &mailbox, NOW).unwrap();
        Generations::note_certificate(known, &c);
    };
    let verdict = |known: &[Generations], host, mailbox, generation| {
        let t = Trust {
            generations: known,
            ..blank
        };
        let signed = certificate_of(host, mailbox, generation, 0);
        judge_certificate(&signed, &t, &mailbox, NOW).map(|_| ())
    };
    note(&mut known, HOST, MAILBOX, 3, 0);
    note(&mut known, HOST, HOME, 9, 8);
    note(&mut known, other_host, MAILBOX, 7, 6);
    assert_eq!(known.len(), 3);
    assert_eq!(verdict(&known, HOST, MAILBOX, 3), Ok(()));
    assert_eq!(verdict(&known, other_host, MAILBOX, 7), Ok(()));
    assert_eq!(verdict(&known, HOST, HOME, 8), Err(ChainError::Retired));
}

#[test]
fn a_later_record_that_retires_less_undoes_no_retirement() {
    let pins = pinned();
    let blank = Trust {
        generations: &[],
        ..trust(&pins)
    };
    let mut known = Vec::new();
    for (generation, retires_up_to) in [(5, 3), (6, 0)] {
        let mut fields = certificate_fields();
        (fields.generation, fields.retires_up_to) = (generation, retires_up_to);
        let signed = sign(LONG_TERM, fields);
        let c = judge_certificate(&signed, &blank, &MAILBOX, NOW).unwrap();
        Generations::note_certificate(&mut known, &c);
    }
    let t = Trust {
        generations: &known,
        ..blank
    };
    // Generation 3 stays retired, not merely below the floor.
    assert_eq!(
        cert_verdict(&certificate(), &t, NOW),
        Err(ChainError::Retired)
    );
}

/// A directory is current or nothing, even through the general rule and even
/// when already held.
#[test]
fn a_held_directory_is_still_judged_at_the_current_time() {
    let pair = directory(MAILBOX, READER, public(STRANGER));
    let pins = pinned();
    let repeat = Seen {
        now: 200,
        first_seen: Some(150),
    };
    assert_eq!(
        judge_authority(&pair.0, &pair.1, &trust(&pins), &MAILBOX, repeat).map(|_| ()),
        Err(ChainError::Expired)
    );
}

#[test]
fn the_authority_holds_a_repeated_roster_to_the_current_plan() {
    let r = roster(0);
    let accepted = judge_roster(&r, &held(Some(4))).unwrap().held();
    let keys = [public(LONG_TERM)];
    let t = RosterTrust {
        held: Some(accepted),
        role: RosterRole::Authority(RosterPlan {
            supervisor: HOME,
            authority_keys: &keys,
            recovery_wait_floor: 0,
        }),
        ..held(None)
    };
    assert_eq!(
        judge_roster(&r, &t).map(|_| ()),
        Err(RosterError::OtherSupervisor)
    );
}

#[test]
fn part_zero_of_a_result_takes_an_added_lock() {
    with_rules(|rules| {
        let mut c = envelope().core.record().clone();
        c.result_part = Some(ResultPart {
            result: [60; 32],
            number: 0,
            count: 3,
            total_bytes: 4096,
            first: None,
        });
        let core = sign(SENDER, c);
        let l = sign(SENDER, lock(core.digest(), LockSigner::Sender));
        assert_eq!(
            accept_added_lock(&l, &core, &rules, RetiringSigner::Refuse),
            Ok(())
        );
    });
}

/// One key under two roles: another boot on either entry refuses the lock.
#[test]
fn every_entry_for_a_key_must_have_the_locks_boot() {
    let mut pair = directory(MAILBOX, READER, public(STRANGER));
    let mut d = pair.0.record().clone();
    let mut standby = d.entries[0].clone();
    standby.role = Role::Standby;
    d.entries[0].boot = [99; 32];
    d.entries.push(standby);
    pair.0 = sign(WORKING, d);
    let readers = current(&pair);
    with_rules(|rules| {
        let rules = LockRules {
            readers: &readers,
            ..rules
        };
        assert_eq!(
            accept(&envelope(), &rules),
            Err(AcceptError::LockKey(LockError::OtherBoot))
        );
    });
}
