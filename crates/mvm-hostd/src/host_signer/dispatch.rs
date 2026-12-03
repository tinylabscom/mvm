//! Local dispatch for [`SignRequest`] against a loaded [`Keystore`].
//!
//! The resident signer helper's `SignHost` handler calls
//! [`dispatch_local`]; it signs only canonical execution-plan bytes,
//! canonical topology bytes and telemetry handshake transcripts.

use std::borrow::Cow;

use mvm_core::protocol::host_signer::{HostSignerErrorCode, SignRequest, SignResponse};

use crate::host_signer::keystore::Keystore;

const DEFAULT_MAX_FRAME_BYTES: usize = 65_536;

#[path = "plan_payload.rs"]
pub(crate) mod plan_payload;

pub(crate) fn dispatch_local(req: &SignRequest, keystore: &Keystore) -> SignResponse {
    let request_id = req.request_id().to_string();
    let bytes_to_sign: Cow<'_, [u8]> = match req {
        SignRequest::SignPlan { bytes, .. } => {
            if !plan_payload::is_supported_canonical_plan(bytes) {
                return err_response(
                    request_id,
                    HostSignerErrorCode::InvalidRequest,
                    "invalid execution plan payload",
                );
            }
            Cow::Borrowed(bytes)
        }
        SignRequest::SignTopology { bytes, .. } => {
            if !plan_payload::is_supported_canonical_topology(bytes) {
                return err_response(
                    request_id,
                    HostSignerErrorCode::InvalidRequest,
                    "invalid topology payload",
                );
            }
            Cow::Borrowed(bytes)
        }
        SignRequest::SignTelemetryHandshake { handshake, .. } => {
            match mvm_core::net::telemetry::handshake_signing_bytes(
                &handshake.hello,
                &handshake.ack,
                &keystore.verifying_key(),
            ) {
                Ok(bytes) => Cow::Owned(bytes),
                Err(_) => {
                    return err_response(
                        request_id,
                        HostSignerErrorCode::InvalidRequest,
                        "invalid telemetry handshake",
                    );
                }
            }
        }
    };
    let result = keystore.sign(&bytes_to_sign);
    SignResponse::Ok {
        request_id,
        sig_alg: result.sig_alg,
        signature: result.signature,
        signer_pubkey: result.pub_key_bytes,
    }
}

/// Build an `Err` response with the supplied typed code.
fn err_response(
    request_id: impl Into<String>,
    code: HostSignerErrorCode,
    message: impl Into<String>,
) -> SignResponse {
    SignResponse::Err {
        request_id: request_id.into(),
        code,
        message: message.into(),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Verifier, VerifyingKey};

    use super::*;

    fn core_plan_payload() -> Vec<u8> {
        use mvm_core::plan::types::{AssetIdentity, AssetKind, EnvironmentRef, PolicyRef};
        let mut plan = mvm_core::plan::test_support::PlanFixture::new()
            .caller_commitment(mvm_core::plan::CallerCommitment::from_bytes([11; 32]))
            .sdk_uses_sidecar(false)
            .grants(Some(mvm_contract::grants::Grants::default()))
            .build();
        plan.environment = Some(EnvironmentRef {
            kernel_sha256: "1".repeat(64),
        });
        plan.bundle = Some(mvm_core::plan::PlanArtifact {
            bundle_sha256: "3".repeat(64),
            manifest_sig_base64: mvm_core::plan::signature_to_base64(&[7; 64]),
            key_id: mvm_core::plan::KeyId("bundle-fixture".into()),
        });
        // Budget policy is external to ExecutionPlan. Preserve its pins, not an
        // invented inline budget or a claim that this codec test admits a pack.
        plan.network_policy = PolicyRef(format!("sha256:{}", "2".repeat(64)));
        plan.asset_identities.push(AssetIdentity {
            kind: AssetKind::Policy,
            name: "request-budget-policy-fixture".into(),
            digest: "2".repeat(64),
            size_bytes: None,
        });
        plan.action_budget = Some(
            mvm_contract::policy::action_budget::ActionBudget::default().with_max_egress_flows(1),
        );
        encode_core_plan(&plan)
    }

    fn encode_core_plan(plan: &mvm_core::plan::ExecutionPlan) -> Vec<u8> {
        mvm_core::plan::sign_plan(
            plan,
            &ed25519_dalek::SigningKey::from_bytes(&[23; 32]),
            "plan-fixture",
        )
        .0
        .payload
    }

    fn assert_invalid_plan(bytes: Vec<u8>) {
        let keystore = Keystore::generate();
        let before = Keystore::test_signing_calls();
        let response = dispatch_local(
            &SignRequest::SignPlan {
                bytes,
                request_id: "invalid-plan-fixture".into(),
            },
            &keystore,
        );
        assert_eq!(
            Keystore::test_signing_calls(),
            before,
            "invalid input must not reach the signing primitive"
        );
        match response {
            SignResponse::Err {
                request_id,
                code,
                message,
            } => {
                assert_eq!(request_id, "invalid-plan-fixture");
                assert_eq!(code, HostSignerErrorCode::InvalidRequest);
                assert_eq!(message, "invalid execution plan payload");
            }
            other => panic!("expected static invalid-plan refusal, got {other:?}"),
        }
    }

    fn assert_valid_plan(bytes: Vec<u8>) {
        let plan: mvm_core::plan::ExecutionPlan = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(serde_json::to_vec(&plan).unwrap(), bytes);
        mvm_core::plan::content_id::verify_plan_id(&plan).unwrap();
        let keystore = Keystore::generate();
        let before = Keystore::test_signing_calls();
        let response = dispatch_local(
            &SignRequest::SignPlan {
                bytes: bytes.clone(),
                request_id: "canonical-plan-fixture".into(),
            },
            &keystore,
        );
        assert_eq!(Keystore::test_signing_calls(), before + 1);
        match response {
            SignResponse::Ok {
                request_id,
                signature,
                signer_pubkey,
                ..
            } => {
                assert_eq!(request_id, "canonical-plan-fixture");
                assert_eq!(signer_pubkey, keystore.pub_key());
                let key = VerifyingKey::from_bytes(&signer_pubkey.try_into().unwrap()).unwrap();
                key.verify(
                    &bytes,
                    &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
                )
                .unwrap();
                let signed = mvm_core::plan::SignedExecutionPlan(
                    mvm_core::protocol::signing::SignedPayload {
                        payload: bytes,
                        signature,
                        signer_id: "canonical-plan-fixture".into(),
                    },
                );
                assert_eq!(
                    mvm_core::plan::verify_plan(&signed, &[("canonical-plan-fixture", &key)])
                        .unwrap(),
                    plan
                );
            }
            other => panic!("expected exact-payload signature, got {other:?}"),
        }
    }

    #[test]
    fn sign_plan_payload_accepts_exact_current_core_payload() {
        assert_valid_plan(core_plan_payload());
    }

    #[test]
    fn sign_plan_payload_keeps_the_existing_supported_schema_rule() {
        let mut plan: mvm_core::plan::ExecutionPlan =
            serde_json::from_slice(&core_plan_payload()).unwrap();
        plan.schema_version = 0;
        assert_valid_plan(encode_core_plan(&plan));
    }

    #[test]
    fn sign_plan_payload_caps_direct_dispatch_without_a_new_smaller_limit() {
        let mut plan: mvm_core::plan::ExecutionPlan =
            serde_json::from_slice(&core_plan_payload()).unwrap();
        plan.audit_labels.insert("padding".into(), String::new());
        let overhead = encode_core_plan(&plan).len();
        let padding = DEFAULT_MAX_FRAME_BYTES.checked_sub(overhead).unwrap();
        plan.audit_labels
            .insert("padding".into(), "x".repeat(padding));
        let at_limit = encode_core_plan(&plan);
        assert_eq!(at_limit.len(), DEFAULT_MAX_FRAME_BYTES);
        assert_valid_plan(at_limit);
        plan.audit_labels.get_mut("padding").unwrap().push('x');
        let oversized = encode_core_plan(&plan);
        assert_eq!(oversized.len(), DEFAULT_MAX_FRAME_BYTES + 1);
        assert_invalid_plan(oversized);
    }

    #[test]
    fn sign_plan_payload_handles_many_drive_roots_without_reordering() {
        use mvm_contract::grants::{DriveGrant, DriveProgramId, Grants, WorkspaceRoot};
        use std::num::{NonZeroU32, NonZeroU64};
        let mut plan: mvm_core::plan::ExecutionPlan =
            serde_json::from_slice(&core_plan_payload()).unwrap();
        plan.grants = Some(Grants {
            drive: Some(DriveGrant {
                workspace_roots: (0..4096)
                    .rev()
                    .map(|index| WorkspaceRoot::parse(format!("/r{index:04}")).unwrap())
                    .collect(),
                program_id: DriveProgramId::parse("agent").unwrap(),
                max_bytes_in: NonZeroU64::new(64).unwrap(),
                max_bytes_out: NonZeroU64::new(64).unwrap(),
                ttl: NonZeroU32::new(1).unwrap(),
            }),
            ..Grants::default()
        });
        let bytes = encode_core_plan(&plan);
        assert!(bytes.len() < DEFAULT_MAX_FRAME_BYTES);
        assert_valid_plan(bytes);
    }

    #[test]
    fn sign_plan_payload_rejects_nonplan_and_cross_purpose_bytes() {
        for bytes in [
            Vec::new(),
            b"arbitrary bytes".to_vec(),
            b"mvm.prebirth.grant.v1\0{}".to_vec(),
            br#"{"verb":"sign_telemetry_handshake","request_id":"fixture"}"#.to_vec(),
            b"[]".to_vec(),
        ] {
            assert_invalid_plan(bytes);
        }
    }

    #[test]
    fn sign_plan_payload_rejects_wrong_identity_and_future_schema() {
        let mut plan: mvm_core::plan::ExecutionPlan =
            serde_json::from_slice(&core_plan_payload()).unwrap();
        plan.plan_id = mvm_core::plan::PlanId(format!("sha256:{}", "0".repeat(64)));
        assert_invalid_plan(serde_json::to_vec(&plan).unwrap());
        plan.schema_version = mvm_core::plan::SCHEMA_VERSION.checked_add(1).unwrap();
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        assert_invalid_plan(serde_json::to_vec(&plan).unwrap());
    }

    #[test]
    fn sign_plan_payload_rejects_noncanonical_duplicate_and_unknown_json() {
        let bytes = core_plan_payload();
        let plan: mvm_core::plan::ExecutionPlan = serde_json::from_slice(&bytes).unwrap();
        let mut trailing = bytes.clone();
        trailing.push(b' ');
        assert_invalid_plan(trailing);
        assert_invalid_plan(serde_json::to_vec_pretty(&plan).unwrap());

        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let reordered = serde_json::to_vec(&value).unwrap();
        assert_ne!(bytes, reordered);
        assert_invalid_plan(reordered);
        value["unexpected"] = serde_json::json!("must-not-appear-in-diagnostics");
        assert_invalid_plan(serde_json::to_vec(&value).unwrap());

        let text = String::from_utf8(bytes).unwrap();
        let field = format!("\"schema_version\":{}", mvm_core::plan::SCHEMA_VERSION);
        assert_eq!(text.matches(&field).count(), 1);
        assert_invalid_plan(
            text.replacen(&field, &format!("{field},{field}"), 1)
                .into_bytes(),
        );
    }

    #[test]
    fn sign_plan_payload_rejects_deep_and_overflow_inputs_without_signing() {
        assert_invalid_plan(format!("{}0{}", "[".repeat(256), "]".repeat(256)).into_bytes());
        let bytes = core_plan_payload();
        let plan: mvm_core::plan::ExecutionPlan = serde_json::from_slice(&bytes).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let field = format!("\"plan_version\":{}", plan.plan_version);
        assert_eq!(text.matches(&field).count(), 1);
        assert_invalid_plan(
            text.replacen(&field, "\"plan_version\":18446744073709551616", 1)
                .into_bytes(),
        );
    }

    #[test]
    fn sign_plan_payload_rejects_nested_duplicate_labels_without_signing() {
        let mut plan: mvm_core::plan::ExecutionPlan =
            serde_json::from_slice(&core_plan_payload()).unwrap();
        plan.audit_labels.clear();
        plan.audit_labels.insert("label".into(), "value".into());
        let text = String::from_utf8(encode_core_plan(&plan)).unwrap();
        let field = "\"audit_labels\":{\"label\":\"value\"}";
        assert_eq!(text.matches(field).count(), 1);
        assert_invalid_plan(
            text.replacen(
                field,
                "\"audit_labels\":{\"label\":\"value\",\"label\":\"value\"}",
                1,
            )
            .into_bytes(),
        );
    }

    #[cfg(unix)]
    #[test]
    fn telemetry_handshake_keeps_its_purpose_and_actual_signature() {
        use mvm_core::net::telemetry::{
            TelemetryReceiver, TelemetrySender, handshake_signing_bytes,
        };
        use mvm_core::protocol::host_signer::TelemetryHandshake;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let keystore = Keystore::generate();
        let host_key = keystore.verifying_key();
        let guest_key = ed25519_dalek::SigningKey::from_bytes(&[17; 32]);
        let guest_public = guest_key.verifying_key();
        let (mut host_io, mut guest_io) = UnixStream::pair().unwrap();
        for stream in [&host_io, &guest_io] {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
        }
        let guest = std::thread::spawn(move || {
            let _sender = TelemetrySender::connect(&mut guest_io, guest_key, &host_key).unwrap();
        });
        let before = Keystore::test_signing_calls();
        let mut transcript = None;
        let _receiver = TelemetryReceiver::connect_authenticated(
            &mut host_io,
            &host_key,
            &guest_public,
            |hello, ack| {
                let bytes = handshake_signing_bytes(hello, ack, &host_key).unwrap();
                let response = dispatch_local(
                    &SignRequest::SignTelemetryHandshake {
                        handshake: Box::new(TelemetryHandshake {
                            hello: hello.clone(),
                            ack: ack.clone(),
                        }),
                        request_id: "telemetry-fixture".into(),
                    },
                    &keystore,
                );
                let SignResponse::Ok { signature, .. } = response else {
                    panic!("valid telemetry handshake must retain its signing route");
                };
                let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
                host_key.verify(&bytes, &signature).unwrap();
                transcript = Some(bytes);
                Ok(signature)
            },
        )
        .unwrap();
        guest.join().unwrap();
        assert_eq!(Keystore::test_signing_calls(), before + 1);
        assert_invalid_plan(transcript.unwrap());
    }

    #[test]
    fn err_response_constructor_carries_typed_code() {
        let resp = err_response(
            "req-x",
            HostSignerErrorCode::KeyUnavailable,
            "key file missing",
        );
        match resp {
            SignResponse::Err { code, .. } => {
                assert_eq!(code, HostSignerErrorCode::KeyUnavailable);
            }
            _ => panic!("expected Err"),
        }
    }

    fn sign_topology_bytes(bytes: Vec<u8>, keystore: &Keystore) -> SignResponse {
        dispatch_local(
            &SignRequest::SignTopology {
                bytes,
                request_id: "topology-fixture".into(),
            },
            keystore,
        )
    }

    #[test]
    fn a_canonical_topology_is_signed_and_verifies_as_a_signed_topology() {
        use mvm_contract::plan::topology::{SignatureSuite, SignedTopology, verify_topology};
        let topology = crate::topology_admission::tests::topology(1);
        let payload = serde_json::to_vec(&topology).unwrap();
        let keystore = Keystore::generate();
        let SignResponse::Ok {
            sig_alg, signature, ..
        } = sign_topology_bytes(payload.clone(), &keystore)
        else {
            panic!("a canonical topology is signed");
        };
        assert_eq!(sig_alg, mvm_core::security::SIG_ALG_ED25519);
        let signed = SignedTopology {
            sig_alg: SignatureSuite::Ed25519,
            signed: mvm_contract::protocol::signing::SignedPayload {
                payload,
                signature,
                signer_id: "host".into(),
            },
        };
        assert_eq!(
            verify_topology(&signed, &[("host", &keystore.verifying_key())]).unwrap(),
            topology
        );
    }

    #[test]
    fn anything_but_a_canonical_well_formed_ed25519_topology_is_refused() {
        use mvm_contract::plan::topology::SignatureSuite;
        let topology = crate::topology_admission::tests::topology(1);
        let mut unsorted = topology.clone();
        unsorted.units.reverse();
        let mut hybrid = topology.clone();
        hybrid.suite.signature = SignatureSuite::Ed25519MlDsa65;
        let cases = [
            Vec::new(),
            serde_json::to_vec_pretty(&topology).unwrap(),
            serde_json::to_vec(&unsorted).unwrap(),
            serde_json::to_vec(&hybrid).unwrap(),
            core_plan_payload(),
        ];
        let keystore = Keystore::generate();
        for bytes in cases {
            match sign_topology_bytes(bytes, &keystore) {
                SignResponse::Err { code, message, .. } => {
                    assert_eq!(code, HostSignerErrorCode::InvalidRequest);
                    assert_eq!(message, "invalid topology payload");
                }
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
    }
}
