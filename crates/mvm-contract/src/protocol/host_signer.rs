//! Host-key signing requests.
//!
//! A caller asks the resident signer helper (`mvm-signer-helper`) to sign
//! with the host signer key by wrapping a [`SignRequest`] in the helper's
//! `SignHost` request; the helper answers with a [`SignResponse`].
//!
//! The wire envelope is intentionally **different** from the broker's
//! `ServiceCall`. It is not a `ServiceHandler`-shaped multiplexer: it
//! carries a small fixed verb set (`sign_plan`, `sign_topology`,
//! `sign_telemetry_handshake`).
//! Keeping the wire shape distinct from `ServiceCall` makes the parser
//! surface smaller and the audit-log boundary clearer.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::policy::security::{SessionHello, SessionHelloAck};

/// The two public handshake messages whose canonical tuple the host confirms.
/// The signer validates the telemetry namespace, its own host identity, bounded
/// fields and the guest proof before signing. This is not an opaque-byte verb.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryHandshake {
    /// Host challenge and ephemeral public key.
    pub hello: SessionHello,
    /// Guest challenge, ephemeral public key and proof of key possession.
    pub ack: SessionHelloAck,
}

// ============================================================================
// SignRequest — caller → signer helper
// ============================================================================

/// What the caller is asking the signer helper to sign with the host key.
///
/// `SignPlan` carries size-bounded `ExecutionPlan` bytes. The signer helper checks
/// the supported schema, content ID and exact current `serde_json` signing
/// encoding before signing the original bytes. This encoding differs from the
/// content ID's `Value` encoding. These checks do not independently authorize
/// the principal or admit the plan's policy; the keystore primitive stays opaque.
/// `SignTelemetryHandshake` instead carries typed public messages whose
/// service domain, field bounds and guest proof must pass validation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignRequest {
    /// Sign an `ExecutionPlan`. The supervisor's admission ceremony
    /// calls this once per workload.
    SignPlan {
        /// Canonical plan bytes. The supervisor is the sole caller and
        /// has its own validity-window check before calling.
        bytes: Vec<u8>,
        /// Supervisor-set request id, echoed back in the response so the
        /// supervisor can correlate async signs.
        request_id: String,
    },
    /// Sign a deployment topology. The signer refuses bytes that are not the
    /// canonical encoding of a structurally valid topology under a suite it
    /// can sign, so this verb cannot be used to sign a plan or arbitrary data.
    SignTopology {
        /// The topology's canonical JSON, the bytes its signature covers.
        bytes: Vec<u8>,
        /// Caller-set correlation id, echoed by the signer.
        request_id: String,
    },
    /// Sign only a validated telemetry handshake, without releasing the host key
    /// to the collector. Registration and endpoint ownership remain host duties.
    SignTelemetryHandshake {
        /// Closed, structurally validated handshake messages.
        handshake: Box<TelemetryHandshake>,
        /// Host-selected correlation id, echoed by the signer.
        request_id: String,
    },
}

impl SignRequest {
    pub fn request_id(&self) -> &str {
        match self {
            SignRequest::SignPlan { request_id, .. }
            | SignRequest::SignTopology { request_id, .. }
            | SignRequest::SignTelemetryHandshake { request_id, .. } => request_id,
        }
    }
}

// ============================================================================
// SignResponse — signer helper → caller
// ============================================================================

/// The response. `Ok` carries the signature bytes + the public key the
/// caller should use to verify. `Err` carries a typed code so callers can branch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignResponse {
    Ok {
        request_id: String,
        /// Signature algorithm — one of [`crate::policy::security::SIG_ALG_ED25519`]
        /// or [`crate::policy::security::SIG_ALG_ECDSA_P256`]. Future PQC schemes assign new
        /// constants without a wire-format hard fork.
        sig_alg: u8,
        /// Raw signature bytes (length depends on `sig_alg`: 64 for
        /// Ed25519, 64-72 for ECDSA-P256 DER).
        signature: Vec<u8>,
        /// Host-signer public key bytes (the supervisor caches this at
        /// subprocess boot and re-verifies per call to detect mid-flight
        /// rotation).
        signer_pubkey: Vec<u8>,
    },
    Err {
        request_id: String,
        code: HostSignerErrorCode,
        message: String,
    },
}

impl SignResponse {
    pub fn request_id(&self) -> &str {
        match self {
            SignResponse::Ok { request_id, .. } | SignResponse::Err { request_id, .. } => {
                request_id
            }
        }
    }
}

// ============================================================================
// HostSignerErrorCode
// ============================================================================

/// Typed host-signer error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSignerErrorCode {
    /// Subprocess is still loading the key (e.g. waiting on TPM init).
    /// Caller should retry; supervisor should not pass this through
    /// as a permanent failure.
    NotReady,
    /// Request envelope didn't pass schema gate (length, field
    /// validation).
    InvalidRequest,
    /// Key material is unavailable — TPM unreachable, enclave error, or
    /// (software-fallback path) the in-memory key was never
    /// initialised. Caller treats as fatal for the current request;
    /// retry is doomed.
    KeyUnavailable,
    /// HW enclave returned an error (only emitted on the enclave
    /// path; the software path never sets this). Carries the
    /// enclave's error category in the message string for forensics.
    EnclaveError,
    /// Catch-all. Never carries request-content bytes in the message
    /// (redaction discipline).
    InternalError,
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::policy::security::{SIG_ALG_ECDSA_P256, SIG_ALG_ED25519};

    #[test]
    fn sign_plan_request_roundtrips() {
        let req = SignRequest::SignPlan {
            bytes: b"canonical-plan-bytes".to_vec(),
            request_id: "req-001".to_string(),
        };
        let json = serde_json::to_vec(&req).unwrap();
        let parsed: SignRequest = serde_json::from_slice(&json).unwrap();
        assert_eq!(parsed, req);
        assert_eq!(parsed.request_id(), "req-001");
    }

    #[test]
    fn sign_request_rejects_unknown_verb() {
        let bad = serde_json::json!({
            "verb": "sign_arbitrary",
            "bytes": [1, 2, 3],
            "request_id": "x",
        });
        assert!(serde_json::from_value::<SignRequest>(bad).is_err());
    }

    #[test]
    fn sign_request_rejects_unknown_fields() {
        let bad = serde_json::json!({
            "verb": "sign_plan",
            "bytes": [],
            "request_id": "x",
            "side_channel": "data",
        });
        let err = serde_json::from_value::<SignRequest>(bad).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn sign_response_ok_roundtrips_with_ed25519_alg() {
        let resp = SignResponse::Ok {
            request_id: "req-001".into(),
            sig_alg: SIG_ALG_ED25519,
            signature: vec![0u8; 64],
            signer_pubkey: vec![1u8; 32],
        };
        let json = serde_json::to_vec(&resp).unwrap();
        let parsed: SignResponse = serde_json::from_slice(&json).unwrap();
        assert_eq!(parsed, resp);
    }

    #[test]
    fn sign_response_ok_accepts_ecdsa_p256_alg() {
        // The byte is reserved today; the host-signer rejects it on
        // the verify side until the Secure Enclave path is wired. But
        // the envelope itself round-trips so the wire surface is stable
        // across the software → enclave transition.
        let resp = SignResponse::Ok {
            request_id: "req-w8".into(),
            sig_alg: SIG_ALG_ECDSA_P256,
            signature: vec![0u8; 72],
            signer_pubkey: vec![1u8; 65],
        };
        let json = serde_json::to_vec(&resp).unwrap();
        let parsed: SignResponse = serde_json::from_slice(&json).unwrap();
        assert_eq!(parsed, resp);
    }

    #[test]
    fn sign_response_err_roundtrips_with_typed_code() {
        let resp = SignResponse::Err {
            request_id: "req-001".into(),
            code: HostSignerErrorCode::NotReady,
            message: "TPM still initialising".into(),
        };
        let json = serde_json::to_vec(&resp).unwrap();
        let parsed: SignResponse = serde_json::from_slice(&json).unwrap();
        assert_eq!(parsed, resp);
    }

    #[test]
    fn host_signer_error_codes_use_stable_snake_case() {
        for (code, expected) in [
            (HostSignerErrorCode::NotReady, "\"not_ready\""),
            (HostSignerErrorCode::InvalidRequest, "\"invalid_request\""),
            (HostSignerErrorCode::KeyUnavailable, "\"key_unavailable\""),
            (HostSignerErrorCode::EnclaveError, "\"enclave_error\""),
            (HostSignerErrorCode::InternalError, "\"internal_error\""),
        ] {
            let s = serde_json::to_string(&code).unwrap();
            assert_eq!(s, expected);
        }
    }
}
