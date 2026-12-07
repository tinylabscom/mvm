//! The DevOnly `guest.*` methods against a sealed machine, through the real
//! local operations and the authenticated wire. The agent end applies the
//! production profile classification to whatever request arrives.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;

use ed25519_dalek::SigningKey;
use mvm_agentd::vsock::{
    AuthenticatedSession, GuestRequest, GuestResponse, protocol_hello_response,
};
use mvm_core::security::AgentProfile;
use mvm_core::util::test_env::TestEnv;

use super::*;
use crate::status::MVM_HOSTLIB_BACKEND;

const MACHINE: &str = "sealed";

fn serve(mut stream: UnixStream, host: &SigningKey, refused: &mpsc::Sender<String>) {
    let mut connect_line = String::new();
    // A one-byte buffer, so nothing past the line is consumed.
    BufReader::with_capacity(1, &stream)
        .read_line(&mut connect_line)
        .expect("CONNECT line");
    writeln!(stream, "OK 0").expect("CONNECT reply");
    let guest = SigningKey::from_bytes(&[9; 32]);
    let mut session =
        AuthenticatedSession::guest(&mut stream, guest, &host.verifying_key()).expect("handshake");
    while let Ok(request) = session.read::<GuestRequest>(&mut stream) {
        let response = match &request {
            GuestRequest::ProtocolHello {
                host_protocol_version,
                min_supported_version,
                host_version,
                requested_capabilities,
            } => protocol_hello_response(
                *host_protocol_version,
                *min_supported_version,
                host_version,
                requested_capabilities,
            ),
            other if !other.allowed_in(AgentProfile::SealedProd) => {
                refused
                    .send(other.verb_name().to_string())
                    .expect("record the refusal");
                GuestResponse::UnsupportedInProfile {
                    profile: AgentProfile::SealedProd,
                    verb: other.verb_name().to_string(),
                }
            }
            _ => GuestResponse::Error {
                message: "the sealed fixture serves no operation".into(),
            },
        };
        if session.write(&mut stream, &response).is_err() {
            return;
        }
    }
}

#[test]
fn dev_only_guest_methods_are_refused_by_a_sealed_machine() {
    // A short root: a Unix socket path has about a hundred bytes.
    let home = tempfile::tempdir_in("/tmp").expect("home");
    let mut env = TestEnv::new();
    env.isolate_mvm_home(home.path());

    let host = SigningKey::from_bytes(&[7; 32]);
    let keys = mvm_core::config::mvm_keys_dir();
    std::fs::create_dir_all(&keys).expect("keys directory");
    let signer = keys.join("host-signer.ed25519");
    std::fs::write(&signer, host.to_bytes()).expect("host signer");
    std::fs::set_permissions(&signer, std::fs::Permissions::from_mode(0o600)).expect("mode");

    let runtime = mvm_core::config::mock_vms_dir()
        .join(MACHINE)
        .join("runtime");
    std::fs::create_dir_all(&runtime).expect("runtime directory");
    let listener = UnixListener::bind(runtime.join("v.sock")).expect("agent socket");
    let (refused_tx, refused) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            serve(stream.expect("accept"), &host, &refused_tx);
        }
    });

    for (method, mut request, verb) in [
        (FS_MKDIR, serde_json::json!({"path": "/d"}), "FsMkdir"),
        (
            FS_READ,
            serde_json::json!({"path": "/f", "length": 1}),
            "FsRead",
        ),
        (FS_REMOVE, serde_json::json!({"path": "/f"}), "FsRemove"),
        (
            FS_RENAME,
            serde_json::json!({"from": "/a", "to": "/b"}),
            "FsMove",
        ),
        (
            PROC_START,
            serde_json::json!({"argv": ["true"]}),
            "ProcStart",
        ),
        (
            PROC_STDIN,
            serde_json::json!({"token": "t", "data_b64": B64.encode(b"x")}),
            "ProcSendInput",
        ),
    ] {
        request["id"] = MACHINE.into();
        let outcome = dispatch(
            &LocalGuest,
            method,
            &serde_json::to_vec(&request).expect("request"),
        );
        let body: serde_json::Value = serde_json::from_slice(&outcome.body).expect("error body");
        assert_eq!(outcome.status, MVM_HOSTLIB_BACKEND, "{method}: {body}");
        let message = body["message"].as_str().expect("message");
        assert!(
            message.contains(verb) && message.contains("profile"),
            "{method}: {message}"
        );
        assert_eq!(
            refused.try_iter().collect::<Vec<_>>(),
            [verb],
            "{method} must reach the agent as {verb}"
        );
    }
}
