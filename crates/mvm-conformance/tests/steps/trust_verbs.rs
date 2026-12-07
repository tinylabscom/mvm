//! Fixtures for the host trust verbs: keys, instruction files, attestation
//! reports and signed run receipts, all staged in the scenario's scratch
//! directory and signed with real Ed25519 keys.

use std::path::{Path, PathBuf};

use cucumber::given;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::world::CliWorld;

fn scratch(world: &CliWorld) -> &Path {
    world
        .scratch_dir
        .as_ref()
        .expect("`Given a scratch working directory` must run before this step")
        .path()
}

fn home(world: &CliWorld) -> &Path {
    world
        .isolated_home
        .as_ref()
        .expect("`Given an isolated mvm home` must run before this step")
        .path()
}

fn staged(world: &CliWorld, rel: &str) -> PathBuf {
    let path = scratch(world).join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create fixture parent directory");
    }
    path
}

fn key_from_seed(seed: i64) -> SigningKey {
    SigningKey::from_bytes(&[u8::try_from(seed).expect("seed fits a byte"); 32])
}

/// RFC 4648 base64 with padding, the encoding the receipt signature uses.
fn base64_standard(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(
                    ALPHABET[((group >> (18 - 6 * i)) & 63) as usize],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[given(expr = "a file {string} in the scratch directory containing {string}")]
fn file_with_content(world: &mut CliWorld, rel: String, content: String) {
    std::fs::write(staged(world, &rel), content.replace("\\n", "\n")).expect("write fixture file");
}

#[given(expr = "a file {string} in the isolated mvm home containing {string}")]
fn home_file_with_content(world: &mut CliWorld, rel: String, content: String) {
    let path = home(world).join(rel);
    std::fs::create_dir_all(path.parent().expect("a home-relative file has a parent"))
        .expect("create fixture parent directory");
    std::fs::write(path, content.replace("\\n", "\n")).expect("write fixture file");
}

#[given(expr = "a {int} byte file {string} in the scratch directory")]
fn file_of_length(world: &mut CliWorld, length: usize, rel: String) {
    std::fs::write(staged(world, &rel), vec![0u8; length]).expect("write fixture file");
}

/// 32 bytes that are not a point on the curve, so the length check passes and
/// the decode check is the one that refuses.
#[given(expr = "a 32 byte file {string} that is not an Ed25519 point in the scratch directory")]
fn non_point_public_key(world: &mut CliWorld, rel: String) {
    let mut bytes = [0xffu8; 32];
    bytes[0] = 2;
    std::fs::write(staged(world, &rel), bytes).expect("write fixture file");
}

#[given(expr = "the raw public key of Ed25519 seed {int} in {string} in the scratch directory")]
fn public_key_file(world: &mut CliWorld, seed: i64, rel: String) {
    std::fs::write(
        staged(world, &rel),
        key_from_seed(seed).verifying_key().to_bytes(),
    )
    .expect("write public key fixture");
}

#[given(expr = "the raw secret key of Ed25519 seed {int} in {string} in the scratch directory")]
fn secret_key_file(world: &mut CliWorld, seed: i64, rel: String) {
    std::fs::write(staged(world, &rel), key_from_seed(seed).to_bytes())
        .expect("write secret key fixture");
}

#[given("the trust store directory is a dangling link")]
fn dangling_trust_store(world: &mut CliWorld) {
    std::os::unix::fs::symlink(
        "/nonexistent/mvm-trust-store",
        home(world).join("trusted-publishers"),
    )
    .expect("link the trust store to nowhere");
}

#[given("the host attestation identity secret is readable by other users")]
fn loosen_identity_secret(world: &mut CliWorld) {
    use std::os::unix::fs::PermissionsExt;
    let secret = home(world).join("attestation/identity.ed25519");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644))
        .expect("loosen the identity secret mode");
}

/// The signed payload travels as a byte array, so a forged field is a change
/// to the decoded bytes that leaves the original signature in place.
#[given(expr = "the attestation report {string} in the scratch directory carries a forged nonce")]
fn forge_attestation_nonce(world: &mut CliWorld, rel: String) {
    let path = scratch(world).join(rel);
    let mut report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read report")).expect("parse report");
    let payload: Vec<u8> = report["payload"]
        .as_array()
        .expect("payload byte array")
        .iter()
        .map(|b| u8::try_from(b.as_u64().expect("byte")).expect("byte"))
        .collect();
    let text = String::from_utf8(payload).expect("payload is JSON text");
    let marker = "\"nonce_hex\":\"";
    let at = text.find(marker).expect("payload names a nonce") + marker.len();
    let mut forged = text.into_bytes();
    forged[at] = if forged[at] == b'0' { b'1' } else { b'0' };
    report["payload"] = serde_json::json!(forged);
    std::fs::write(
        &path,
        serde_json::to_vec(&report).expect("serialize report"),
    )
    .expect("write forged report");
}

/// The receipt verifier re-serializes the parsed payload and checks the
/// signature over those bytes, so the payload is written in the field order the
/// product serializes.
#[given(
    expr = "a run receipt {string} signed by Ed25519 seed {int} with exit code {int} in the scratch directory"
)]
fn signed_run_receipt(world: &mut CliWorld, rel: String, seed: i64, exit_code: i64) {
    let signing = key_from_seed(seed);
    let digest = sha256_hex(b"");
    let payload = format!(
        concat!(
            r#"{{"schema_version":1,"receipt_id":"receipt-bdd","recorded_at":"2026-05-14T00:00:00Z","#,
            r#""invocation":{{"manifest":null,"image":"alpine","cpus":1,"memory":"256M","profile":"standard","#,
            r#""network_posture":"deny-all","egress_enforcement":"none","#,
            r#""command":{{"kind":"inline","argv_len":1,"argv_sha256":"{digest}"}},"#,
            r#""env_keys":[],"mounts":[],"timeout_secs":30}},"#,
            r#""outcome":{{"exit_code":{exit},"success":{ok},"stdout_sha256":"{digest}","stderr_sha256":"{digest}","stdout_bytes":0,"stderr_bytes":0}}}}"#,
        ),
        digest = digest,
        exit = exit_code,
        ok = exit_code == 0,
    );
    let signature = signing.sign(payload.as_bytes());
    let receipt = format!(
        r#"{{"payload":{payload},"signature":{{"algorithm":"ed25519","signer_id":"host:bdd","public_key_sha256":"{key}","signature_base64":"{sig}"}}}}"#,
        key = sha256_hex(&signing.verifying_key().to_bytes()),
        sig = base64_standard(&signature.to_bytes()),
    );
    std::fs::write(staged(world, &rel), receipt).expect("write receipt fixture");
}

#[given(expr = "the run receipt {string} in the scratch directory is rewritten to exit code {int}")]
fn rewrite_receipt_exit_code(world: &mut CliWorld, rel: String, exit_code: i64) {
    let path = scratch(world).join(rel);
    let text = std::fs::read_to_string(&path).expect("read receipt");
    let rewritten = text.replacen("\"exit_code\":0", &format!("\"exit_code\":{exit_code}"), 1);
    assert_ne!(text, rewritten, "the receipt names exit code 0 to rewrite");
    std::fs::write(&path, rewritten).expect("write rewritten receipt");
}
