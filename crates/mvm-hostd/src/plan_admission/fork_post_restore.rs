//! The post-restore exchange a full-VM fork child completes before the fork
//! hands it back. A restored child runs on its parent's random state until its
//! guest confirms a reseed and a clock resync, so anything short of that fails
//! the fork.

use anyhow::{Context, Result};
use mvm_core::checkpoint::CheckpointMeta;
use mvm_core::protocol::vm_backend::VerbGrantEnvelope;
use mvm_core::util::cancel;
use mvm_runtime::vm::instance_snapshot::{
    POST_RESTORE_CLAIM_READY_TIMEOUT, VsockPostRestoreSignal, describe_missing_reseed,
    signal_post_restore,
};

/// The grant minted for `vm_name`, when its admission minted one.
fn read_grant_envelope_for(vm_name: &str) -> Option<VerbGrantEnvelope> {
    let path = mvm_core::config::vm_state_dir(vm_name).join("verb-grant.json");
    let bytes = std::fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn grant_predecessor_from_vm_name(vm_name: &str) -> Option<(String, mvm_core::plan::Nonce)> {
    let envelope = read_grant_envelope_for(vm_name)?;
    Some((
        envelope.grant.session_id,
        mvm_core::plan::Nonce::from_hex(&envelope.plan_nonce_hex).ok()?,
    ))
}

fn generation_token(parent: &CheckpointMeta) -> [u8; mvm_core::crypto::vmgenid::GENID_BYTES] {
    // Bound to the parent's recorded snapshot identity, not the child's name.
    mvm_core::crypto::vmgenid::fresh_generation_token(parent.meta_digest.as_str()).token
}

/// Hand a restored HVF child its generation token, and its grant when one was
/// minted, over the backend-agnostic vsock dispatcher.
pub(super) fn acknowledge_hvf(child: &str, parent: &CheckpointMeta) -> Result<()> {
    let outcome = signal_post_restore(
        child,
        &VsockPostRestoreSignal::for_resumed_child(
            generation_token(parent),
            read_grant_envelope_for(child),
        ),
        POST_RESTORE_CLAIM_READY_TIMEOUT,
    )
    .with_context(|| format!("sending PostRestore to '{child}'"))?;
    require_renewed(
        outcome.acknowledged,
        outcome.reseeded,
        outcome.clock_resynced,
        || describe_missing_reseed(outcome.reseed_shortfall, outcome.detail.as_deref()),
    )
}

/// The Firecracker form of [`acknowledge_hvf`], over the child's own vsock
/// socket. The child's grant also names the parent grant it succeeds.
pub(super) fn acknowledge_firecracker(child: &str, parent: &CheckpointMeta) -> Result<()> {
    let mut grant = read_grant_envelope_for(child);
    if let Some(grant) = grant.as_mut()
        && let Some((session_id, plan_nonce)) = grant_predecessor_from_vm_name(&parent.vm_name)
    {
        grant.predecessor_session_id = Some(session_id);
        grant.predecessor_plan_nonce_hex = Some(plan_nonce.as_hex().to_string());
    }
    let vm_dir = mvm_runtime::microvm::resolve_running_vm_dir(child)
        .with_context(|| format!("resolving VM dir for '{child}'"))?;
    let vsock = mvm_runtime::microvm::firecracker_vsock_uds_path(&vm_dir);
    renew_when_reachable(
        child,
        || mvm_agentd::vsock::ping_at(&vsock).unwrap_or(false),
        || {
            let host_epoch_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .context("reading host wall clock for fork PostRestore")?
                .as_secs();
            let reply = mvm_agentd::vsock::post_restore_with_grant_and_clock_at(
                &vsock,
                generation_token(parent),
                grant,
                Some(host_epoch_secs),
            )
            .with_context(|| format!("sending PostRestore to '{child}'"))?;
            require_firecracker_renewed(reply)
        },
    )
}

/// Run `renew` once `reachable` answers, within twenty seconds of asking.
fn renew_when_reachable(
    child: &str,
    reachable: impl Fn() -> bool,
    renew: impl FnOnce() -> Result<()>,
) -> Result<()> {
    const POLL_ATTEMPTS: u32 = 40; // 20 seconds max
    for _ in 0..POLL_ATTEMPTS {
        cancel::check()?;
        if reachable() {
            // Asked again: nothing more is sent to a child being given up.
            cancel::check()?;
            return renew();
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    anyhow::bail!("guest agent not reachable for '{child}' after fork restore")
}

fn require_firecracker_renewed(reply: mvm_agentd::vsock::PostRestoreReply) -> Result<()> {
    require_renewed(
        reply.acknowledged,
        reply.reseeded,
        reply.clock_resynced,
        || describe_missing_reseed(reply.reseed_shortfall, reply.detail.as_deref()),
    )
}

fn require_renewed(
    acknowledged: bool,
    reseeded: bool,
    clock_resynced: bool,
    shortfall: impl FnOnce() -> String,
) -> Result<()> {
    anyhow::ensure!(acknowledged, "guest did not acknowledge PostRestore");
    anyhow::ensure!(reseeded, "refusing the fork: {}", shortfall());
    anyhow::ensure!(
        clock_resynced,
        "guest acknowledged PostRestore without resynchronizing its wall clock"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_core::util::test_env::TestEnv;

    #[test]
    fn a_fork_requires_acknowledgement_reseed_and_a_resynced_clock() {
        use mvm_agentd::vsock::{PostRestoreReply, ReseedShortfall};
        let proven = PostRestoreReply {
            acknowledged: true,
            reseeded: true,
            clock_resynced: true,
            detail: None,
            reseed_shortfall: None,
        };
        assert!(require_firecracker_renewed(proven.clone()).is_ok());

        let helper_missing = PostRestoreReply {
            reseeded: false,
            detail: Some("restore reseed unavailable: no helper".into()),
            reseed_shortfall: Some(ReseedShortfall::HelperMissing),
            ..proven.clone()
        };
        let err = require_firecracker_renewed(helper_missing).unwrap_err();
        assert!(
            err.to_string().contains("rebuild the image") && err.to_string().contains("no helper"),
            "{err}"
        );

        let not_acknowledged = PostRestoreReply {
            acknowledged: false,
            reseeded: false,
            clock_resynced: false,
            ..proven.clone()
        };
        let err = require_firecracker_renewed(not_acknowledged).unwrap_err();
        assert!(err.to_string().contains("did not acknowledge"));

        let not_clock_resynced = PostRestoreReply {
            clock_resynced: false,
            ..proven
        };
        let err = require_firecracker_renewed(not_clock_resynced).unwrap_err();
        assert!(err.to_string().contains("wall clock"));
    }

    #[test]
    fn the_grant_and_its_predecessor_are_read_from_the_sidecar() {
        let mut env = TestEnv::new();
        let tmp = tempfile::tempdir().unwrap();
        env.isolate_mvm_home(tmp.path());
        assert!(read_grant_envelope_for("no-such-vm").is_none());

        let nonce = mvm_core::plan::Nonce::from_bytes([7u8; 16]);
        let envelope = VerbGrantEnvelope {
            pubkey_hex: "aa".repeat(32),
            plan_nonce_hex: nonce.as_hex().to_string(),
            predecessor_session_id: None,
            predecessor_plan_nonce_hex: None,
            grant: mvm_core::plan::VerbGrant {
                session_id: "parent-session".into(),
                plan_nonce: nonce.clone(),
                not_after: mvm_core::util::time::utc_timestamp_now()
                    .checked_add_secs(3600)
                    .unwrap(),
                verbs: vec![],
                drive: None,
                application_terminal: None,
                sig: vec![0u8; 64],
            },
        };
        let state_dir = mvm_core::config::vm_state_dir("granted");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(
            state_dir.join("verb-grant.json"),
            serde_json::to_vec(&envelope).unwrap(),
        )
        .unwrap();

        let read = read_grant_envelope_for("granted").expect("the sidecar reads back");
        assert_eq!(read.pubkey_hex, envelope.pubkey_hex);
        let (session_id, predecessor) =
            grant_predecessor_from_vm_name("granted").expect("a predecessor");
        assert_eq!(session_id, "parent-session");
        assert_eq!(predecessor, nonce);
    }

    #[test]
    fn an_interrupted_fork_stops_waiting_for_its_childs_agent() {
        let _owner = mvm_core::util::cancel::own();
        let interrupt = mvm_core::util::cancel::requester();
        let asked = std::cell::Cell::new(0);
        let error = renew_when_reachable(
            "child",
            || {
                asked.set(asked.get() + 1);
                if asked.get() == 1 {
                    interrupt(2);
                }
                false
            },
            || panic!("nothing is sent"),
        )
        .expect_err("interrupted");
        assert!(error.is::<mvm_core::util::cancel::Cancelled>(), "{error:#}");
        assert_eq!(asked.get(), 1);
    }

    #[test]
    fn a_post_restore_is_not_sent_once_the_fork_was_interrupted() {
        let _owner = mvm_core::util::cancel::own();
        let interrupt = mvm_core::util::cancel::requester();
        let sent = std::cell::Cell::new(false);
        renew_when_reachable(
            "child",
            || {
                interrupt(2);
                true
            },
            || {
                sent.set(true);
                Ok(())
            },
        )
        .expect_err("interrupted while the agent was being asked");
        assert!(!sent.get());
    }
}
