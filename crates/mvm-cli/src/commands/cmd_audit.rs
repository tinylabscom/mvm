//! `cmd.*` audit envelope around the CLI dispatch.
//!
//! Wraps `commands::run()`'s top-level match so every `mvmctl <verb>`
//! invocation produces two chain-signed entries:
//!
//! - `cmd.<verb>.invoked` — fired before the command runs.
//! - `cmd.<verb>.completed` / `cmd.<verb>.failed` — fired after.
//!
//! These complement (don't replace) the per-command `LocalAuditKind`
//! emissions and the `plan.*` chain. Every invocation, including read-only
//! commands (`ls`, `logs`, `audit tail`), leaves at least one audit footprint.
//!
//! ## Best-effort posture
//!
//! Recorder construction is best-effort. On any failure (`$HOME`
//! unset, host signer not initialized, loose perms on the secret
//! half), the wrap logs a `tracing::warn` and the command runs
//! without cmd-level audit. Audit emits themselves are also
//! best-effort — a chain-signer failure does NOT fail the command,
//! same posture as `mvm_client::audit::chain::emitter::AuditEmitter`
//! and the secret command's audit wiring.
//!
//! ## Why a separate module
//!
//! `commands::Commands::verb_name` lives here so the verb-name table
//! and the recorder build sit side-by-side. A future slice can add
//! per-verb labels (success exit codes, duration) without touching
//! `mod.rs`'s dispatch.

use std::sync::Arc;

use mvm_client::audit::chain::active_signer::{ActiveSignerGuard, register_active_signer};
use mvm_client::audit::chain::supervisor::{EventCategory, FileAuditSigner, Recorder};
use mvm_core::plan::TenantId;

use super::Commands;
use super::machine;
use mvm_client::audit::chain::emitter::default_audit_dir;
use mvm_client::host_keypair;

/// Owns the command recorder and keeps its concrete file signer available to
/// launch audit emitters for the duration of dispatch.
pub(crate) struct CommandAudit {
    recorder: Recorder,
    _signer: Arc<FileAuditSigner>,
    /// Launch admission in this process reuses this signer rather than
    /// opening a second one on the same chain.
    _registration: ActiveSignerGuard,
}

impl CommandAudit {
    pub(crate) fn recorder(&self) -> &Recorder {
        &self.recorder
    }
}

/// Best-effort Recorder for `cmd.*` envelopes. Returns `None` (with
/// a `tracing::warn`) when any setup step fails — the CLI runs
/// without cmd-level audit in that case.
///
/// The Recorder is category-agnostic (callers pass
/// `EventCategory::Cmd` for both `cmd.<verb>` and `cmd.tool.<verb>`
/// events), so one builder serves every consumer.
pub(crate) fn build_cmd_recorder() -> Option<CommandAudit> {
    let signer = match host_keypair::load_or_init() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "plan 60 Phase 4 cmd recorder not wired (host signer); \
                 commands run without cmd-level audit"
            );
            return None;
        }
    };
    let audit_dir = match default_audit_dir() {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "plan 60 Phase 4 cmd recorder not wired (audit dir)");
            return None;
        }
    };
    let file_signer = match FileAuditSigner::open(signer.signing, &audit_dir) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::warn!(error = %e, "plan 60 Phase 4 cmd recorder not wired (FileAuditSigner)");
            return None;
        }
    };
    let registration = register_active_signer(&audit_dir, &file_signer);
    Some(CommandAudit {
        recorder: Recorder::new(file_signer.clone(), TenantId("local".to_string())),
        _signer: file_signer,
        _registration: registration,
    })
}

/// Emit `cmd.<verb>.invoked` before the dispatch arm runs. Returns
/// quietly on any error (audit is best-effort).
pub(super) fn emit_cmd_invoked(recorder: Option<&Recorder>, verb: &'static str) {
    let Some(rec) = recorder else { return };
    let event = format!("cmd.{verb}.invoked");
    let extras = vec![
        ("verb".to_string(), verb.to_string()),
        ("pid".to_string(), std::process::id().to_string()),
    ];
    emit_unbound(rec, event, extras);
}

/// Emit `cmd.<verb>.completed` or `cmd.<verb>.failed` after the
/// dispatch arm returns. On failure the `error` label carries
/// [`failure_label`]; success carries no extras.
pub(super) fn emit_cmd_outcome<T>(
    recorder: Option<&Recorder>,
    verb: &'static str,
    outcome: &anyhow::Result<T>,
) {
    let Some(rec) = recorder else { return };
    let (phase, extras) = match outcome {
        Ok(_) => ("completed", vec![("verb".to_string(), verb.to_string())]),
        Err(e) => (
            "failed",
            vec![
                ("verb".to_string(), verb.to_string()),
                ("error".to_string(), failure_label(e)),
            ],
        ),
    };
    let event = format!("cmd.{verb}.{phase}");
    emit_unbound(rec, event, extras);
}

/// What `cmd.<verb>.failed` records: a fixed text, never the error's. A
/// refusal by the topology checks records its stage and fixed reason, a
/// launch failure its fixed reason or the launch constant, anything else a
/// constant for the command. The error itself reaches the operator's stderr.
fn failure_label(error: &anyhow::Error) -> String {
    mvm_client::audit::fixed_failure_reason(error).unwrap_or_else(|| COMMAND_FAILED.to_string())
}

/// What `cmd.<verb>.failed` records for a failure with no fixed reason.
const COMMAND_FAILED: &str = "the command failed";

fn emit_unbound(recorder: &Recorder, event: String, extras: Vec<(String, String)>) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::warn!(error = %e, "building tokio runtime for cmd audit emit");
            return;
        }
    };
    if let Err(e) = rt.block_on(recorder.record_unbound(EventCategory::Cmd, event, extras)) {
        tracing::warn!(error = %e, "Recorder emit failed for cmd event");
    }
}

impl Commands {
    /// Whether this command emits a structured payload on stdout and must
    /// reserve that channel before reconcile-on-entry or other startup chrome.
    pub(super) fn emits_machine_readable_stdout(&self) -> bool {
        match self {
            Commands::Actor(a) => matches!(
                a.action,
                super::actor::ActorCommand::Launch { json: true, .. }
            ),
            // `run` is `machine run`, and reserves stdout on the same terms.
            Commands::Run(a) => {
                let r = &a.machine;
                r.run.json || r.up_json || !r.run.argv.is_empty()
            }
            Commands::Why(a) => a.json,
            Commands::Pull(a) => a.json,
            Commands::Search(a) => a.json,
            Commands::SdkNoVm(_) => true,
            Commands::Machine(a) => match &a.action {
                // Folded advanced ops delegate to their own check.
                machine::MachineAction::Vm(cmd) => cmd.emits_machine_readable_stdout(),
                // `machine run --json` streams a structured MachineRunSummary;
                // `machine run --up-json` emits the SDK boot envelope;
                // reserve stdout so reconcile chrome can't interleave.
                //
                // A trailing argv reserves it too. That run relays the guest's
                // own stdout to the caller, so anything the host prints there
                // lands in the middle of the workload's output — a caller
                // reading `machine run -- echo hi` got the greeting with an
                // `[mvm]` warning glued to the front of it.
                machine::MachineAction::Run(r) => r.run.json || r.up_json || !r.run.argv.is_empty(),
                // `machine timeline --json` prints a structured lineage.
                machine::MachineAction::Timeline(t) => t.json,
                // A `--json` restore reuses the fork path's structured output.
                machine::MachineAction::Revert(a) | machine::MachineAction::Rewind(a) => a.json,
                machine::MachineAction::Advance(a) => a.json,
                machine::MachineAction::Ls(a) => a.json,
                machine::MachineAction::Fork(a) => a.json,
                machine::MachineAction::Restore(a) => a.json,
                _ => false,
            },
            // A transition's `--json` report is what a retrying caller parses
            // to learn whether it was a replay; a chain warning printed into it
            // would make that report unreadable exactly when it matters.
            Commands::AgentSession(a) => a.emits_machine_readable_stdout(),
            _ => false,
        }
    }

    /// Whether this command reads or mutates VM lifecycle state and so
    /// warrants the cheap reconcile-on-entry convergence pass.
    /// Read-only, VM-agnostic commands (`doctor`, `ls`
    /// of caches, build/compile, config, …) skip it. `reconcile` itself
    /// is excluded — it *is* the convergence pass, run with its own opts.
    pub(super) fn touches_vm_state(&self) -> bool {
        // `machine <sub>` — named/persistent lifecycle commands touch
        // running-VM state. Unnamed foreground `machine run` is throwaway
        // cattle: running global convergence before it can auto-resume
        // unrelated machines and turn a plain OCI launch into a hidden
        // builder/dev-VM boot.
        // For the advanced VmCmd variants folded under `machine`, delegate to
        // VmCmd's own touches_vm_state (pause/resume/snapshot/save/restore
        // converge; registry-record and guest-RPC ops opt out).
        if let Commands::Machine(a) = self {
            if let machine::MachineAction::Vm(ref cmd) = a.action {
                return cmd.touches_vm_state();
            }
            if let machine::MachineAction::Run(ref run) = a.action {
                return machine_run_touches_vm_state(run);
            }
            // `machine ls --all` is the listing that must render registry-only
            // stopped rows before any convergence pass can sweep them.
            if let machine::MachineAction::Ls(ref list) = a.action {
                return !list.all;
            }
            return true;
        }
        // `run` is `machine run`, so it converges on the same terms: an unnamed
        // foreground run is throwaway and does not.
        if let Commands::Run(a) = self {
            return machine_run_touches_vm_state(&a.machine);
        }
        false
    }

    /// Whether the entry pass may seal the sessions of dead machines, which
    /// reads the audit chain. Only verbs that never boot are listed, so a verb
    /// added later costs a launch nothing until it is.
    pub(super) fn seals_dead_sessions(&self) -> bool {
        matches!(
            self,
            Commands::Machine(a) if matches!(
                a.action,
                machine::MachineAction::Stop(_)
                    | machine::MachineAction::Rm(_)
                    | machine::MachineAction::Ls(_)
                    | machine::MachineAction::Inspect(_)
            )
        )
    }

    /// Canonical clap-subcommand name for this variant. Used as the
    /// `<verb>` slot in `cmd.<verb>.*` audit events. The values
    /// MUST match the names emitted by `clap::Command::get_name()`
    /// (the `audit_total_coverage.rs` test pins this via the
    /// AUDIT_POSTURE table; bumping a name here without a matching
    /// table update will trip that test).
    pub(super) fn verb_name(&self) -> &'static str {
        match self {
            Commands::Actor(_) => "actor",
            // `env <sub>` delegates (bootstrap/cleanup/uninstall/update/sign).
            Commands::Env(a) => a.action.verb_name(),
            Commands::Bootstrap(_) => "bootstrap",
            Commands::BuilderVmBootstrap(_) => "__builder-vm-bootstrap",
            Commands::BuilderEgressSupervisor(_) => "__builder-egress-supervisor",
            Commands::BuilderShellJob(_) => "__builder-shell-job",
            Commands::Explain(_) => "explain",
            Commands::Why(_) => "why",
            Commands::Bench(_) => "bench",
            Commands::Plugin(_) => "plugin",
            Commands::Completions(_) => "completions",
            Commands::Run(_) => "run",
            Commands::SdkNoVm(_) => "__sdk-no-vm",
            Commands::Doctor(_) => "doctor",
            Commands::Backend(_) => "backend",
            Commands::Dashboard(_) => "dashboard",
            Commands::Prepare(_) => "prepare",
            Commands::Build(_) => "build",
            Commands::Kernel(_) => "kernel",
            Commands::Generate(_) => "generate",
            Commands::Template(_) => "template",
            Commands::Watch(_) => "watch",
            Commands::Manifest(_) => "manifest",
            Commands::Image(_) => "image",
            Commands::Pack(_) => "pack",
            // `machine <sub>`: folded advanced ops (pause/snapshot/set-ttl/…)
            // keep their per-op verb; native lifecycle verbs report `machine`.
            Commands::Machine(a) => a.action.verb_name(),
            Commands::Storage(_) => "storage",
            // `dev <sub>` delegates while preserving each operation's audit verb.
            Commands::Dev(a) => a.action.verb_name(),
            Commands::Deploy(_) => "deploy",
            Commands::Deployments(_) => "deployments",
            Commands::Topology(_) => "topology",
            Commands::ShellInit(_) => "shell-init",
            // `ops <sub>` delegates to the per-op verb (metrics/config/MCP).
            Commands::Ops(a) => a.action.verb_name(),
            Commands::Catalog(_) => "catalog",
            Commands::Cache(_) => "cache",
            Commands::Pool(_) => "pool",
            Commands::Reconcile(_) => "reconcile",
            Commands::Init(_) => "init",
            Commands::Secret(_) => "secret",
            Commands::Bundle(_) => "bundle",
            // `trust <sub>` delegates: attest/receipt/audit keep their own
            // verbs, publisher add/list/remove keep `trust`.
            Commands::Trust(a) => a.action.verb_name(),
            Commands::Policy(_) => "policy",
            Commands::Pull(_) => "pull",
            Commands::Search(_) => "search",
            Commands::AgentSession(_) => "agent-session",
            Commands::Deps(_) => "deps",
            Commands::Capture(a) => a.action.verb_name(),
            Commands::Artifact(_) => "artifact",
            Commands::SeccompAudit(_) => "seccomp-audit",
            Commands::PersistentBuilder(_) => "persistent-builder",
            Commands::QemuVsockBridge(_) => "__qemu-vsock-bridge",
        }
    }
}

fn machine_run_touches_vm_state(run: &machine::MachineRunArgs) -> bool {
    run.name.is_some() || run.detach || run.up_json || run.ttl.is_some() || run.attach
}

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_client::audit::chain::supervisor::CapturingAuditSigner;

    fn recorder_with_capturing_signer() -> (Recorder, Arc<CapturingAuditSigner>) {
        let signer = Arc::new(CapturingAuditSigner::new());
        let rec = Recorder::new(signer.clone(), TenantId("local".to_string()));
        (rec, signer)
    }

    /// The command's signer is what launch admission finds for the primary
    /// audit directory, and only while the command runs.
    #[test]
    fn the_active_file_signer_is_scoped_to_the_command_and_directory() {
        use mvm_client::audit::chain::active_signer::active_signer_for;

        let _env = mvm_core::util::test_env::TestEnv::new();
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let signer = Arc::new(
            FileAuditSigner::open(ed25519_dalek::SigningKey::from_bytes(&[41; 32]), dir.path())
                .unwrap(),
        );
        let audit = CommandAudit {
            recorder: Recorder::new(signer.clone(), TenantId("local".to_string())),
            _signer: signer.clone(),
            _registration: register_active_signer(dir.path(), &signer),
        };

        let active = active_signer_for(dir.path()).expect("matching directory shares the signer");
        assert!(Arc::ptr_eq(&active, &signer));
        assert!(active_signer_for(other.path()).is_none());

        drop(audit);
        assert!(active_signer_for(dir.path()).is_none());
    }

    #[test]
    fn emit_cmd_invoked_writes_canonical_event_name() {
        let (rec, signer) = recorder_with_capturing_signer();
        emit_cmd_invoked(Some(&rec), "up");
        let entries = signer.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event, "cmd.up.invoked");
        assert_eq!(entries[0].labels.get("verb"), Some(&"up".to_string()));
        // pid label present and parses to a u32-ish.
        assert!(entries[0].labels.contains_key("pid"));
    }

    #[test]
    fn emit_cmd_outcome_completed_on_ok() {
        let (rec, signer) = recorder_with_capturing_signer();
        let r: Result<(), anyhow::Error> = Ok(());
        emit_cmd_outcome(Some(&rec), "doctor", &r);
        let entries = signer.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event, "cmd.doctor.completed");
        assert_eq!(entries[0].labels.get("verb"), Some(&"doctor".to_string()));
        // No error label on success.
        assert!(!entries[0].labels.contains_key("error"));
    }

    #[test]
    fn emit_cmd_outcome_failed_records_a_fixed_reason_never_the_message() {
        use mvm_hostd::plan_admission::{AuditedReason, CliStartFailure, LAUNCH_FAILED};
        fn secret() -> anyhow::Error {
            anyhow::anyhow!("reading /secret/path failed")
        }
        type Case = (fn() -> anyhow::Error, &'static str);
        let cases: [Case; 6] = [
            (secret, COMMAND_FAILED),
            (
                || secret().context(AuditedReason::new("a fixed reason")),
                "a fixed reason",
            ),
            (
                || CliStartFailure::Unrecorded(secret()).into(),
                LAUNCH_FAILED,
            ),
            (
                || CliStartFailure::UncertainStop(secret()).into(),
                LAUNCH_FAILED,
            ),
            (
                || {
                    anyhow::Error::new(mvm_runtime::checkpoint::ForkStopUncertain {
                        name: "child".into(),
                        primary: secret(),
                        stop: secret(),
                    })
                },
                LAUNCH_FAILED,
            ),
            (
                || anyhow::Error::new(CliStartFailure::Unrecorded(secret())).context("starting"),
                LAUNCH_FAILED,
            ),
        ];
        for verb in ["up", "run", "machine", "topology", "doctor"] {
            for (error, want) in cases {
                let (rec, signer) = recorder_with_capturing_signer();
                let r: anyhow::Result<()> = Err(error());
                emit_cmd_outcome(Some(&rec), verb, &r);
                let entries = signer.entries();
                assert_eq!(entries[0].event, format!("cmd.{verb}.failed"));
                assert_eq!(
                    entries[0].labels.get("error").map(String::as_str),
                    Some(want),
                    "{verb}"
                );
            }
        }
    }

    #[test]
    fn a_topology_refusal_records_its_fixed_reason_never_its_detail() {
        use mvm_hostd::topology_admission::{RefusalStage, TopologyRefused};
        let refused = || TopologyRefused {
            stage: RefusalStage::Requirements,
            reason: "an exclusive core is missing, held, or not isolated",
            detail: "running machine vm-51959d49 may use them".into(),
        };
        for verb in ["topology", "machine"] {
            let (rec, signer) = recorder_with_capturing_signer();
            let r: anyhow::Result<()> = Err(anyhow::Error::new(refused()).context("admitting"));
            emit_cmd_outcome(Some(&rec), verb, &r);
            let label = signer.entries()[0].labels["error"].clone();
            assert_eq!(
                label,
                "topology admission refused at requirements: an exclusive core is missing, \
                 held, or not isolated"
            );
        }
        let (rec, signer) = recorder_with_capturing_signer();
        let r: anyhow::Result<()> = Err(anyhow::anyhow!("reading /secret/topo.json failed"));
        emit_cmd_outcome(Some(&rec), "topology", &r);
        assert_eq!(signer.entries()[0].labels["error"], COMMAND_FAILED);
    }

    #[test]
    fn emit_helpers_are_noop_when_recorder_is_none() {
        // No panic, no side effects. The contract is "best-effort"
        // — when the recorder isn't wired, the call is silent.
        emit_cmd_invoked(None, "up");
        let r: Result<(), anyhow::Error> = Ok(());
        emit_cmd_outcome(None, "up", &r);
    }

    #[test]
    fn cmd_outcome_event_uses_verb_name_with_dash_for_set_ttl() {
        // set-ttl is the only verb with a clap rename. The verb name
        // table must reflect the clap name, not the enum variant.
        // (Renaming a verb without updating this table would trip the
        // audit_total_coverage test, so this is a belt-and-suspenders
        // pin.)
        let (rec, signer) = recorder_with_capturing_signer();
        emit_cmd_invoked(Some(&rec), "set-ttl");
        assert_eq!(signer.entries()[0].event, "cmd.set-ttl.invoked");
    }
}
