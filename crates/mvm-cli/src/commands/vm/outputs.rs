//! `--output HOST_DIR:/GUEST[:SIZE[:MAX_ENTRIES]]` on a transient run.
//!
//! Before boot, each output gets a fresh ext4 image in a private scratch
//! directory, attached writable at the guest path through the same disk-volume
//! path `--mount HOST:/GUEST:SIZE:rw` uses — so it is flushed before teardown
//! and named in the signed plan's host-fs grants like any other disk. The grant
//! itself (destination and bounds) rides in the plan's `outputs`.
//!
//! After the workload exits and its VM is gone, the host reads each image and
//! collects it under the bounds the *admitted plan* carries, then records the
//! result as a chain-signed `plan.outputs` entry. The guest is never asked for
//! anything: the image is the whole interface.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use mvm_client::output_audit::{OutputOutcome, OutputRecord};
use mvm_core::plan::OutputGrant;
use mvm_core::vm_backend::{VmVolume, VmVolumeKind};

use crate::ui;
use mvm_client::admission::{AuditContinuation, CliAdmission};

const MIB: u64 = 1024 * 1024;

/// Disk capacity for an output whose byte bound is `max_bytes`, in MiB.
///
/// ext4 spends part of any image on its own metadata, so a disk sized exactly
/// to the bound could not hold a workload that stays inside it. The headroom
/// means the byte bound — checked on the host, with a message naming it — is
/// what refuses an oversized result, rather than a full disk the workload may
/// or may not notice.
fn disk_capacity_mib(max_bytes: u64) -> u64 {
    let bound = max_bytes.div_ceil(MIB);
    bound + (bound / 4).max(16)
}

/// Whether two guest mount points would shadow one another.
fn guest_paths_overlap(a: &str, b: &str) -> bool {
    Path::new(a).starts_with(b) || Path::new(b).starts_with(a)
}

struct PreparedOutput {
    grant: OutputGrant,
    image: PathBuf,
}

/// The outputs one transient run grants, with their scratch images.
///
/// Drop removes scratch only when no uncertain backend stop was reported.
pub(super) struct PreparedOutputs {
    outputs: Vec<PreparedOutput>,
    _scratch: Option<tempfile::TempDir>,
    retain_scratch: std::cell::Cell<bool>,
}

impl Drop for PreparedOutputs {
    fn drop(&mut self) {
        if self.retain_scratch.get()
            && let Some(scratch) = self._scratch.take()
        {
            let path = scratch.keep();
            tracing::warn!(path = %path.display(), "retained output disks after uncertain stop");
        }
    }
}

impl PreparedOutputs {
    /// Parse and check every `--output`, refusing before boot anything that
    /// could not be collected afterwards: a malformed spec, an unusable
    /// destination, two outputs sharing a destination, or a guest path that
    /// overlaps another output or a `--mount`.
    pub(super) fn prepare(outputs: &[String], mounts: &[String]) -> Result<Self> {
        if outputs.is_empty() {
            return Ok(Self {
                outputs: Vec::new(),
                _scratch: None,
                retain_scratch: std::cell::Cell::new(false),
            });
        }
        let mount_guests = mounts
            .iter()
            .map(|raw| {
                super::shared::parse_volume_spec(raw).map(|spec| match spec {
                    super::shared::VolumeSpec::DirShare { guest_mount, .. } => guest_mount,
                    super::shared::VolumeSpec::Disk { guest, .. } => guest,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let mut grants: Vec<OutputGrant> = Vec::with_capacity(outputs.len());
        for raw in outputs {
            let spec = super::shared::parse_output_spec(raw)?;
            if let Some(mount) = mount_guests
                .iter()
                .find(|mount| guest_paths_overlap(mount, &spec.guest))
            {
                anyhow::bail!(
                    "--output '{raw}' overlaps the --mount at {mount}; an output needs a guest \
                     directory of its own"
                );
            }
            let destination = super::shared::resolve_output_destination(&spec.host_dir)?;
            let host_path = destination.to_string_lossy().into_owned();
            for earlier in &grants {
                if guest_paths_overlap(&earlier.guest_path, &spec.guest) {
                    anyhow::bail!(
                        "--output '{raw}' overlaps the output at {}",
                        earlier.guest_path
                    );
                }
                if earlier.host_path == host_path {
                    anyhow::bail!("--output '{raw}' collects into {host_path} twice");
                }
            }
            grants.push(OutputGrant {
                guest_path: spec.guest,
                host_path,
                max_bytes: spec.max_bytes,
                max_entries: spec.max_entries,
            });
        }

        let parent = PathBuf::from(mvm_core::config::mvm_state_dir()).join("outputs");
        mvm_core::config::create_private_dir(&parent)
            .with_context(|| format!("creating output scratch root {}", parent.display()))?;
        let scratch = tempfile::Builder::new()
            .prefix("run-")
            .tempdir_in(&parent)
            .with_context(|| format!("creating output scratch in {}", parent.display()))?;
        let scratch_path = std::fs::canonicalize(scratch.path())
            .with_context(|| format!("resolving {}", scratch.path().display()))?;
        let outputs = grants
            .into_iter()
            .enumerate()
            .map(|(index, grant)| PreparedOutput {
                image: scratch_path.join(format!("output-{index}.img")),
                grant,
            })
            .collect();
        Ok(Self {
            outputs,
            _scratch: Some(scratch),
            retain_scratch: std::cell::Cell::new(false),
        })
    }

    /// The grants to sign into the plan.
    pub(super) fn grants(&self) -> Vec<OutputGrant> {
        self.outputs.iter().map(|o| o.grant.clone()).collect()
    }

    /// Attach the writable disk backing each output to a launch request.
    pub(super) fn attach(&self, mut request: crate::exec::ExecRequest) -> crate::exec::ExecRequest {
        request.disk_volumes.extend(self.volumes());
        request
    }

    /// The writable disks backing each output.
    fn volumes(&self) -> Vec<VmVolume> {
        self.outputs
            .iter()
            .map(|output| VmVolume {
                materialized_image: None,
                volume_label: None,
                host: output.image.to_string_lossy().into_owned(),
                guest: output.grant.guest_path.clone(),
                size: format!("{}M", disk_capacity_mib(output.grant.max_bytes)),
                read_only: false,
                kind: VmVolumeKind::Disk,
                encrypted: false,
                share_include: Vec::new(),
                share_exclude: Vec::new(),
            })
            .collect()
    }

    /// Close a transient run: record a failure against its admitted plan (a booted
    /// run's launch records were written ahead of its seal),
    /// collect its outputs, and surface the run's own failure ahead of a
    /// collection refusal.
    ///
    /// Outputs are collected whatever the workload's exit code — a failing
    /// job's partial results and logs are often exactly what the caller needs
    /// back. Only a run that did not complete is left uncollected.
    pub(super) fn close_run<T>(
        &self,
        admitted: &std::cell::RefCell<Option<CliAdmission>>,
        result: Result<T>,
    ) -> Result<T> {
        if result.as_ref().is_err_and(|error| {
            error
                .downcast_ref::<crate::exec::TransientStopFailure>()
                .is_some()
                || mvm_client::admission::cli_start_failure_kind(error)
                    == Some(mvm_client::admission::CliStartFailureKind::UncertainStop)
        }) {
            self.retain_scratch.set(true);
            if let Some(error) = result.as_ref().err()
                && mvm_client::admission::cli_start_failure_kind(error)
                    == Some(mvm_client::admission::CliStartFailureKind::UncertainStop)
                && let Some(owner) = admitted.borrow().as_ref()
                && let Some(audit) = owner.audit_continuation()
            {
                audit.record_uncertain_stop(error);
            }
            return result;
        }
        let admitted = admitted
            .borrow_mut()
            .take()
            .map(CliAdmission::finish_legacy);
        if let (Some(ctx), Err(e)) = (admitted.as_ref(), &result) {
            if mvm_client::admission::cli_start_failure_kind(e)
                == Some(mvm_client::admission::CliStartFailureKind::Recorded)
            {
                ctx.seal_recorded_boot_failure();
            } else {
                ctx.emit_failed(
                    mvm_client::launch::startup_budget::failure_class(e, "launch"),
                    e,
                );
            }
        }
        let collected = self.collect(admitted.as_ref(), result.is_ok());
        let value = result?;
        collected?;
        Ok(value)
    }

    /// Collect every output after the run, record each in the audit chain,
    /// and fail when any collection was refused.
    ///
    /// Bounds and destinations come from the admitted plan, not from the
    /// flags: what is enforced is what was signed. A run that did not complete
    /// has no flushed disk to trust, so its outputs are recorded as refused
    /// and nothing is read.
    fn collect(&self, admitted: Option<&AuditContinuation>, run_completed: bool) -> Result<()> {
        if self.outputs.is_empty() {
            return Ok(());
        }
        let Some(admitted) = admitted else {
            anyhow::bail!(
                "outputs were not collected: the run has no admitted plan to record them against"
            );
        };
        let plan = admitted.plan();
        let mut refusals = Vec::new();
        for output in &self.outputs {
            let guest_path = output.grant.guest_path.as_str();
            let grant = plan
                .outputs
                .iter()
                .find(|grant| grant.guest_path == guest_path)
                .with_context(|| {
                    format!("the admitted plan carries no output grant for {guest_path}")
                })?;
            if !run_completed {
                record(
                    admitted,
                    guest_path,
                    OutputOutcome::Refused {
                        reason: "run_failed",
                    },
                )?;
                continue;
            }
            let destination = PathBuf::from(&grant.host_path);
            let protected = plan.protected_paths.matcher();
            let collected = mvm_fs::output::collect_from_ext4(&mvm_fs::output::OutputCollection {
                image: &output.image,
                destination: &destination,
                bounds: mvm_fs::output::OutputBounds {
                    max_bytes: grant.max_bytes,
                    max_entries: grant.max_entries,
                },
                protected: protected.as_ref(),
            });
            match collected {
                Ok(collected) => {
                    let tree_sha256 =
                        mvm_fs::hash::hash_source(&destination).with_context(|| {
                            format!("hashing collected outputs in {}", destination.display())
                        })?;
                    let manifest = &collected.manifest;
                    record(
                        admitted,
                        guest_path,
                        OutputOutcome::Collected {
                            manifest_sha256: &manifest.digest,
                            entry_count: manifest.entry_count,
                            total_bytes: manifest.total_bytes,
                            tree_sha256: &tree_sha256,
                        },
                    )?;
                    ui::info(&format!(
                        "Collected {} entries ({} bytes) from {guest_path} into {}; manifest {} (sha256 {})",
                        manifest.entry_count,
                        manifest.total_bytes,
                        destination.display(),
                        collected.manifest_path.display(),
                        manifest.digest,
                    ));
                }
                Err(refusal) => {
                    record(
                        admitted,
                        guest_path,
                        OutputOutcome::Refused {
                            reason: refusal.audit_tag(),
                        },
                    )?;
                    refusals.push(format!("{guest_path}: {refusal}"));
                }
            }
        }
        if !refusals.is_empty() {
            anyhow::bail!("output collection refused — {}", refusals.join("; "));
        }
        Ok(())
    }
}

fn record(
    admitted: &AuditContinuation,
    guest_path: &str,
    outcome: OutputOutcome<'_>,
) -> Result<()> {
    admitted
        .record_output(&OutputRecord {
            guest_path,
            outcome,
        })
        .with_context(|| format!("recording the output collection for {guest_path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admitted_owner(
        vm_name: &str,
        rootfs: &std::path::Path,
        keys_dir: &std::path::Path,
        audit_dir: &std::path::Path,
    ) -> CliAdmission {
        let ledger = mvm_client::admission::InMemoryNonceLedger::new();
        let context = mvm_client::admission::admit_plan_for_boot(
            mvm_client::admission::AdmitPlanForBootParams {
                bundle_sizing: Default::default(),
                mailbox: None,
                gpu: false,
                instructions: Default::default(),
                outputs: Vec::new(),
                network_mode: Default::default(),
                tenant: "local",
                vm_name,
                runtime_config: None,
                backend_name: "mock",
                configured_images_dir: None,
                rootfs_path: rootfs,
                kernel_path: None,
                precomputed_image_sha256: None,
                boot_artifact_identity: None,
                cpus: 1,
                mem_mib: 128,
                seccomp_tier: mvm_core::plan::PlanSeccompTier::Standard,
                secret_release: mvm_core::plan::SecretReleasePolicy::None,
                secrets: Vec::new(),
                caller_commitment: None,
                ledger: &ledger,
                keys_dir: Some(keys_dir),
                audit_dir: Some(audit_dir),
                bundle_pin: None,
                bundle_posture: None,
                deps_volume: None,
                shares: Vec::new(),
                redaction: Default::default(),
                network_policy: mvm_core::network_policy::NetworkPolicy::deny_all(),
                agent_verb_override: Vec::new(),
                restrict_agent_verbs: false,
                services: Vec::new(),
                grants: None,
                backend_kind: None,
                entrypoint:
                    mvm_client::admission::entrypoint_resolve::ResolvedEntrypoint::unresolved(
                        "test does not launch",
                    ),
                assets: Vec::new(),
            },
        )
        .expect("real signed admission");
        CliAdmission::new(context)
    }

    #[test]
    fn close_run_retires_cli_authority_and_records_only_later_failures() {
        for failed in [false, true] {
            let mut env = mvm_core::util::test_env::TestEnv::new();
            let home = tempfile::tempdir().expect("home");
            env.isolate_mvm_home(home.path());
            let keys = tempfile::tempdir().expect("keys");
            let audit = tempfile::tempdir().expect("audit");
            let root = tempfile::tempdir().expect("root");
            let image = root.path().join("rootfs.ext4");
            std::fs::write(&image, b"test rootfs").expect("rootfs");
            let owner = admitted_owner("vm-close-run", &image, keys.path(), audit.path());
            let id = owner.plan().plan_id.0.clone();
            let admitted = std::cell::RefCell::new(Some(owner));
            let prepared = PreparedOutputs::prepare(&[], &[]).expect("no outputs");
            let result = if failed {
                Err(anyhow::anyhow!("command failed after boot"))
            } else {
                Ok(0)
            };
            assert_eq!(prepared.close_run(&admitted, result).is_err(), failed);
            assert!(admitted.borrow().is_none(), "one-use owner is retired");
            let chain = std::fs::read_to_string(audit.path().join("local.jsonl"))
                .expect("the admission's audit chain");
            assert!(chain.contains(&id), "{chain}");
            assert_eq!(
                chain.matches("plan.failed").count(),
                usize::from(failed),
                "{chain}"
            );
            assert!(!chain.contains("plan.launched"), "{chain}");
        }
    }

    #[test]
    fn host_boot_refusal_keeps_the_cli_failure_class_and_audits_a_fixed_reason() {
        let mut legacy_labels: Option<(serde_json::Value, serde_json::Value)> = None;
        for hostd in [false, true] {
            let mut env = mvm_core::util::test_env::TestEnv::new();
            let home = tempfile::tempdir().expect("home");
            env.isolate_mvm_home(home.path());
            let keys = tempfile::tempdir().expect("keys");
            let audit = tempfile::tempdir().expect("audit");
            let root = tempfile::tempdir().expect("root");
            let image = root.path().join("rootfs.ext4");
            std::fs::write(&image, b"test rootfs").expect("rootfs");
            let owner = admitted_owner("vm-boot-failure", &image, keys.path(), audit.path());
            let admitted = std::cell::RefCell::new(Some(owner));
            let prepared = PreparedOutputs::prepare(&[], &[]).expect("no outputs");
            let failure = anyhow::anyhow!("mock: VM 'vm-boot-failure' already running");
            let failure = if hostd {
                anyhow::Error::new(mvm_hostd::plan_admission::CliStartFailure::Unrecorded(
                    failure,
                ))
            } else {
                failure
            };
            let result: Result<()> = Err(failure.context("starting transient microVM"));
            assert!(prepared.close_run(&admitted, result).is_err());
            let chain =
                std::fs::read_to_string(audit.path().join("local.jsonl")).expect("audit chain");
            assert_eq!(chain.matches("plan.failed").count(), 1, "{chain}");
            assert_eq!(chain.matches("session.sealed").count(), 1, "{chain}");
            assert!(!chain.contains("plan.launched"), "{chain}");
            let failed: serde_json::Value = chain
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("audit entry"))
                .find(|entry| entry["entry"]["event"] == "plan.failed")
                .expect("CLI failure entry");
            let labels = (
                failed["entry"]["labels"]["error_class"].clone(),
                failed["entry"]["labels"]["error_message"].clone(),
            );
            assert_eq!(labels.0, "launch");
            // The chain gets a fixed reason; the error text reaches the operator.
            assert_eq!(labels.1, mvm_hostd::plan_admission::LAUNCH_FAILED);
            assert!(!chain.contains("already running"), "{chain}");
            if let Some(legacy) = &legacy_labels {
                assert_eq!(
                    &labels, legacy,
                    "hostd must preserve legacy CLI failure labels"
                );
            } else {
                legacy_labels = Some(labels);
            }
        }
    }

    #[test]
    fn host_final_gate_refusal_keeps_the_cli_launch_failure_label() {
        let mut env = mvm_core::util::test_env::TestEnv::new();
        let home = tempfile::tempdir().expect("home");
        env.isolate_mvm_home(home.path());
        let keys = tempfile::tempdir().expect("keys");
        let audit = tempfile::tempdir().expect("audit");
        let root = tempfile::tempdir().expect("root");
        let image = root.path().join("rootfs.ext4");
        std::fs::write(&image, b"test rootfs").expect("rootfs");
        let admitted = std::cell::RefCell::new(Some(admitted_owner(
            "vm-gate-refusal",
            &image,
            keys.path(),
            audit.path(),
        )));
        let prepared = PreparedOutputs::prepare(&[], &[]).expect("no outputs");
        let gate = anyhow::anyhow!("share differs from the admitted plan")
            .context("admission gate refused (admitted-shares)");
        let result: Result<()> = Err(anyhow::Error::new(
            mvm_hostd::plan_admission::CliStartFailure::Unrecorded(gate),
        )
        .context("starting transient microVM"));
        assert!(prepared.close_run(&admitted, result).is_err());
        let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).expect("audit chain");
        assert_eq!(chain.matches("plan.failed").count(), 1, "{chain}");
        assert!(!chain.contains("plan.launched"), "{chain}");
        let failed: serde_json::Value = chain
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("audit entry"))
            .find(|entry| entry["entry"]["event"] == "plan.failed")
            .expect("CLI failure entry");
        assert_eq!(failed["entry"]["labels"]["error_class"], "launch");
        assert_eq!(
            failed["entry"]["labels"]["error_message"],
            mvm_hostd::plan_admission::LAUNCH_FAILED
        );
        assert!(!chain.contains("share differs"), "{chain}");
    }

    #[test]
    fn unresolved_host_rollback_keeps_output_custody_and_session_unsealed() {
        let mut env = mvm_core::util::test_env::TestEnv::new();
        let home = tempfile::tempdir().expect("home");
        env.isolate_mvm_home(home.path());
        let keys = tempfile::tempdir().expect("keys");
        let audit = tempfile::tempdir().expect("audit");
        let scratch = tempfile::tempdir().expect("scratch");
        let path = scratch.path().to_path_buf();
        let image = path.join("rootfs.ext4");
        std::fs::write(&image, b"still possibly attached").expect("rootfs");
        let owner = admitted_owner("vm-uncertain-boot", &image, keys.path(), audit.path());
        let admitted = std::cell::RefCell::new(Some(owner));
        let prepared = PreparedOutputs {
            outputs: Vec::new(),
            _scratch: Some(scratch),
            retain_scratch: std::cell::Cell::new(false),
        };
        let result: Result<()> = Err(mvm_hostd::plan_admission::CliStartFailure::UncertainStop(
            anyhow::anyhow!("rollback was not confirmed"),
        )
        .into());
        assert!(prepared.close_run(&admitted, result).is_err());
        drop(prepared);
        assert!(image.exists(), "scratch remains while VM may still use it");
        let chain = std::fs::read_to_string(audit.path().join("local.jsonl"))
            .expect("admission audit chain");
        assert!(!chain.contains("plan.failed"), "{chain}");
        assert!(!chain.contains("plan.launched"), "{chain}");
        assert!(!chain.contains("session.sealed"), "{chain}");
    }

    #[test]
    fn uncertain_stop_retains_scratch_after_close_and_drop_without_consuming_admission() {
        let _env = mvm_core::util::test_env::TestEnv::new();
        for run_failed in [false, true] {
            let scratch = tempfile::tempdir().unwrap();
            let path = scratch.path().to_path_buf();
            let image = path.join("output.img");
            std::fs::write(&image, b"still potentially in use").unwrap();
            let prepared = PreparedOutputs {
                outputs: vec![PreparedOutput {
                    grant: OutputGrant {
                        guest_path: "/out".into(),
                        host_path: path.join("result").display().to_string(),
                        max_bytes: 1024,
                        max_entries: 2,
                    },
                    image: image.clone(),
                }],
                _scratch: Some(scratch),
                retain_scratch: std::cell::Cell::new(false),
            };
            let backend = mvm_runtime::backend::AnyBackend::Mock(
                mvm_runtime::MockBackend::new().with_failing_stop(),
            );
            let stopped = crate::exec::teardown_transient_vm(
                &backend,
                "effective",
                "requested",
                None,
                &mut crate::commands::vm::phase_timing::LaunchSubMarks::new(true),
            );
            let run = if run_failed {
                Err(anyhow::Error::new(std::io::Error::other(
                    "primary command failed",
                )))
            } else {
                Ok(0)
            };
            let result = crate::exec::combine_run_and_stop(run, stopped)
                .map_err(|error| error.context("outer run context"));
            let admitted = std::cell::RefCell::new(None);
            // Even borrowing/taking the context would panic while this read is held.
            // The uncertain path must bypass outcome/seal/collection entirely.
            let borrowed = admitted.borrow();
            let error = prepared.close_run(&admitted, result).unwrap_err();
            assert!(
                error
                    .downcast_ref::<crate::exec::TransientStopFailure>()
                    .is_some()
            );
            if run_failed {
                assert!(error.downcast_ref::<std::io::Error>().is_some());
            }
            drop(borrowed);
            drop(prepared);
            assert_eq!(std::fs::read(&image).unwrap(), b"still potentially in use");
            assert!(!path.join("result").exists(), "no outputs were collected");
            std::fs::remove_dir_all(&path).unwrap();
        }
    }

    #[test]
    fn ordinary_success_and_failure_still_remove_output_scratch_on_drop() {
        for failed in [false, true] {
            let scratch = tempfile::tempdir().unwrap();
            let path = scratch.path().to_path_buf();
            let prepared = PreparedOutputs {
                outputs: vec![],
                _scratch: Some(scratch),
                retain_scratch: std::cell::Cell::new(false),
            };
            let result = if failed {
                Err(anyhow::anyhow!("ordinary failure"))
            } else {
                Ok(0)
            };
            let closed = prepared.close_run(&std::cell::RefCell::new(None), result);
            assert_eq!(closed.is_err(), failed);
            drop(prepared);
            assert!(!path.exists());
        }
    }

    #[test]
    fn disk_capacity_leaves_room_past_the_bound() {
        assert_eq!(disk_capacity_mib(MIB), 17);
        assert_eq!(disk_capacity_mib(64 * MIB), 80);
        assert_eq!(disk_capacity_mib(1024 * MIB), 1280);
        assert_eq!(disk_capacity_mib(MIB + 1), 18, "a partial MiB rounds up");
        for bound in [1, MIB, 7 * MIB + 3, 900 * MIB] {
            assert!(disk_capacity_mib(bound) * MIB > bound);
        }
    }

    #[test]
    fn overlap_is_by_path_component_not_by_prefix() {
        assert!(guest_paths_overlap("/data/out", "/data/out"));
        assert!(guest_paths_overlap("/data", "/data/out"));
        assert!(guest_paths_overlap("/data/out/x", "/data/out"));
        assert!(!guest_paths_overlap("/data/out", "/data/output"));
        assert!(!guest_paths_overlap("/work/a", "/data/a"));
    }

    #[test]
    fn no_outputs_prepares_nothing() {
        let prepared = PreparedOutputs::prepare(&[], &["/h:/data".to_string()]).unwrap();
        assert!(prepared.grants().is_empty());
        assert!(prepared.volumes().is_empty());
        prepared.collect(None, true).expect("nothing to collect");
    }

    #[test]
    fn an_output_overlapping_a_mount_is_refused_before_boot() {
        let dir = tempfile::tempdir().unwrap();
        let spec = format!("{}:/data/out", dir.path().join("r").display());
        let error = PreparedOutputs::prepare(&[spec], &["/h:/data".to_string()])
            .err()
            .expect("overlap refused");
        assert!(
            error.to_string().contains("overlaps the --mount"),
            "{error}"
        );
    }
}
