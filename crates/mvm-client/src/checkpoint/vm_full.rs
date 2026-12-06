//! Fresh child admission and retained dispatch for full-VM checkpoint forks.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use mvm_contract::protocol::vm_backend::BackendKind;
use mvm_core::checkpoint::{CheckpointId, CheckpointMeta, VmFullOrigin};
use mvm_core::plan::{SecretBinding, SecretSource};
use mvm_runtime::checkpoint::{CheckpointStore, ForkParams, ForkParentLiveness};

use super::anchor::SignedChainAnchor;

/// Caller-selected fork purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmFullForkIntent {
    /// Ordinary fork with production-safe verb attenuation.
    Ordinary,
    /// Replay fork, allowed only when the authenticated source plan permits it.
    Replay,
}

/// Caller intent for a fresh child forked from retained machine state.
///
/// Runtime evidence, parent authority, tenant, backend, grants, bundle,
/// network, agent verbs, seccomp, rootfs and bridge projections are derived
/// behind this facade.
pub struct VmFullForkRequest<'a> {
    pub checkpoint: &'a CheckpointId,
    pub child_id: CheckpointId,
    pub child_name: String,
    pub destination: PathBuf,
    pub created_unix: u64,
    pub declared_secrets: &'a [SecretBinding],
    pub allow_secret_drop: bool,
    pub intent: VmFullForkIntent,
    /// Network transport used only when the authenticated parent plan predates
    /// persisted plan evidence.
    pub fallback_network_mode: mvm_contract::plan::NetworkMode,
}

/// One admitted retained fork ready for exactly one backend dispatch.
pub struct PreparedVmFullFork {
    store: CheckpointStore,
    anchor: SignedChainAnchor,
    source: mvm_hostd::plan_admission::VerifiedVmFullForkSource,
    admission: crate::admission::AdmissionContext,
    params: ForkParams,
}

/// Result plus exact admission retained for source-compatible finalization.
pub struct VmFullForkDispatch {
    pub result: Result<CheckpointMeta>,
    pub admission: crate::admission::AdmissionContext,
}

/// Authenticate the source and admit one fresh child without dispatching.
pub fn prepare_vm_full_fork(
    store: &CheckpointStore,
    request: VmFullForkRequest<'_>,
) -> Result<PreparedVmFullFork> {
    mvm_runtime::vm::admission::refuse_taken_name(&mvm_core::config::vm_state_dir(
        &request.child_name,
    ))?;
    let anchor = SignedChainAnchor::load().context("loading fork runtime audit chain")?;
    let expected_parent = store.read_meta(request.checkpoint)?;
    let source = mvm_hostd::plan_admission::verify_vm_full_fork_source(
        store,
        request.checkpoint,
        &expected_parent,
        &anchor,
    )
    .context("authenticating inherited runtime metadata before admission")?;
    let backend_kind = backend_for_origin(source.origin())?;
    let parent_plan = source.parent_plan().cloned();
    if let Some(plan) = &parent_plan {
        require_captured_plan(&anchor, &expected_parent, plan)?;
    }
    let generation_assets =
        crate::policy_profiles::coordinator::restore_plan(&expected_parent.vm_name)?
            .into_iter()
            .flat_map(|parent| parent.asset_identities)
            .filter(|asset| {
                asset
                    .name
                    .starts_with(crate::policy_profiles::coordinator::GENERATION_ASSET_PREFIX)
            })
            .map(crate::admission::AssetSpec::CommittedPolicy)
            .collect();
    let network_mode = parent_plan
        .as_ref()
        .map_or(request.fallback_network_mode, |plan| plan.network_mode);
    let parent_agent_verbs = parent_plan
        .as_ref()
        .and_then(|plan| plan.agent_verbs.as_ref())
        .into_iter()
        .flatten()
        .map(|verb| verb.as_str().to_string())
        .collect::<Vec<_>>();
    let restrict_agent_verbs = restrict_agent_verbs(request.intent, parent_plan.as_ref())?;
    let parent_bundle = crate::admission::InheritedBundle::of_parent_vm(&expected_parent.vm_name)?;
    let tenant = resolve_tenant();
    validate_secret_policy(
        parent_plan.as_ref(),
        &tenant,
        request.declared_secrets,
        request.allow_secret_drop,
    )?;

    let scratch = tempfile::Builder::new()
        .prefix(".fork-admit-")
        .tempdir_in(store.root())
        .context("creating fork admission materialization")?;
    let rootfs = mvm_runtime::checkpoint::materialized_source(
        store,
        &expected_parent,
        mvm_core::checkpoint::ROOTFS_BLOB,
        scratch.path(),
    )?;
    let rootfs_sha256 = source.restored_rootfs_sha256().to_string();
    let inherited_runtime =
        inherited_runtime_config(expected_parent.runtime_launch_binding.as_ref(), &rootfs);
    let user_cfg = mvm_core::user_config::load(None);
    let mem_mib = restored_memory_mib(store, &expected_parent)?;
    let ledger = crate::admission::InMemoryNonceLedger::new();
    let admission = crate::admission::admit_plan_for_boot_with_verified_retained(
        crate::admission::AdmitPlanForBootParams {
            bundle_sizing: Default::default(),
            mailbox: None,
            gpu: false,
            instructions: Default::default(),
            outputs: Vec::new(),
            network_mode,
            tenant: &tenant,
            vm_name: &request.child_name,
            backend_name: backend_kind.as_str(),
            configured_images_dir: mvm_build::image_source::configured_images_dir().as_deref(),
            rootfs_path: &rootfs,
            kernel_path: None,
            precomputed_image_sha256: Some(rootfs_sha256.clone()),
            boot_artifact_identity: None,
            runtime_config: inherited_runtime.as_ref(),
            cpus: user_cfg.default_cpus,
            mem_mib,
            seccomp_tier: mvm_core::plan::PlanSeccompTier::Standard,
            secret_release: crate::admission::secrets::release_for_bindings(
                request.declared_secrets,
            ),
            secrets: request.declared_secrets.to_vec(),
            caller_commitment: None,
            ledger: &ledger,
            keys_dir: None,
            audit_dir: None,
            bundle_pin: parent_bundle
                .as_ref()
                .map(crate::admission::InheritedBundle::pin),
            bundle_posture: None,
            deps_volume: None,
            shares: Vec::new(),
            assets: generation_assets,
            redaction: mvm_core::policy::RedactionPolicy::default(),
            network_policy: mvm_core::network_policy::NetworkPolicy::deny_all(),
            agent_verb_override: parent_agent_verbs,
            restrict_agent_verbs,
            services: Vec::new(),
            grants: expected_parent.grants.clone(),
            backend_kind: Some(backend_kind),
            entrypoint: crate::admission::entrypoint_resolve::ResolvedEntrypoint::unresolved(
                "a checkpoint fork boots the image the parent booted; this path resolves no entrypoint",
            ),
        },
        source.runtime(),
    )?;
    verify_child_plan(&admission, &request.child_name, &rootfs_sha256)?;
    let mint_config = mvm_core::vm_backend::VmStartConfig {
        name: request.child_name.clone(),
        plan_json: Some(serde_json::to_string(admission.admitted.signed())?),
        ..Default::default()
    };
    crate::admission::stash_plan_for_bridge(&mint_config)?;

    Ok(PreparedVmFullFork {
        store: store.clone(),
        anchor,
        source,
        admission,
        params: ForkParams {
            checkpoint: request.checkpoint.clone(),
            child_id: request.child_id,
            child_vm_name: request.child_name,
            dest_dir: request.destination,
            created_unix: request.created_unix,
            parent_liveness: ForkParentLiveness::MayBeRunning,
            child_plan_json: None,
            child_tenant_id: None,
        },
    })
}

impl PreparedVmFullFork {
    /// Read-only admitted child plan for UI and compatibility inspection.
    #[must_use]
    pub fn admitted_plan(&self) -> &mvm_core::plan::ExecutionPlan {
        self.admission.admitted.plan()
    }

    /// Spend admission and dispatch the restorer fixed by authenticated origin.
    /// A returned child has acknowledged its post-restore renewal.
    pub fn dispatch(self) -> VmFullForkDispatch {
        let Self {
            store,
            anchor,
            source,
            admission,
            params,
        } = self;
        let crate::admission::AdmissionContext {
            admitted,
            emitter,
            host_signer_public_path,
        } = admission;
        let origin = source.origin();
        let bound = source.bind_child(admitted, params);
        let dispatched = match origin {
            Some(VmFullOrigin::Firecracker) => bound.dispatch_firecracker(
                &store,
                &mvm_runtime::firecracker::FcForkRestorer,
                &anchor,
            ),
            Some(VmFullOrigin::Hvf) => {
                bound.dispatch_hvf(&store, &mvm_runtime::hvf_restore::HvfForkRestorer, &anchor)
            }
            Some(VmFullOrigin::Retired) | None => {
                unreachable!("source verification refuses unsupported full-VM backend origins")
            }
        };
        VmFullForkDispatch {
            result: dispatched.result,
            admission: crate::admission::AdmissionContext {
                admitted: dispatched.admitted,
                emitter,
                host_signer_public_path,
            },
        }
    }
}

/// The guest memory the restore will map, so the child is admitted and charged
/// at no less than its configured maximum: the saved RAM's authenticated
/// length. A Firecracker load sizes the guest from it; the HVF restore maps the
/// memory its captured config names and refuses a RAM file shorter than that,
/// so a longer file can only over-charge.
fn restored_memory_mib(store: &CheckpointStore, parent: &CheckpointMeta) -> Result<u64> {
    let bytes = mvm_runtime::checkpoint::materialized_blob_len(
        store,
        parent,
        mvm_core::checkpoint::MEMORY_BLOB,
    )
    .context("reading the saved machine's memory size, which a vm_full fork is admitted at")?;
    anyhow::ensure!(bytes > 0, "the saved machine's memory image is empty");
    Ok(bytes.div_ceil(1024 * 1024))
}

fn backend_for_origin(origin: Option<VmFullOrigin>) -> Result<BackendKind> {
    match origin {
        Some(VmFullOrigin::Firecracker) => Ok(BackendKind::Firecracker),
        Some(VmFullOrigin::Hvf) => Ok(BackendKind::Hvf),
        Some(VmFullOrigin::Retired) | None => {
            bail!("checkpoint has no supported authenticated runtime backend identity")
        }
    }
}

fn inherited_runtime_config(
    binding: Option<&mvm_core::protocol::runtime_release::RuntimeLaunchBinding>,
    rootfs: &std::path::Path,
) -> Option<mvm_core::vm_backend::VmStartConfig> {
    binding.map(|binding| {
        let mut config = mvm_core::vm_backend::VmStartConfig::default();
        binding.apply_to_config(&mut config);
        config.rootfs_path = rootfs.display().to_string();
        config
    })
}

fn resolve_tenant() -> String {
    if let Ok(tenant) = std::env::var("MVM_TENANT")
        && !tenant.is_empty()
    {
        return tenant;
    }
    let configured = mvm_core::user_config::load(None).tenant.name;
    if configured.is_empty() {
        "local".to_string()
    } else {
        configured
    }
}

fn validate_secret_policy(
    parent_plan: Option<&mvm_core::plan::ExecutionPlan>,
    tenant: &str,
    declared: &[SecretBinding],
    allow_secret_drop: bool,
) -> Result<()> {
    use mvm_hostd::keyholder::BindingStore as _;

    let bindings = mvm_hostd::keyholder::FileBindingStore::default_location()
        .context("opening the child tenant's secret-binding store")?;
    for binding in declared {
        let SecretSource::Keystore { address } = &binding.source else {
            continue;
        };
        bindings
            .get(tenant, address)?
            .with_context(|| {
                format!(
                    "secret {address:?} has no binding in child tenant {tenant:?}; bind it before forking"
                )
            })?;
    }
    let declared_names = declared
        .iter()
        .map(|binding| binding.name.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let dropped = parent_plan
        .into_iter()
        .flat_map(|plan| &plan.secrets)
        .filter(|binding| !declared_names.contains(binding.name.as_str()))
        .map(|binding| binding.name.clone())
        .collect::<Vec<_>>();
    if !dropped.is_empty() && !allow_secret_drop {
        bail!(
            "fork child would drop parent secret bindings: {}. Redeclare each required binding or explicitly allow attenuation",
            dropped.join(", ")
        );
    }
    if !dropped.is_empty() {
        tracing::warn!(
            secrets = %dropped.join(", "),
            count = dropped.len(),
            "fork child intentionally drops parent secret bindings"
        );
    }
    Ok(())
}

/// The child inherits authority from the parent's plan on record, so that must
/// be the plan the checkpoint was captured under: a parent relaunched since
/// holds one that never produced the saved memory.
fn require_captured_plan(
    anchor: &SignedChainAnchor,
    parent: &CheckpointMeta,
    plan: &mvm_core::plan::ExecutionPlan,
) -> Result<()> {
    mvm_core::plan::verify_plan_id(plan).context("verifying the parent plan's content id")?;
    let recorded = anchor
        .checkpoint_plan_id(parent)?
        .context("the checkpoint has no signed plan identity")?;
    anyhow::ensure!(
        plan.plan_id.0 == recorded,
        "the plan on record for {:?} is not the one the checkpoint was captured under; the \
         machine has been relaunched since, so fork a checkpoint of its current launch",
        parent.vm_name
    );
    Ok(())
}

fn restrict_agent_verbs(
    intent: VmFullForkIntent,
    parent_plan: Option<&mvm_core::plan::ExecutionPlan>,
) -> Result<bool> {
    match intent {
        VmFullForkIntent::Ordinary => Ok(true),
        VmFullForkIntent::Replay => {
            let source = parent_plan.context("reading replay source plan")?;
            if source.agent_verbs.is_some() {
                bail!("replay source has an attenuated agent-verb grant; exec is not authorized");
            }
            Ok(false)
        }
    }
}

fn verify_child_plan(
    admission: &crate::admission::AdmissionContext,
    child_name: &str,
    image_sha256: &str,
) -> Result<()> {
    let now = mvm_core::util::time::try_utc_timestamp_now()
        .context("the host clock is unusable, so the child plan's validity cannot be checked")?;
    let trusted = crate::host_keypair::load_or_init()?.verifying_key();
    mvm_core::plan::verify_restored_child_plan(
        admission.admitted.signed(),
        &trusted,
        &mvm_core::plan::RestoredChildBinding {
            vm_name: child_name,
            image: mvm_core::plan::ImageBinding::Pinned(image_sha256),
            now,
        },
    )
    .context("the admitted child plan does not bind the restore")
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parent's saved RAM: unlike both the host default and the 64 MiB
    /// floor plan synthesis applies, so neither can stand in for it.
    const PARENT_MEMORY_MIB: u64 = 65;

    struct CapturedParent(PathBuf);

    impl mvm_vmm::checkpoint::VmFullControl for CapturedParent {
        fn pause(&self) -> Result<()> {
            Ok(())
        }

        fn resume(&self) -> Result<()> {
            Ok(())
        }

        fn rootfs_path(&self) -> Result<PathBuf> {
            Ok(self.0.clone())
        }

        fn save_memory(&self, memory: &std::path::Path) -> Result<()> {
            std::fs::write(memory, vec![0_u8; PARENT_MEMORY_MIB as usize * 1024 * 1024])?;
            std::fs::write(
                memory.with_file_name(mvm_core::checkpoint::HVF_FRAME_BLOB),
                b"frame",
            )?;
            Ok(())
        }

        fn runtime_artifacts(&self) -> Result<mvm_vmm::runtime_artifacts::RuntimeArtifacts> {
            Ok(mvm_vmm::runtime_artifacts::RuntimeArtifacts {
                kernel: None,
                initramfs: None,
                disks: vec![mvm_vmm::runtime_artifacts::RuntimeArtifact {
                    path: self.0.clone(),
                    sha256: mvm_core::crypto::image_verify::sha256_file(&self.0)?,
                }],
                kernel_cmdline: String::new(),
                firecracker_drives: None,
            })
        }

        fn extra_content(
            &self,
            directory: &std::path::Path,
        ) -> Result<Vec<mvm_core::checkpoint::ContentBlob>> {
            let name = mvm_core::checkpoint::HVF_FRAME_BLOB;
            Ok(vec![mvm_core::checkpoint::ContentBlob {
                name: name.into(),
                sha256: mvm_core::crypto::image_verify::sha256_file(&directory.join(name))?,
            }])
        }

        fn device_anchors(&self) -> Result<mvm_core::checkpoint::DeviceAnchors> {
            Ok(mvm_core::checkpoint::DeviceAnchors {
                rootfs: self.0.clone(),
                rootfs_verity: None,
                config: None,
                secrets: None,
                identity: None,
                vsock: self.0.with_extension("sock"),
            })
        }
    }

    fn fixture() -> (
        mvm_core::util::test_env::TestEnv,
        tempfile::TempDir,
        tempfile::TempDir,
        CheckpointStore,
        CheckpointMeta,
    ) {
        fixture_running("parent-vm")
    }

    /// A captured parent whose admitted plan names workload `unit`.
    fn fixture_running(
        unit: &str,
    ) -> (
        mvm_core::util::test_env::TestEnv,
        tempfile::TempDir,
        tempfile::TempDir,
        CheckpointStore,
        CheckpointMeta,
    ) {
        let home = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let root = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(root.path().join("store"));
        let rootfs = root.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"rootfs").unwrap();
        let meta = mvm_runtime::checkpoint::capture_vm_full(
            &store,
            mvm_runtime::checkpoint::CaptureVmFullParams::builder()
                .id(CheckpointId::new("parent"))
                .vm_name("parent-vm".into())
                .supervisor_config_digest("config".into())
                .created_unix(1)
                .retain_paused(false)
                .grants(None)
                .build()
                .unwrap(),
            &CapturedParent(rootfs),
        )
        .unwrap();
        let signer = crate::host_keypair::load_or_init().unwrap();
        let emitter = crate::audit::chain::emitter::AuditEmitter::new(signer.signing).unwrap();
        let mut plan = mvm_core::plan::test_support::PlanFixture::new()
            .tenant("local")
            .workload(unit)
            .build();
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        crate::audit::chain::plan_persist::write_plan(&meta.vm_name, &plan).unwrap();
        mvm_hostd::audit::bind::bind_checkpoint_created(&emitter, &plan, &meta).unwrap();
        drop(emitter);
        (env, home, root, store, meta)
    }

    fn request<'a>(meta: &'a CheckpointMeta, root: &std::path::Path) -> VmFullForkRequest<'a> {
        VmFullForkRequest {
            checkpoint: &meta.id,
            child_id: CheckpointId::new("child-checkpoint"),
            child_name: "child-vm".into(),
            destination: root.join("child-vm"),
            created_unix: 2,
            declared_secrets: &[],
            allow_secret_drop: false,
            intent: VmFullForkIntent::Ordinary,
            fallback_network_mode: mvm_contract::plan::NetworkMode::HostVsockProxy,
        }
    }

    fn contain(home: &std::path::Path, change: mvm_core::host_interface::workload::WorkloadChange) {
        mvm_hostd::policy_generation::workload_store::OwnedWorkloadStore::open(home)
            .unwrap()
            .commit(&change)
            .unwrap();
    }

    fn quarantine_of(workload: &str) -> mvm_core::host_interface::workload::WorkloadChange {
        mvm_core::host_interface::workload::WorkloadChange::Quarantine {
            workload: workload.into(),
        }
    }

    fn refused_preparation(
        store: &CheckpointStore,
        meta: &CheckpointMeta,
        root: &std::path::Path,
    ) -> String {
        let error = prepare_vm_full_fork(store, request(meta, root))
            .err()
            .expect("the contained parent's saved memory must not run again");
        format!("{error:#}")
    }

    #[test]
    fn a_parent_relaunched_since_the_capture_is_not_forked() {
        let (_env, _home, root, store, meta) = fixture();
        let mut relaunched = mvm_core::plan::test_support::PlanFixture::new()
            .tenant("local")
            .workload("parent-vm")
            .build();
        relaunched.resources.mem_mib += 1;
        relaunched.plan_id = mvm_core::plan::compute_plan_id(&relaunched);
        crate::audit::chain::plan_persist::write_plan(&meta.vm_name, &relaunched).unwrap();
        let error = refused_preparation(&store, &meta, root.path());
        assert!(error.contains("captured under"), "{error}");
    }

    #[test]
    fn a_stopped_parent_with_no_plan_on_record_still_forks() {
        let (_env, _home, root, store, meta) = fixture();
        std::fs::remove_file(crate::audit::chain::plan_persist::plan_path(&meta.vm_name).unwrap())
            .unwrap();
        prepare_vm_full_fork(&store, request(&meta, root.path())).expect("nothing to inherit");
    }

    #[test]
    fn a_replaced_parent_is_not_forked() {
        let (_env, home, root, store, meta) = fixture();
        contain(
            home.path(),
            mvm_core::host_interface::workload::WorkloadChange::Replace {
                workload: "parent-vm".into(),
                from_epoch: mvm_contract::protocol::mailbox::ExecutionEpoch::FIRST,
            },
        );
        let error = refused_preparation(&store, &meta, root.path());
        assert!(error.contains("epoch"), "{error}");
    }

    #[test]
    fn a_parent_whose_plan_workload_is_quarantined_is_not_forked() {
        let (_env, home, root, store, meta) = fixture_running("fleet-unit");
        contain(home.path(), quarantine_of("fleet-unit"));
        let error = refused_preparation(&store, &meta, root.path());
        assert!(error.contains("quarantined"), "{error}");
    }

    #[test]
    fn a_parent_quarantined_while_its_child_starts_stops_the_child() {
        for during_acknowledge in [false, true] {
            let (_env, home, root, store, meta) = fixture();
            let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
            let quarantine_parent = || contain(home.path(), quarantine_of("parent-vm"));
            let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
                write_pid_marker(home.path(), child.vm_name, &dead_marker());
                if !during_acknowledge {
                    quarantine_parent();
                }
                Ok(())
            };
            let stops = std::cell::RefCell::new(Vec::new());
            let dispatched = bound.dispatch_test_hvf_with(
                &store,
                &anchor,
                mvm_hostd::plan_admission::TestForkHooks {
                    restorer: &restorer,
                    acknowledge: &|_| {
                        if during_acknowledge {
                            quarantine_parent();
                        }
                        Ok(())
                    },
                    stop_child: &|name| {
                        stops.borrow_mut().push(name.to_string());
                        Ok(())
                    },
                },
            );
            let error = dispatched.result.expect_err("a contained parent");
            assert!(format!("{error:#}").contains("quarantined"), "{error:#}");
            assert_eq!(stops.into_inner(), ["child-vm"], "{during_acknowledge}");
        }
    }

    #[test]
    fn facade_binds_fresh_child_to_authenticated_source_and_backend() {
        let (_env, _home, root, store, meta) = fixture();
        let prepared = prepare_vm_full_fork(&store, request(&meta, root.path())).unwrap();
        let plan = prepared.admitted_plan();
        assert_eq!(plan.workload.0, "child-vm");
        assert_eq!(plan.tenant.0, "local");
        assert_eq!(plan.runtime_profile.0, BackendKind::Hvf.as_str());
        assert_eq!(
            plan.image.sha256,
            mvm_runtime::checkpoint::materialized_blob_sha256(
                &store,
                &meta,
                mvm_core::checkpoint::ROOTFS_BLOB,
            )
            .unwrap()
        );
    }

    #[test]
    fn a_quarantined_parent_is_not_forked() {
        let (_env, home, root, store, meta) = fixture();
        mvm_hostd::policy_generation::workload_store::OwnedWorkloadStore::open(home.path())
            .unwrap()
            .commit(
                &mvm_core::host_interface::workload::WorkloadChange::Quarantine {
                    workload: "parent-vm".into(),
                },
            )
            .unwrap();
        let error = prepare_vm_full_fork(&store, request(&meta, root.path()))
            .err()
            .expect("a quarantined parent's saved memory must not run again");
        assert!(format!("{error:#}").contains("quarantined"), "{error:#}");
    }

    #[test]
    fn a_fork_is_admitted_at_the_memory_its_restore_maps_not_the_host_default() {
        let (_env, _home, root, store, meta) = fixture();
        let prepared = prepare_vm_full_fork(&store, request(&meta, root.path())).unwrap();
        assert_ne!(
            u64::from(mvm_core::user_config::load(None).default_memory_mib),
            PARENT_MEMORY_MIB
        );
        assert_eq!(
            prepared.admitted_plan().resources.mem_mib,
            PARENT_MEMORY_MIB
        );
    }

    #[test]
    fn altered_metadata_and_retained_content_refuse_before_admission() {
        {
            let (_env, _home, root, store, mut meta) = fixture();
            meta.vm_name = "altered-parent".into();
            store.write_meta(&meta).unwrap();
            assert!(prepare_vm_full_fork(&store, request(&meta, root.path())).is_err());
        }
        {
            let (_env, _home, root, store, meta) = fixture();
            std::fs::write(
                store.content_dir(&meta.id).join("runtime-artifacts.json"),
                b"altered",
            )
            .unwrap();
            assert!(prepare_vm_full_fork(&store, request(&meta, root.path())).is_err());
        }
        {
            let (_env, _home, root, store, meta) = fixture();
            std::fs::write(
                store.content_dir(&meta.id).join("rootfs.ext4.chunks.json"),
                b"altered rootfs",
            )
            .unwrap();
            assert!(prepare_vm_full_fork(&store, request(&meta, root.path())).is_err());
        }
        {
            let (_env, _home, root, store, meta) = fixture();
            let wrong = CheckpointId::new("different-checkpoint");
            let mut wrong_request = request(&meta, root.path());
            wrong_request.checkpoint = &wrong;
            assert!(prepare_vm_full_fork(&store, wrong_request).is_err());
        }
    }

    #[test]
    fn backend_mismatch_spends_admission_without_invoking_restorer() {
        let (_env, _home, root, store, meta) = fixture();
        let prepared = prepare_vm_full_fork(&store, request(&meta, root.path())).unwrap();
        let PreparedVmFullFork {
            store,
            anchor,
            source,
            admission,
            params,
        } = prepared;
        let crate::admission::AdmissionContext { admitted, .. } = admission;
        let bound = source.bind_child(admitted, params);
        let dispatched =
            bound.dispatch_firecracker(&store, &mvm_runtime::firecracker::FcForkRestorer, &anchor);
        let error = dispatched.result.expect_err("backend mismatch must refuse");
        assert!(
            error.to_string().contains("restorer for the wrong backend"),
            "{error:#}"
        );
        assert!(dispatched.admitted.was_dispatched());
    }

    fn retained_fork_contained_after_admission(
        stop_fails: bool,
    ) -> (anyhow::Error, bool, Vec<String>) {
        use std::cell::{Cell, RefCell};

        let (_env, home, root, store, meta) = fixture();
        let prepared = prepare_vm_full_fork(&store, request(&meta, root.path())).unwrap();
        let PreparedVmFullFork {
            store,
            anchor,
            source,
            admission,
            params,
        } = prepared;
        let crate::admission::AdmissionContext { admitted, .. } = admission;
        let bound = source.bind_child(admitted, params);
        let restored = Cell::new(false);
        let stops = RefCell::new(Vec::new());
        let restorer = |_child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            restored.set(true);
            mvm_hostd::policy_generation::workload_store::OwnedWorkloadStore::open(home.path())?
                .commit(
                    &mvm_core::host_interface::workload::WorkloadChange::Quarantine {
                        workload: "child-vm".into(),
                    },
                )?;
            Ok(())
        };
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|name| {
            stops.borrow_mut().push(name.to_string());
            if stop_fails {
                anyhow::bail!("stop not confirmed");
            }
            Ok(())
        });
        assert!(dispatched.admitted.was_dispatched());
        (
            dispatched
                .result
                .expect_err("quarantined child must not be returned"),
            restored.get(),
            stops.into_inner(),
        )
    }

    #[test]
    fn retained_fork_stops_child_quarantined_after_admission() {
        let (error, restored, stopped) = retained_fork_contained_after_admission(false);
        assert!(restored, "restorer was not invoked: {error:#}");
        assert_eq!(stopped, vec!["child-vm"]);
        assert!(
            format!("{error:#}").contains("no longer admits"),
            "{error:#}"
        );
        assert!(
            error
                .downcast_ref::<mvm_runtime::checkpoint::ForkStopUncertain>()
                .is_none(),
            "{error:#}"
        );
    }

    fn configure_host_budget(home: &std::path::Path, memory_mib: u64) {
        let config = home.join("config");
        mvm_core::config::create_private_dir(&config).unwrap();
        mvm_core::atomic_io::write_private(
            &config.join("config.toml"),
            format!("host_budget_memory_mib = {memory_mib}").as_bytes(),
        )
        .unwrap();
    }

    /// Publish a backend PID marker for `vm`, as a restoring supervisor does.
    fn write_pid_marker(home: &std::path::Path, vm: &str, marker: &str) {
        let directory = mvm_core::config::vm_state_dir_at(home, vm);
        std::fs::create_dir_all(&directory).unwrap();
        mvm_core::atomic_io::write_private(&directory.join("hvf.pid"), marker.as_bytes()).unwrap();
    }

    /// A marker naming this live test process, with its start time.
    fn live_marker() -> String {
        mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(std::process::id()).render()
    }

    /// A `pid start` marker, as real supervisors write, of a process that has
    /// since been killed and reaped.
    fn dead_marker() -> String {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let marker = mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(child.id());
        assert!(
            marker.started.is_some(),
            "the marker must carry a start time"
        );
        child.kill().unwrap();
        child.wait().unwrap();
        marker.render()
    }

    fn running_as_root() -> bool {
        use std::os::unix::fs::MetadataExt as _;
        tempfile::tempfile().unwrap().metadata().unwrap().uid() == 0
    }

    /// Assert the host has exactly `free_mib` of budget headroom left.
    fn assert_headroom(free_mib: u64) {
        assert!(host_admits(free_mib), "{free_mib} MiB should still fit");
        let error = mvm_hostd::admission_budget::HostBudgetPermit::reserve(
            "budget-probe",
            mvm_contract::grants::budget::MachineCharge {
                memory_mib: free_mib + 1,
                cpu_millicores: 0,
            },
        )
        .expect_err("one MiB more than the headroom must be refused");
        assert!(
            format!("{error:#}").contains("exceed this host's budget"),
            "refused for the budget, not a lockout: {error:#}"
        );
    }

    /// Whether the host can still admit a machine of `memory_mib` right now.
    fn host_admits(memory_mib: u64) -> bool {
        mvm_hostd::admission_budget::HostBudgetPermit::reserve(
            "budget-probe",
            mvm_contract::grants::budget::MachineCharge {
                memory_mib,
                cpu_millicores: 0,
            },
        )
        .is_ok()
    }

    fn bound_fork(
        store: &CheckpointStore,
        meta: &CheckpointMeta,
        root: &std::path::Path,
    ) -> (
        mvm_hostd::plan_admission::RetainedVmFullFork,
        CheckpointStore,
        SignedChainAnchor,
        u64,
    ) {
        let prepared = prepare_vm_full_fork(store, request(meta, root)).unwrap();
        let memory_mib = prepared.admitted_plan().resources.mem_mib;
        let PreparedVmFullFork {
            store,
            anchor,
            source,
            admission,
            params,
        } = prepared;
        let crate::admission::AdmissionContext { admitted, .. } = admission;
        (
            source.bind_child(admitted, params),
            store,
            anchor,
            memory_mib,
        )
    }

    impl PreparedVmFullFork {
        fn dispatch_with_test_hvf(
            self,
            restorer: &dyn mvm_runtime::checkpoint::ForkRestorer,
        ) -> mvm_hostd::plan_admission::VmFullForkDispatch {
            let crate::admission::AdmissionContext { admitted, .. } = self.admission;
            self.source
                .bind_child(admitted, self.params)
                .dispatch_test_hvf(&self.store, restorer, &self.anchor, &|_| Ok(()))
        }
    }

    const BUDGET_MIB: u64 = 1 << 20;

    #[test]
    fn a_vm_full_fork_that_fits_is_charged_and_counted_by_the_next_admission() {
        let (_env, home, root, store, meta) = fixture();
        configure_host_budget(home.path(), BUDGET_MIB);
        let (bound, store, anchor, memory_mib) = bound_fork(&store, &meta, root.path());
        let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            write_pid_marker(home.path(), child.vm_name, &live_marker());
            Ok(())
        };
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| Ok(()));
        dispatched.result.expect("a fork that fits is admitted");
        drop(dispatched.admitted);

        assert!(
            mvm_core::config::vm_state_dir_at(home.path(), "child-vm")
                .join("admitted-charge.json")
                .is_file(),
            "the running child's charge is recorded, so its hold can retire when it dies"
        );
        assert_eq!(memory_mib, PARENT_MEMORY_MIB);
        assert_headroom(BUDGET_MIB - memory_mib);
    }

    #[test]
    fn a_vm_full_fork_past_the_budget_at_dispatch_is_refused_before_restore() {
        use std::cell::Cell;

        let (_env, home, root, store, meta) = fixture();
        configure_host_budget(home.path(), BUDGET_MIB);
        let (bound, store, anchor, memory_mib) = bound_fork(&store, &meta, root.path());
        // A machine that started after this fork was admitted takes the rest.
        mvm_hostd::admission_budget::record_charge_at(
            home.path(),
            "neighbour",
            mvm_contract::grants::budget::MachineCharge {
                memory_mib: BUDGET_MIB - memory_mib + 1,
                cpu_millicores: 0,
            },
        )
        .unwrap();
        write_pid_marker(home.path(), "neighbour", &live_marker());
        let restored = Cell::new(false);
        let restorer = |_child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            restored.set(true);
            Ok(())
        };
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| Ok(()));
        let error = dispatched.result.expect_err("a fork past the budget");
        assert!(!restored.get(), "no VMM may start: {error:#}");
        assert!(
            error
                .downcast_ref::<mvm_hostd::plan_admission::HostBudgetRefused>()
                .is_some(),
            "the refusal is the launch tail's typed host-budget refusal: {error:#}"
        );
        assert!(format!("{error:#}").contains("host-budget dispatch refused"));

        std::fs::remove_dir_all(mvm_core::config::vm_state_dir_at(home.path(), "neighbour"))
            .unwrap();
        assert!(
            host_admits(BUDGET_MIB),
            "a refused fork holds nothing, even before its admission is dropped"
        );
        drop(dispatched.admitted);
    }

    #[test]
    fn a_vm_full_fork_past_the_budget_is_refused_at_admission() {
        let (_env, home, root, store, meta) = fixture();
        configure_host_budget(home.path(), 1);
        let error = prepare_vm_full_fork(&store, request(&meta, root.path()))
            .err()
            .expect("a child larger than the host budget is not admitted");
        assert!(format!("{error:#}").contains("budget"), "{error:#}");
    }

    /// How a fork's launch fails once its hold may have been spent.
    #[derive(Clone, Copy, Debug)]
    enum LaunchFailure {
        /// The restorer refuses before publishing any process.
        RestoreWithoutProcess,
        /// The restorer started a VMM, then failed and reaped it.
        RestoreReapedItsProcess,
        /// The restored child is contained by the workload ledger and stopped.
        ContainedAfterRestore,
        /// The child's charge record cannot be written, so it is stopped.
        ChargeRecordUnwritable,
    }

    fn fork_failing_with(failure: LaunchFailure) {
        use std::cell::RefCell;
        use std::os::unix::fs::PermissionsExt as _;

        if matches!(failure, LaunchFailure::ChargeRecordUnwritable) && running_as_root() {
            // A read-only directory does not stop root from writing the record.
            return;
        }
        let (_env, home, root, store, meta) = fixture();
        configure_host_budget(home.path(), BUDGET_MIB);
        let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
        let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            match failure {
                LaunchFailure::RestoreWithoutProcess => anyhow::bail!("restore refused"),
                LaunchFailure::RestoreReapedItsProcess => {
                    write_pid_marker(home.path(), child.vm_name, &dead_marker());
                    anyhow::bail!("restore failed after spawning")
                }
                LaunchFailure::ContainedAfterRestore => {
                    write_pid_marker(home.path(), child.vm_name, &dead_marker());
                    mvm_hostd::policy_generation::workload_store::OwnedWorkloadStore::open(
                        home.path(),
                    )?
                    .commit(
                        &mvm_core::host_interface::workload::WorkloadChange::Quarantine {
                            workload: child.vm_name.into(),
                        },
                    )?;
                }
                LaunchFailure::ChargeRecordUnwritable => {
                    write_pid_marker(home.path(), child.vm_name, &dead_marker());
                    std::fs::set_permissions(
                        mvm_core::config::vm_state_dir_at(home.path(), child.vm_name),
                        std::fs::Permissions::from_mode(0o500),
                    )?;
                }
            }
            Ok(())
        };
        let stops = RefCell::new(Vec::new());
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|name| {
            stops.borrow_mut().push(name.to_string());
            Ok(())
        });
        let error = dispatched.result.expect_err("the launch fails");
        assert!(
            error
                .downcast_ref::<mvm_runtime::checkpoint::ForkStopUncertain>()
                .is_none(),
            "{failure:?}: {error:#}"
        );
        let expected_stops: &[&str] = match failure {
            // The restorer owns what it spawned; dispatch has no child to stop.
            LaunchFailure::RestoreWithoutProcess | LaunchFailure::RestoreReapedItsProcess => &[],
            LaunchFailure::ContainedAfterRestore | LaunchFailure::ChargeRecordUnwritable => {
                &["child-vm"]
            }
        };
        assert_eq!(stops.into_inner(), expected_stops, "{failure:?}: {error:#}");
        if let LaunchFailure::ChargeRecordUnwritable = failure {
            std::fs::set_permissions(
                mvm_core::config::vm_state_dir_at(home.path(), "child-vm"),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
            assert!(
                format!("{error:#}").contains("recording the fork child's host charge"),
                "{error:#}"
            );
        }
        assert!(
            host_admits(BUDGET_MIB),
            "{failure:?}: a failed fork must not leave phantom load ({error:#})"
        );
        drop(dispatched.admitted);
    }

    #[test]
    fn a_fork_whose_restore_fails_before_any_process_releases_its_charge() {
        fork_failing_with(LaunchFailure::RestoreWithoutProcess);
    }

    #[test]
    fn a_fork_whose_restore_reaped_its_process_releases_its_charge() {
        fork_failing_with(LaunchFailure::RestoreReapedItsProcess);
    }

    #[test]
    fn a_fork_contained_after_restore_releases_its_charge() {
        fork_failing_with(LaunchFailure::ContainedAfterRestore);
    }

    #[test]
    fn a_fork_whose_charge_cannot_be_recorded_releases_its_charge() {
        fork_failing_with(LaunchFailure::ChargeRecordUnwritable);
    }

    #[test]
    fn a_fork_whose_guest_never_acknowledges_is_stopped_and_not_handed_back() {
        use std::cell::RefCell;

        let (_env, home, root, store, meta) = fixture();
        configure_host_budget(home.path(), BUDGET_MIB);
        let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
        let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            write_pid_marker(home.path(), child.vm_name, &dead_marker());
            Ok(())
        };
        let stops = RefCell::new(Vec::new());
        let dispatched = bound.dispatch_test_hvf_with(
            &store,
            &anchor,
            mvm_hostd::plan_admission::TestForkHooks {
                restorer: &restorer,
                acknowledge: &|_| anyhow::bail!("guest did not acknowledge PostRestore"),
                stop_child: &|name| {
                    stops.borrow_mut().push(name.to_string());
                    Ok(())
                },
            },
        );
        let error = dispatched.result.expect_err("an unreseeded child");
        assert!(
            format!("{error:#}").contains("did not acknowledge"),
            "{error:#}"
        );
        assert!(
            error
                .downcast_ref::<mvm_hostd::plan_admission::ForkPostRestoreRefused>()
                .is_some(),
            "{error:#}"
        );
        assert_eq!(stops.into_inner(), ["child-vm"]);
        assert!(host_admits(BUDGET_MIB), "the stopped child holds nothing");
    }

    /// Where a test delivers the interrupt in a fork.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ForkCancelAt {
        BeforeDispatch,
        /// The restorer publishes its child and returns it.
        Restored,
        /// The restorer is cut short with its child still running.
        RestoreCutShort,
        /// The restorer is cut short before any pid is published.
        BeforePublish,
        Acknowledge,
        /// As `Restored`, and the child's stop cannot be confirmed.
        StopUnconfirmed,
        /// The restorer's own teardown could not confirm the VMM it launched,
        /// which has published no pid.
        LauncherUnpublished,
    }

    /// The fork observes an interrupt itself: it starts nothing more, stops
    /// what it started, settles its hold and records what it can confirm.
    #[test]
    fn an_interrupted_fork_tears_itself_down_at_every_stage() {
        use ForkCancelAt::*;
        for at in [
            BeforeDispatch,
            Restored,
            RestoreCutShort,
            BeforePublish,
            Acknowledge,
            StopUnconfirmed,
            LauncherUnpublished,
        ] {
            let (_env, home, root, store, meta) = fixture();
            configure_host_budget(home.path(), BUDGET_MIB);
            let (bound, store, anchor, memory_mib) = bound_fork(&store, &meta, root.path());
            let state = mvm_core::config::vm_state_dir("child-vm");
            let _owner = mvm_core::util::cancel::own();
            let interrupt = mvm_core::util::cancel::requester();
            let on_acknowledge = mvm_core::util::cancel::requester();
            let started = std::cell::Cell::new(false);
            let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
                started.set(true);
                if !matches!(at, BeforePublish | LauncherUnpublished) {
                    write_pid_marker(home.path(), child.vm_name, &live_marker());
                }
                if at != Acknowledge {
                    interrupt(2);
                }
                if at == LauncherUnpublished {
                    return Err(anyhow::anyhow!("cut short")
                        .context(mvm_vmm::snapshot::StopUnconfirmed("no pid yet".into())));
                }
                anyhow::ensure!(!matches!(at, RestoreCutShort | BeforePublish), "cut short");
                Ok(())
            };
            if at == BeforeDispatch {
                mvm_core::util::cancel::requester()(15);
            }
            let acknowledged = std::cell::Cell::new(false);
            let stops = std::cell::Cell::new(0);
            let dispatched = bound.dispatch_test_hvf_with(
                &store,
                &anchor,
                mvm_hostd::plan_admission::TestForkHooks {
                    restorer: &restorer,
                    acknowledge: &|_| {
                        acknowledged.set(true);
                        on_acknowledge(2);
                        Ok(())
                    },
                    stop_child: &|_| {
                        stops.set(stops.get() + 1);
                        anyhow::ensure!(at != StopUnconfirmed, "stop not confirmed");
                        let _ = std::fs::remove_file(state.join("hvf.pid"));
                        Ok(())
                    },
                },
            );
            let error = dispatched.result.expect_err("an interrupted fork");
            assert_eq!(started.get(), at != BeforeDispatch, "{at:?}: {error:#}");
            assert_eq!(acknowledged.get(), at == Acknowledge, "{at:?}");
            assert_eq!(stops.get(), u32::from(at != BeforeDispatch), "{at:?}");
            assert!(
                store
                    .read_meta(&CheckpointId::new("child-checkpoint"))
                    .is_err(),
                "{at:?}: no child is recorded"
            );
            let outcome = match at {
                BeforeDispatch => "no child was started",
                Restored | RestoreCutShort | Acknowledge => "the child was stopped",
                BeforePublish => "no running child was found",
                StopUnconfirmed | LauncherUnpublished => "stopping the child failed",
            };
            let log = std::fs::read_to_string(mvm_core::policy::audit::default_audit_log())
                .unwrap_or_default();
            assert!(
                log.contains("resume_refused") && log.contains(outcome),
                "{at:?}: {log}"
            );
            assert_eq!(
                log.contains("the child was stopped"),
                matches!(at, Restored | RestoreCutShort | Acknowledge),
                "{at:?}: {log}"
            );
            drop(dispatched.admitted);
            assert_eq!(
                root.path()
                    .join("child-vm")
                    .join(mvm_core::checkpoint::ROOTFS_BLOB)
                    .exists(),
                at != BeforeDispatch,
                "{at:?}: nothing is materialized once interrupted"
            );
            if at == LauncherUnpublished {
                let error = mvm_runtime::vm::admission::retire_stale_fork_mark(&state)
                    .expect_err("the launcher may still publish");
                assert!(format!("{error:#}").contains("may still be starting"));
            }
            if matches!(at, StopUnconfirmed | LauncherUnpublished) {
                assert!(mvm_runtime::vm::admission::is_unconfirmed_fork(&state));
                assert_headroom(BUDGET_MIB - memory_mib);
            } else {
                assert_headroom(BUDGET_MIB);
            }
        }
    }

    /// A restore whose own teardown could not confirm its launch keeps the
    /// young mark and the charge with no interrupt involved.
    #[test]
    fn an_errored_restore_with_an_unpublished_launcher_keeps_its_mark_and_hold() {
        let (_env, home, root, store, meta) = fixture();
        configure_host_budget(home.path(), BUDGET_MIB);
        let (bound, store, anchor, memory_mib) = bound_fork(&store, &meta, root.path());
        let state = mvm_core::config::vm_state_dir("child-vm");
        let restorer = |_: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            Err(anyhow::anyhow!("load failed")
                .context(mvm_vmm::snapshot::StopUnconfirmed("no pid yet".into())))
        };
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| Ok(()));
        dispatched.result.expect_err("the restore failed");
        drop(dispatched.admitted);
        assert!(mvm_runtime::vm::admission::unpublished_fork_may_start(
            &state
        ));
        assert_headroom(BUDGET_MIB - memory_mib);
    }

    /// Asked as soon as the child's lock is held, before anything under the
    /// name is retired or written.
    #[test]
    fn a_fork_interrupted_while_it_waits_for_its_lock_touches_nothing() {
        let (_env, _home, root, store, meta) = fixture();
        let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
        let state = mvm_core::config::vm_state_dir("child-vm");
        mvm_runtime::vm::admission::record_unacknowledged_fork(&state).unwrap();
        mvm_runtime::vm::admission::record_returned_fork_restore(&state).unwrap();
        std::fs::write(state.join("mem.bin"), b"an earlier child").unwrap();
        let _owner = mvm_core::util::cancel::own();
        mvm_core::util::cancel::requester()(2);
        let restorer = |_: &mvm_runtime::checkpoint::RestoredChild<'_>| panic!("not restored");
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| Ok(()));
        dispatched.result.expect_err("interrupted");
        assert!(mvm_runtime::vm::admission::is_unconfirmed_fork(&state));
        assert!(state.join("mem.bin").exists());
        let log = std::fs::read_to_string(mvm_core::policy::audit::default_audit_log()).unwrap();
        assert!(log.contains("no child was started"), "{log}");
    }

    /// A young mark may cover a VMM that has not published its pid.
    #[test]
    fn a_fork_onto_a_young_fork_mark_is_refused_and_keeps_it() {
        let (_env, _home, root, store, meta) = fixture();
        let state = mvm_core::config::vm_state_dir("child-vm");
        let (bound, bound_store, anchor, _) = bound_fork(&store, &meta, root.path());
        mvm_runtime::vm::admission::record_unacknowledged_fork(&state).unwrap();
        std::fs::write(state.join("mem.bin"), b"parent memory").unwrap();

        let error = refused_preparation(&store, &meta, root.path());
        assert!(error.contains("may still be starting"), "{error}");

        let restored = std::cell::Cell::new(false);
        let restorer = |_: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            restored.set(true);
            Ok(())
        };
        let dispatched = bound.dispatch_test_hvf(&bound_store, &restorer, &anchor, &|_| Ok(()));
        let error = dispatched.result.expect_err("the name is not free");
        assert!(
            format!("{error:#}").contains("may still be starting"),
            "{error:#}"
        );
        assert!(!restored.get());
        assert!(mvm_runtime::vm::admission::is_unconfirmed_fork(&state));
        assert!(state.join("mem.bin").exists());
    }

    #[test]
    fn a_fork_child_stays_marked_and_locked_until_its_guest_acknowledges() {
        let (_env, home, root, store, meta) = fixture();
        let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
        let state = mvm_core::config::vm_state_dir_at(home.path(), "child-vm");
        let marker = state.join(mvm_runtime::vm::admission::UNACKNOWLEDGED_FORK_MARKER);
        let seen = std::cell::RefCell::new(Vec::new());
        let observe = |at: &'static str| {
            let free = mvm_runtime::vm::instance_snapshot::try_lock_resume("child-vm")
                .unwrap()
                .is_some();
            let recorded = store
                .read_meta(&CheckpointId::new("child-checkpoint"))
                .is_ok();
            seen.borrow_mut()
                .push((at, marker.exists(), free, recorded));
        };
        let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            observe("restore");
            write_pid_marker(home.path(), child.vm_name, &live_marker());
            Ok(())
        };
        let dispatched = bound.dispatch_test_hvf_with(
            &store,
            &anchor,
            mvm_hostd::plan_admission::TestForkHooks {
                restorer: &restorer,
                acknowledge: &|_| {
                    observe("acknowledge");
                    Ok(())
                },
                stop_child: &|_| Ok(()),
            },
        );
        dispatched.result.expect("acknowledged");
        assert_eq!(
            seen.into_inner(),
            [
                ("restore", true, false, false),
                ("acknowledge", true, false, false)
            ],
            "(at, marked, lock free, child recorded)"
        );
        assert!(!marker.exists());
        assert!(
            store
                .read_meta(&CheckpointId::new("child-checkpoint"))
                .is_ok()
        );
    }

    #[test]
    fn an_unacknowledged_child_gets_no_checkpoint_record_and_keeps_no_mark_once_stopped() {
        for stop_confirmed in [true, false] {
            let (_env, home, root, store, meta) = fixture();
            let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
            let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
                write_pid_marker(home.path(), child.vm_name, &dead_marker());
                Ok(())
            };
            let dispatched = bound.dispatch_test_hvf_with(
                &store,
                &anchor,
                mvm_hostd::plan_admission::TestForkHooks {
                    restorer: &restorer,
                    acknowledge: &|_| anyhow::bail!("guest did not acknowledge PostRestore"),
                    stop_child: &|_| {
                        anyhow::ensure!(stop_confirmed, "stop not confirmed");
                        Ok(())
                    },
                },
            );
            assert!(dispatched.result.is_err());
            assert!(
                store
                    .read_meta(&CheckpointId::new("child-checkpoint"))
                    .is_err()
            );
            assert_eq!(
                mvm_core::config::vm_state_dir_at(home.path(), "child-vm")
                    .join(mvm_runtime::vm::admission::UNACKNOWLEDGED_FORK_MARKER)
                    .exists(),
                !stop_confirmed,
                "reconcile retries only an unconfirmed stop"
            );
        }
    }

    #[test]
    fn a_machine_that_reuses_a_failed_forks_name_survives_reconcile() {
        use mvm_runtime::vm::reconcile::{ConvergeOpts, FsReconcileActions, FsRuntimeView, sweep};

        let (_env, home, root, store, meta) = fixture();
        let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
        let restorer = |_: &mvm_runtime::checkpoint::RestoredChild<'_>| -> Result<()> {
            anyhow::bail!("restore failed before any VMM")
        };
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| Ok(()));
        assert!(dispatched.result.is_err());

        // What every cold launch does before it starts a VMM under the name.
        let launch =
            mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire("child-vm").unwrap();
        launch.require_cold_state().expect("the name is free");
        write_pid_marker(home.path(), "child-vm", &live_marker());
        drop(launch);

        let vms = home.path().join("vms");
        let report = sweep(
            &mut mvm_runtime::vm::name_registry::VmNameRegistry::default(),
            &FsRuntimeView::new(&vms),
            &FsReconcileActions::new(&vms)
                .with_stop_fork(|_| anyhow::bail!("an unrelated machine must not be stopped")),
            &ConvergeOpts::default(),
        );
        assert!(report.unacknowledged_fork_stopped.is_empty(), "{report:?}");
        assert!(report.errors.is_empty(), "{report:?}");
    }

    #[test]
    fn a_name_whose_unconfirmed_fork_still_runs_is_not_taken_over() {
        let (_env, home, _root, _store, _meta) = fixture();
        let state = mvm_core::config::vm_state_dir_at(home.path(), "child-vm");
        mvm_runtime::vm::admission::record_unacknowledged_fork(&state).unwrap();
        write_pid_marker(home.path(), "child-vm", &live_marker());
        let launch =
            mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire("child-vm").unwrap();
        let error = launch.require_cold_state().expect_err("still running");
        assert!(
            format!("{error:#}").contains("unconfirmed fork"),
            "{error:#}"
        );
        assert!(
            state
                .join(mvm_runtime::vm::admission::UNACKNOWLEDGED_FORK_MARKER)
                .exists()
        );
    }

    #[test]
    fn a_parent_quarantined_before_dispatch_never_has_its_memory_loaded() {
        let (_env, home, root, store, meta) = fixture();
        let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
        contain(home.path(), quarantine_of("parent-vm"));
        let restored = std::cell::Cell::new(false);
        let restorer = |_: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            restored.set(true);
            Ok(())
        };
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| Ok(()));
        let error = dispatched.result.expect_err("a contained parent");
        assert!(format!("{error:#}").contains("quarantined"), "{error:#}");
        assert!(!restored.get(), "no vCPU runs a contained parent's memory");
        assert!(
            !mvm_runtime::vm::admission::is_unconfirmed_fork(&mvm_core::config::vm_state_dir_at(
                home.path(),
                "child-vm"
            )),
            "nothing was started, so nothing is left marked"
        );
    }

    #[test]
    fn a_fork_onto_a_running_machines_name_touches_nothing() {
        let (_env, home, root, store, meta) = fixture();
        let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
        write_pid_marker(home.path(), "child-vm", &live_marker());
        let state = mvm_core::config::vm_state_dir_at(home.path(), "child-vm");
        let restored = std::cell::Cell::new(false);
        let restorer = |_: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            restored.set(true);
            Ok(())
        };
        let stopped = std::cell::Cell::new(false);
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| {
            stopped.set(true);
            Ok(())
        });
        let error = dispatched.result.expect_err("the name is taken");
        assert!(
            format!("{error:#}").contains("a machine is running"),
            "{error:#}"
        );
        assert!(!restored.get() && !stopped.get());
        assert!(!mvm_runtime::vm::admission::is_unconfirmed_fork(&state));
        assert!(!root.path().join("child-vm").exists(), "nothing was cloned");
    }

    #[test]
    fn preparing_a_fork_onto_a_running_machines_name_writes_nothing_there() {
        let (_env, home, root, store, meta) = fixture();
        write_pid_marker(home.path(), "child-vm", &live_marker());
        let state = mvm_core::config::vm_state_dir_at(home.path(), "child-vm");
        let before = std::fs::read_dir(&state).unwrap().count();
        let error = prepare_vm_full_fork(&store, request(&meta, root.path()))
            .err()
            .expect("the name is taken");
        assert!(
            format!("{error:#}").contains("a machine is running"),
            "{error:#}"
        );
        assert_eq!(std::fs::read_dir(&state).unwrap().count(), before);
    }

    #[test]
    fn a_child_that_cannot_be_stopped_after_a_commit_failure_is_re_marked() {
        let (_env, home, root, store, meta) = fixture();
        let (bound, store, anchor, _) = bound_fork(&store, &meta, root.path());
        let state = mvm_core::config::vm_state_dir("child-vm");
        let record = store.root().join("child-checkpoint");
        let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            write_pid_marker(home.path(), child.vm_name, &live_marker());
            // A file where the child's record directory goes: the commit,
            // which runs after the mark is cleared, fails.
            std::fs::write(&record, b"")?;
            Ok(())
        };
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| {
            anyhow::bail!("stop not confirmed")
        });
        let error = dispatched.result.expect_err("the commit fails");
        assert!(
            error
                .downcast_ref::<mvm_runtime::checkpoint::ForkStopUncertain>()
                .is_some(),
            "{error:#}"
        );
        assert!(mvm_runtime::vm::admission::is_unconfirmed_fork(&state));
    }

    #[test]
    fn a_failed_fork_whose_vmm_still_runs_stays_charged() {
        let (_env, home, root, store, meta) = fixture();
        configure_host_budget(home.path(), BUDGET_MIB);
        let (bound, store, anchor, memory_mib) = bound_fork(&store, &meta, root.path());
        let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            write_pid_marker(home.path(), child.vm_name, &live_marker());
            anyhow::bail!("restore failed and could not reap its process")
        };
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| Ok(()));
        assert!(dispatched.result.is_err());
        drop(dispatched.admitted);
        // A VMM that may still run keeps exactly its own capacity reserved.
        assert_headroom(BUDGET_MIB - memory_mib);
    }

    #[test]
    fn many_forks_fill_a_budget_sized_for_them_and_the_next_is_refused() {
        const FORKS: u64 = 4;
        let (_env, home, root, store, meta) = fixture();
        let memory_mib = prepare_vm_full_fork(&store, request(&meta, root.path()))
            .unwrap()
            .admitted_plan()
            .resources
            .mem_mib;
        configure_host_budget(home.path(), FORKS * memory_mib);
        let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            write_pid_marker(home.path(), child.vm_name, &live_marker());
            Ok(())
        };
        for fork in 0..FORKS {
            let mut forked = request(&meta, root.path());
            forked.child_id = CheckpointId::new(format!("child-checkpoint-{fork}"));
            forked.child_name = format!("child-vm-{fork}");
            forked.destination = root.path().join(&forked.child_name);
            let prepared = prepare_vm_full_fork(&store, forked).unwrap();
            let dispatched = prepared.dispatch_with_test_hvf(&restorer);
            dispatched
                .result
                .unwrap_or_else(|e| panic!("fork {fork}: {e:#}"));
        }
        let mut over = request(&meta, root.path());
        over.child_name = "one-too-many".into();
        let error = prepare_vm_full_fork(&store, over)
            .err()
            .expect("a budget full of running forks refuses the next one");
        assert!(
            format!("{error:#}").contains("exceed this host's budget"),
            "{error:#}"
        );
    }

    #[test]
    fn without_a_host_budget_a_vm_full_fork_records_its_charge_like_a_cold_launch() {
        let (_env, home, root, store, meta) = fixture();
        let (bound, store, anchor, memory_mib) = bound_fork(&store, &meta, root.path());
        let restorer = |child: &mvm_runtime::checkpoint::RestoredChild<'_>| {
            write_pid_marker(home.path(), child.vm_name, &live_marker());
            Ok(())
        };
        let dispatched = bound.dispatch_test_hvf(&store, &restorer, &anchor, &|_| Ok(()));
        dispatched.result.expect("an unbudgeted fork");
        assert_eq!(
            mvm_hostd::admission_budget::committed_at(home.path()).memory_mib,
            memory_mib,
            "the fork child is visible to committed(), as a cold launch is"
        );
        assert!(
            !home.path().join("admission-budget").exists(),
            "no reservation ledger without a budget"
        );
    }

    #[test]
    fn retained_fork_keeps_uncertain_stop_custody() {
        let (error, restored, stopped) = retained_fork_contained_after_admission(true);
        assert!(restored, "restorer was not invoked: {error:#}");
        assert_eq!(stopped, vec!["child-vm"]);
        let uncertain = error
            .downcast_ref::<mvm_runtime::checkpoint::ForkStopUncertain>()
            .unwrap_or_else(|| panic!("expected ForkStopUncertain: {error:#}"));
        assert_eq!(uncertain.name, "child-vm");
    }
}
