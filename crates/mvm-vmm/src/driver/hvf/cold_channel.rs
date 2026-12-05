//! Original native launch, authenticated stream, and stop custody.

use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, bail};

use super::{
    ConnectedInstance, HandoffConfig, HvfInstance, HvfRunningVm, HvfSupervisorConfig,
    OwnedInstance, SupervisorLaunchPolicy, VmId, VmmSpec, boot_retaining_child,
};

pub(super) struct BootInputFiles<'a> {
    pub(super) kernel: Option<&'a crate::host::restore_image::VerifiedRestoreFile>,
    pub(super) images: Option<&'a crate::host::boot_images::FrozenBootImageBytes>,
    /// The digest the verified runtime declares for the spec's initramfs.
    pub(super) initramfs_sha256: Option<&'a str>,
    pub(super) writable: Option<&'a crate::driver::prepared_disks::PreparedWritableDisks>,
    pub(super) data: Option<&'a crate::driver::readonly_data::PreparedReadOnlyDataDisk>,
}

impl BootInputFiles<'_> {
    pub(super) fn project(&self, spec: &VmmSpec, cfg: &mut HvfSupervisorConfig) -> Result<()> {
        use std::os::fd::AsRawFd;
        cfg.kernel_fd = self.kernel.map(|kernel| kernel.file().as_raw_fd());
        cfg.boot_image_fds = self.images.map(|images| {
            use mvm_core::registry_pack_boot::BootImageAsset as Role;
            crate::host::hvf_supervisor::BootImageFds {
                rootfs: images.file(Role::Rootfs).as_raw_fd(),
                verity: images.file(Role::Verity).as_raw_fd(),
                metadata: images.file(Role::Metadata).as_raw_fd(),
                root_hash: images.file(Role::RootHash).as_raw_fd(),
            }
        });
        if let Some(sha256) = self.initramfs_sha256 {
            let path = cfg
                .initramfs
                .as_ref()
                .context("a checked boot needs its initramfs")?
                .path()
                .to_path_buf();
            cfg.initramfs = Some(crate::host::hvf_supervisor::HvfInitramfs::Checked {
                path,
                sha256: sha256.to_owned(),
            });
        }
        if let Some(images) = self.images {
            anyhow::ensure!(
                cfg.kernel_fd.is_some() && cfg.caller_registration.is_some(),
                "frozen images require the original kernel and caller registration"
            );
            anyhow::ensure!(
                matches!(
                    cfg.initramfs,
                    Some(crate::host::hvf_supervisor::HvfInitramfs::Checked { .. })
                ),
                "a checked boot needs its initramfs's verified digest"
            );
            let claims = cfg.boot_image_claims().map_err(anyhow::Error::msg)?;
            anyhow::ensure!(
                claims.root_hash() == images.root_hash(),
                "projected command differs from original frozen image hash"
            );
        }
        if let Some(writable) = self.writable {
            let mut ordered = spec.blocks.iter().collect::<Vec<_>>();
            ordered.sort_by_key(|block| block.slot);
            cfg.writable_disk_fds = writable
                .iter()
                .map(|(slot, image)| {
                    let disk = ordered
                        .iter()
                        .position(|block| block.slot == slot)
                        .context("prepared writable slot missing from HVF spec")?;
                    Ok(crate::host::hvf_supervisor::HvfWritableDiskFds {
                        disk,
                        backing: image.backing().as_raw_fd(),
                        sidecar: image.sidecar().as_raw_fd(),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
        }
        if let Some(data) = self.data {
            data.validate_spec(spec)?;
            cfg.readonly_data_disk_fds = vec![crate::host::hvf_supervisor::HvfReadOnlyDataDiskFd {
                disk: usize::from(crate::driver::readonly_data::INPUT_DATA_SLOT),
                fd: data.file().as_raw_fd(),
                expected: data.expectation().clone(),
            }];
        }
        cfg.validate_readonly_data_disks()
            .map_err(anyhow::Error::msg)?;
        Ok(())
    }

    pub(super) fn inheritance_vector(cfg: &HvfSupervisorConfig) -> Result<Vec<i32>> {
        let mut inherited = cfg.kernel_fd.into_iter().collect::<Vec<_>>();
        if let Some(images) = cfg.boot_image_fds {
            inherited.extend(images.descriptors());
        }
        for disk in &cfg.writable_disk_fds {
            inherited.extend([disk.backing, disk.sidecar]);
        }
        inherited.extend(cfg.readonly_data_disk_fds.iter().map(|disk| disk.fd));
        anyhow::ensure!(
            inherited.iter().all(|fd| *fd > 2)
                && inherited
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == inherited.len(),
            "native boot descriptors must be distinct original files"
        );
        let mut objects = std::collections::BTreeSet::new();
        for fd in &inherited {
            // SAFETY: fstat only inspects a borrowed live descriptor.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            anyhow::ensure!(
                // SAFETY: stat is a valid exclusive output pointer.
                unsafe { libc::fstat(*fd, &mut stat) } == 0
                    && objects.insert((stat.st_dev, stat.st_ino)),
                "native boot descriptors alias an underlying object"
            );
        }
        Ok(inherited)
    }
}

pub(super) fn boot_prepared(
    spec: &VmmSpec,
    files: crate::driver::prepared_disks::PreparedBootFiles<'_>,
) -> Result<Box<dyn crate::driver::traits::RunningVm>> {
    files.writable.validate_spec(spec)?;
    if let Some(data) = &files.data {
        data.validate_spec(spec)?;
    }
    boot_with_custody(
        spec,
        None,
        None,
        SupervisorLaunchPolicy::legacy(),
        BootInputFiles {
            kernel: files.kernel,
            images: None,
            initramfs_sha256: None,
            writable: Some(&files.writable),
            data: files.data.as_ref(),
        },
    )
    .map(|vm| Box::new(vm) as Box<dyn crate::driver::traits::RunningVm>)
    .map_err(anyhow::Error::new)
}

pub(super) fn boot_with_custody(
    spec: &VmmSpec,
    handoff: Option<&HandoffConfig>,
    exclusive_image_lock: Option<&Path>,
    policy: SupervisorLaunchPolicy,
    files: BootInputFiles<'_>,
) -> std::result::Result<HvfRunningVm, ColdHvfBootFailure> {
    let mut child = None;
    let mut rollback = None;
    boot_retaining_child(
        spec,
        handoff,
        exclusive_image_lock,
        &mut child,
        &mut rollback,
        &policy,
        files,
    )
    .map_err(|error| {
        let outcome = match (child, rollback) {
            (Some(child), None) => FailedLaunchOutcome::Unconfirmed {
                child,
                vm_name: spec.name.clone(),
            },
            (None, Some(proof)) => FailedLaunchOutcome::ConfirmedRollback(proof),
            (None, None) => FailedLaunchOutcome::NeverLaunched,
            (Some(child), Some(_)) => FailedLaunchOutcome::Unconfirmed {
                child,
                vm_name: spec.name.clone(),
            },
        };
        ColdHvfBootFailure {
            error: Some(error),
            custody: Some(Box::new(std::sync::Mutex::new(FailedLaunchCustody {
                outcome,
                supporting: Vec::new(),
            }))),
        }
    })
}

pub(super) fn failed_owned_boot(
    original: anyhow::Error,
    pending: &mut Option<std::process::Child>,
    vm: &str,
    rollback: &mut Option<crate::host::hvf_stop::ConfirmedExit>,
) -> anyhow::Error {
    let Some(child) = pending.as_mut() else {
        return original.context("owned supervisor handle unavailable");
    };
    if matches!(child.try_wait(), Ok(Some(_))) {
        return original.context("owned supervisor exited; runtime evidence retained");
    }
    let cleanup = ConnectedInstance::connect_owned(vm, child.id())
        .and_then(ConnectedInstance::stop)
        .and_then(|proof| {
            proof.verify_current()?;
            child.wait()?;
            Ok(proof)
        });
    match cleanup {
        Ok(proof) => {
            *rollback = Some(proof);
            drop(pending.take());
            original.context("owned HVF rollback confirmed; runtime evidence retained")
        }
        Err(error) => {
            // Both failures are shown: the boot's own, and why the rollback
            // could not be confirmed. Folding the second into a context
            // value printed only its first line and dropped the cause.
            original.context(format!(
                "safe HVF rollback unconfirmed; custody retained ({error:#})"
            ))
        }
    }
}

pub(super) fn require_cold_config(config: &HvfSupervisorConfig) -> Result<()> {
    anyhow::ensure!(
        config.restore_ram.is_none()
            && config.restore_frame.is_none()
            && config.restore_fds.is_none()
            && config.handoff_socket.is_none()
            && config.handoff_root.is_none()
            && config.handoff_verify_key.is_none()
            && config.builder_egress_endpoint.is_none()
            && !config.trusted_builder_egress
            && config.exclusive_image_lock.is_none()
            && config.writable_disk_fds.is_empty()
            && config.readonly_data_disk_fds.is_empty()
            && config.builder_control_sockets.is_empty(),
        "cold HVF channel refuses restore, fork, handoff and builder configurations"
    );
    let hostname = format!("mvm.hostname={}", config.vm_name);
    anyhow::ensure!(
        config.cmdline.as_deref().is_some_and(|cmdline| {
            cmdline
                .split_whitespace()
                .filter(|token| token.starts_with("mvm.hostname="))
                .eq([hostname.as_str()])
        }),
        "cold HVF channel refuses identity-free factory-parent boot configuration"
    );
    anyhow::ensure!(cfg!(target_os = "macos"), "cold HVF custody requires macOS");
    Ok(())
}

/// A failed fresh launch keeps the exact child, including on rollback
/// uncertainty. This is not a channel and cannot authenticate guest RPCs.
#[must_use = "retain failed native launch custody until stop is confirmed"]
pub struct ColdHvfBootFailure {
    error: Option<anyhow::Error>,
    custody: Option<Box<std::sync::Mutex<FailedLaunchCustody>>>,
}

enum FailedLaunchOutcome {
    NeverLaunched,
    ConfirmedRollback(crate::host::hvf_stop::ConfirmedExit),
    Unconfirmed {
        child: std::process::Child,
        vm_name: String,
    },
}

struct FailedLaunchCustody {
    outcome: FailedLaunchOutcome,
    // Runtime guards can travel inside legacy anyhow errors without an upward
    // dependency. The mutex makes Send-only guard aggregates safe to carry in
    // an Error; they are never exposed as generation authority.
    supporting: Vec<Box<dyn Send>>,
}

impl std::fmt::Debug for ColdHvfBootFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColdHvfBootFailure")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for ColdHvfBootFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self.error(), f)
    }
}

impl std::error::Error for ColdHvfBootFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error().as_ref())
    }
}

impl ColdHvfBootFailure {
    /// Synthetic legacy-boundary value for custody-classification tests.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn test_fixture() -> Self {
        Self {
            error: Some(anyhow::anyhow!("synthetic native launch custody")),
            custody: Some(Box::new(std::sync::Mutex::new(FailedLaunchCustody {
                outcome: FailedLaunchOutcome::NeverLaunched,
                supporting: Vec::new(),
            }))),
        }
    }

    /// Synthetic unconfirmed child custody for cross-crate classification tests.
    #[cfg(all(feature = "test-support", unix))]
    #[doc(hidden)]
    pub fn uncertain_test_fixture() -> Self {
        let child = mvm_core::env_hygiene::helper_command("sh")
            .args(["-c", "while :; do sleep 60; done"])
            .spawn()
            .expect("spawn synthetic uncertain native child");
        Self {
            error: Some(anyhow::anyhow!("synthetic unconfirmed native launch")),
            custody: Some(Box::new(std::sync::Mutex::new(FailedLaunchCustody {
                outcome: FailedLaunchOutcome::Unconfirmed {
                    child,
                    vm_name: "synthetic-uncertain-native".into(),
                },
                supporting: Vec::new(),
            }))),
        }
    }

    /// Reap the synthetic child without requiring an HVF supervisor endpoint.
    #[cfg(all(feature = "test-support", unix))]
    #[doc(hidden)]
    pub fn reap_uncertain_test_fixture(mut self) {
        let custody = self.custody_mut();
        if let FailedLaunchOutcome::Unconfirmed { child, .. } = &mut custody.outcome {
            let _ = child.kill();
            let _ = child.wait();
        }
        custody.outcome = FailedLaunchOutcome::NeverLaunched;
    }

    pub fn error(&self) -> &anyhow::Error {
        self.error
            .as_ref()
            .expect("failed launch error is present until consumed")
    }

    fn custody_mut(&mut self) -> &mut FailedLaunchCustody {
        self.custody
            .as_mut()
            .expect("failed launch custody remains present")
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Preserve supporting guards through legacy error boundaries. Dropping
    /// this error retains the entire aggregate only for unconfirmed launches.
    pub fn retain_support(mut self, support: impl Send + 'static) -> Self {
        self.custody_mut().supporting.push(Box::new(support));
        self
    }

    /// Text-only conversion is permitted only when no child was launched or
    /// an actual authenticated rollback proof was retained after reaping.
    pub fn into_released_error(mut self) -> std::result::Result<anyhow::Error, Self> {
        match self.custody_mut().outcome {
            FailedLaunchOutcome::NeverLaunched | FailedLaunchOutcome::ConfirmedRollback(_) => {
                Ok(self
                    .error
                    .take()
                    .expect("failed launch error not consumed twice"))
            }
            FailedLaunchOutcome::Unconfirmed { .. } => Err(self),
        }
    }

    pub fn retry_stop(&mut self) -> Result<()> {
        let custody = self.custody_mut();
        let (child, vm_name) = match &mut custody.outcome {
            FailedLaunchOutcome::NeverLaunched => return Ok(()),
            FailedLaunchOutcome::ConfirmedRollback(proof) => return proof.verify_current(),
            FailedLaunchOutcome::Unconfirmed { child, vm_name } => (child, vm_name),
        };
        anyhow::ensure!(
            child.try_wait()?.is_none(),
            "failed native launch exited before authenticated adoption; retain uncertain custody"
        );
        let proof = ConnectedInstance::connect_owned(vm_name, child.id())?.stop()?;
        proof.verify_current()?;
        child.wait()?;
        custody.outcome = FailedLaunchOutcome::ConfirmedRollback(proof);
        Ok(())
    }

    /// Whether the VMM process this launch spawned is gone, as seen on the child
    /// handle it kept. An exit is not rollback proof: custody stays retained.
    pub fn vmm_exited(&mut self) -> bool {
        match &mut self.custody_mut().outcome {
            FailedLaunchOutcome::NeverLaunched | FailedLaunchOutcome::ConfirmedRollback(_) => true,
            FailedLaunchOutcome::Unconfirmed { child, .. } => {
                matches!(child.try_wait(), Ok(Some(_)))
            }
        }
    }

    /// Borrow only the actual authenticated rollback outcome already held.
    pub fn confirmed_exit(&mut self) -> Option<&crate::host::hvf_stop::ConfirmedExit> {
        match &self.custody_mut().outcome {
            FailedLaunchOutcome::ConfirmedRollback(proof) => Some(proof),
            FailedLaunchOutcome::NeverLaunched | FailedLaunchOutcome::Unconfirmed { .. } => None,
        }
    }
}

impl Drop for ColdHvfBootFailure {
    fn drop(&mut self) {
        if let Some(mut custody) = self.custody.take() {
            let state = custody
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(state.outcome, FailedLaunchOutcome::Unconfirmed { .. }) {
                std::mem::forget(custody);
            }
        }
    }
}

#[derive(PartialEq)]
enum ColdChannelState {
    Unopened,
    Authenticated,
    Uncertain,
    Stopped,
}

/// Opaque transport/generation custody, never workload admission. Only the
/// concrete fresh driver can construct this owner; attach cannot promote one.
#[must_use = "retain the native owner and session on stop uncertainty"]
pub struct ColdHvfOwner {
    custody: Option<ColdNativeCustody>,
}

/// Concrete cold-native resource custody, without admission or warm authority.
pub type RetainedHvfLaunch = ColdHvfOwner;

struct ColdNativeCustody {
    vm: HvfRunningVm,
    bridge: ColdBridge,
}

struct ColdBridge {
    state: ColdChannelState,
    stream: Option<std::os::unix::net::UnixStream>,
    session: Option<mvm_agentd::vsock::AuthenticatedSession>,
    first_guest_key: Option<ed25519_dalek::VerifyingKey>,
}

impl ColdBridge {
    const fn unopened() -> Self {
        Self {
            state: ColdChannelState::Unopened,
            stream: None,
            session: None,
            first_guest_key: None,
        }
    }
}

impl ColdHvfOwner {
    pub(super) fn from_fresh(vm: HvfRunningVm) -> Self {
        Self {
            custody: Some(ColdNativeCustody {
                vm,
                bridge: ColdBridge::unopened(),
            }),
        }
    }

    pub fn instance(&self) -> Result<&HvfInstance> {
        Ok(self.inner().owned()?.instance())
    }

    fn inner(&self) -> &ColdNativeCustody {
        self.custody
            .as_ref()
            .expect("native owner custody remains present")
    }

    fn inner_mut(&mut self) -> &mut ColdNativeCustody {
        self.custody
            .as_mut()
            .expect("native owner custody remains present")
    }

    pub fn id(&self) -> &VmId {
        &self.inner().vm.id
    }

    pub fn open(&mut self) -> Result<()> {
        self.inner_mut().open()
    }

    /// Whether this owner's VMM child has exited. Not authenticated stop proof.
    pub fn vmm_exited(&self) -> bool {
        self.inner()
            .vm
            .owned
            .as_ref()
            .is_some_and(crate::host::hvf_stop::OwnedInstance::child_exited)
    }

    pub fn validate_live(&self) -> Result<()> {
        let custody = self.inner();
        anyhow::ensure!(
            custody.bridge.state == ColdChannelState::Authenticated,
            "native authenticated session is not usable"
        );
        custody.owned()?.validate_agent_bridge(
            custody
                .bridge
                .stream
                .as_ref()
                .context("retained native stream missing")?,
        )
    }

    pub fn call_unary(
        &mut self,
        request: &mvm_agentd::vsock::GuestRequest,
    ) -> Result<mvm_agentd::vsock::GuestResponse> {
        self.inner_mut().call_unary(request)
    }

    pub fn exec(
        &mut self,
        request: &mvm_agentd::vsock::GuestRequest,
        on_event: impl FnMut(&mvm_agentd::vsock::ExecEvent),
    ) -> Result<mvm_agentd::vsock::ExecEvent> {
        self.inner_mut().exec(request, on_event)
    }

    pub fn entrypoint(
        &mut self,
        request: &mvm_agentd::vsock::GuestRequest,
        on_event: impl FnMut(&mvm_agentd::vsock::EntrypointEvent),
    ) -> Result<mvm_agentd::vsock::EntrypointEvent> {
        self.inner_mut().entrypoint(request, on_event)
    }

    pub fn stop(&mut self) -> Result<()> {
        self.stop_confirmed().map(|_| ())
    }

    /// An actual terminal proof from the original retained instance.
    pub fn stop_confirmed(&mut self) -> Result<crate::host::hvf_stop::ConfirmedExit> {
        self.inner_mut().stop_confirmed()
    }
}

impl Drop for ColdHvfOwner {
    fn drop(&mut self) {
        if let Some(custody) = self.custody.take()
            && custody.vm.owned.is_some()
            && custody.bridge.state != ColdChannelState::Stopped
        {
            // Abandonment is not exit proof or recovery. Keep the original
            // owner to retry; Drop must not discard its native/session handles.
            std::mem::forget(custody);
        }
    }
}

impl ColdNativeCustody {
    fn owned(&self) -> Result<&OwnedInstance> {
        self.vm
            .owned
            .as_ref()
            .context("reattached HVF handle has no original child")
    }

    /// The sole connection attempt. Even a failed handshake retains its stream
    /// and disables retry; there is no name-based reconnect path.
    pub(crate) fn open(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.bridge.state == ColdChannelState::Unopened,
            "cold HVF channel cannot reconnect"
        );
        self.bridge.state = ColdChannelState::Uncertain;
        self.vm
            .owned
            .as_ref()
            .context("reattached HVF handle has no original child")?
            .open_agent_bridge(&self.vm.agent_socket, &mut self.bridge.stream)
            .context("open the original native agent bridge")?;
        let ColdBridge {
            stream,
            session,
            first_guest_key,
            ..
        } = &mut self.bridge;
        let stream = stream.as_mut().context("native bridge missing")?;
        stream.set_read_timeout(Some(mvm_agentd::vsock::COLD_GUEST_AGENT_READY_BUDGET))?;
        stream.set_write_timeout(Some(mvm_agentd::vsock::COLD_GUEST_AGENT_READY_BUDGET))?;
        mvm_agentd::vsock::run_with_stream_deadline(
            stream,
            Instant::now()
                .checked_add(mvm_agentd::vsock::COLD_GUEST_AGENT_READY_BUDGET)
                .context("cold guest handshake deadline overflow")?,
            |stream| {
                let (authenticated, key) =
                    mvm_agentd::vsock::open_peer_authenticated_session(stream)?;
                // Store a completed handshake before the deadline helper's
                // final check: even a late completion must retain its first
                // real key and session on the uncertainty path.
                *session = Some(authenticated);
                *first_guest_key = Some(key);
                Ok(())
            },
        )
        .context("authenticate the guest on the original native bridge")?;
        self.owned()?.validate_agent_bridge(
            self.bridge
                .stream
                .as_ref()
                .context("native bridge missing")?,
        )?;
        self.bridge.state = ColdChannelState::Authenticated;
        Ok(())
    }

    fn begin_request(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.bridge.state == ColdChannelState::Authenticated,
            "cold HVF session is not usable"
        );
        self.bridge.state = ColdChannelState::Uncertain;
        self.bridge
            .first_guest_key
            .as_ref()
            .context("first authenticated guest key missing")?;
        self.owned()?.validate_agent_bridge(
            self.bridge
                .stream
                .as_ref()
                .context("native bridge missing")?,
        )
    }

    fn finish_request(&mut self) -> Result<()> {
        self.owned()?.validate_agent_bridge(
            self.bridge
                .stream
                .as_ref()
                .context("native bridge missing")?,
        )?;
        self.bridge.state = ColdChannelState::Authenticated;
        Ok(())
    }

    /// Protected activation or flush on the retained session; response
    /// contracts are checked before the caller can interpret an ACK.
    pub(crate) fn call_unary(
        &mut self,
        request: &mvm_agentd::vsock::GuestRequest,
    ) -> Result<mvm_agentd::vsock::GuestResponse> {
        use mvm_agentd::vsock::GuestRequest;
        anyhow::ensure!(
            matches!(
                request,
                GuestRequest::ActivateEnvironment(_) | GuestRequest::SyncFilesystems
            ),
            "cold HVF unary request outside activation/flush"
        );
        self.begin_request()?;
        let stream = self
            .bridge
            .stream
            .as_mut()
            .context("native bridge missing")?;
        let session = self
            .bridge
            .session
            .as_mut()
            .context("guest session missing")?;
        stream.set_read_timeout(None)?;
        let response = mvm_agentd::vsock::run_with_stream_deadline(
            stream,
            Instant::now()
                .checked_add(std::time::Duration::from_secs(30))
                .context("cold guest unary deadline overflow")?,
            |stream| {
                session.write(stream, request)?;
                Ok(mvm_agentd::vsock::check_response(
                    request,
                    session.read(stream)?,
                )?)
            },
        )?;
        self.finish_request()?;
        Ok(response)
    }

    pub(crate) fn exec(
        &mut self,
        request: &mvm_agentd::vsock::GuestRequest,
        on_event: impl FnMut(&mvm_agentd::vsock::ExecEvent),
    ) -> Result<mvm_agentd::vsock::ExecEvent> {
        let mvm_agentd::vsock::GuestRequest::Exec {
            timeout_secs: Some(seconds),
            ..
        } = request
        else {
            bail!("cold native Exec requires an explicit execution deadline");
        };
        anyhow::ensure!(*seconds > 0, "cold native Exec deadline must be positive");
        let budget = std::time::Duration::from_secs(*seconds)
            .checked_add(std::time::Duration::from_secs(5))
            .context("cold Exec deadline overflow")?;
        let deadline = Instant::now()
            .checked_add(budget)
            .context("cold Exec deadline overflow")?;
        self.begin_request()?;
        let stream = self
            .bridge
            .stream
            .as_mut()
            .context("native bridge missing")?;
        let session = self
            .bridge
            .session
            .as_mut()
            .context("guest session missing")?;
        stream.set_read_timeout(None)?;
        let result = mvm_agentd::vsock::run_with_stream_deadline(stream, deadline, |stream| {
            mvm_agentd::vsock::send_exec_on_authenticated_session(
                stream, session, request, on_event,
            )
        })?;
        self.finish_request()?;
        Ok(result)
    }

    fn entrypoint(
        &mut self,
        request: &mvm_agentd::vsock::GuestRequest,
        on_event: impl FnMut(&mvm_agentd::vsock::EntrypointEvent),
    ) -> Result<mvm_agentd::vsock::EntrypointEvent> {
        use mvm_agentd::vsock::GuestRequest;
        let seconds = match request {
            GuestRequest::RunEntrypoint {
                timeout_secs,
                stream_input: false,
                ..
            }
            | GuestRequest::AgentPrompt { timeout_secs, .. } => *timeout_secs,
            _ => bail!("cold native entrypoint requires a one-shot original entrypoint verb"),
        };
        anyhow::ensure!(seconds > 0, "cold entrypoint deadline must be positive");
        let budget = std::time::Duration::from_secs(seconds)
            .checked_add(std::time::Duration::from_secs(5))
            .context("cold entrypoint deadline overflow")?;
        let deadline = Instant::now()
            .checked_add(budget)
            .context("cold entrypoint deadline overflow")?;
        self.begin_request()?;
        let stream = self
            .bridge
            .stream
            .as_mut()
            .context("native bridge missing")?;
        let session = self
            .bridge
            .session
            .as_mut()
            .context("guest session missing")?;
        // One overall deadline closes the exact socket on expiry. No
        // timeout-and-continue can consume a partially read protected frame.
        stream.set_read_timeout(None)?;
        let terminal = mvm_agentd::vsock::run_with_stream_deadline(stream, deadline, |stream| {
            mvm_agentd::vsock::send_entrypoint_on_authenticated_session(
                stream, session, request, on_event,
            )
        })?;
        self.finish_request()?;
        Ok(terminal)
    }

    /// On any error all native, stream and key custody stays in `self`.
    fn stop_confirmed(&mut self) -> Result<crate::host::hvf_stop::ConfirmedExit> {
        let proof = self.owned()?.stop()?;
        proof.verify_current()?;
        self.bridge.state = ColdChannelState::Stopped;
        self.bridge.stream = None;
        self.bridge.session = None;
        Ok(proof)
    }
}

#[cfg(test)]
mod tests {
    /// A rollback that could not adopt the child keeps it, so only that handle
    /// can say whether its VMM is gone.
    #[test]
    fn a_failed_launch_reports_the_exit_of_the_child_it_kept() {
        let child = mvm_core::env_hygiene::helper_command("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let mut failure = super::ColdHvfBootFailure {
            error: Some(anyhow::anyhow!("exited before adoption")),
            custody: Some(Box::new(std::sync::Mutex::new(
                super::FailedLaunchCustody {
                    outcome: super::FailedLaunchOutcome::Unconfirmed {
                        child,
                        vm_name: "kept-child".into(),
                    },
                    supporting: Vec::new(),
                },
            ))),
        };

        assert!(!failure.vmm_exited(), "a running child is not gone");
        // SAFETY: the pid names the child this test spawned and still owns.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !failure.vmm_exited() {
            assert!(std::time::Instant::now() < deadline, "exit never observed");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let failure = failure.into_released_error();
        assert!(failure.is_err(), "an exit alone is not rollback proof");
    }

    use super::super::tests::{sample_paths, spec_with};
    use super::super::{KernelImage, PID_FILE_NAME, relay_supervisor_config};
    use super::*;
    use std::io::Read;

    /// A boot that fails while its supervisor is still running, and whose
    /// rollback cannot be confirmed, reports both causes.
    #[test]
    fn an_unconfirmed_rollback_reports_the_boot_failure_and_why_rollback_failed() {
        let home = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let mut child = Some(
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap(),
        );
        let mut rollback = None;
        let error = failed_owned_boot(
            anyhow::anyhow!("the boot's own failure"),
            &mut child,
            "never-started",
            &mut rollback,
        );
        let shown = format!("{error:#}");
        assert!(shown.contains("the boot's own failure"), "{shown}");
        assert!(shown.contains("safe HVF rollback unconfirmed"), "{shown}");
        assert!(
            shown.contains("HVF control evidence") || shown.contains("custody"),
            "the rollback failure's cause must be shown: {shown}"
        );
        assert!(rollback.is_none());
        let mut child = child.unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[cfg(all(feature = "fc", feature = "libkrun", feature = "qemu"))]
    #[test]
    fn readonly_data_is_refused_by_every_unsupported_backend_before_recipe_dispatch() {
        use crate::driver::prepared_disks::{PreparedBootFiles, PreparedWritableDisks};
        use crate::driver::readonly_data::{DataDiskExpectation, PreparedReadOnlyDataDisk};
        use crate::driver::traits::VmmDriver;
        let drivers: [Box<dyn VmmDriver>; 4] = [
            Box::new(crate::driver::FcDriver::new()),
            Box::new(crate::driver::QemuDriver::new()),
            Box::new(crate::driver::LibkrunDriver::new()),
            Box::new(crate::mock::MockDriver::default()),
        ];
        for driver in drivers {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("input.img");
            let bytes = [17; 512];
            std::fs::write(&path, bytes).unwrap();
            let file = std::fs::File::open(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            let mut spec = spec_with(
                KernelImage::Bundled,
                vec![],
                (0..3)
                    .map(|slot| crate::driver::spec::BlockDev {
                        slot,
                        source: path.clone(),
                        read_only: true,
                        ephemeral: false,
                    })
                    .collect(),
            );
            let data = PreparedReadOnlyDataDisk::bind(
                &spec,
                file,
                DataDiskExpectation {
                    len: 512,
                    sha256: mvm_core::plan::bundle::sha256_hex(&bytes),
                },
            )
            .unwrap();
            // Also refuse on a bad writer recipe if a DATA guard regresses:
            // this fixture must never reach any backend's native boot machinery.
            spec.blocks[1].read_only = false;
            let error = driver
                .boot_custodied(
                    &spec,
                    PreparedBootFiles {
                        kernel: None,
                        writable: PreparedWritableDisks::empty(),
                        data: Some(data),
                    },
                )
                .err()
                .expect("unsupported DATA handoff must refuse");
            assert!(
                error.to_string().contains("read-only DATA descriptor"),
                "{} dispatched beyond its DATA guard: {error:#}",
                driver.name(),
            );
        }
    }

    /// A verified digest makes any launch's initramfs the checked form the
    /// supervisor reads against it, not only a frozen-image boot's.
    #[test]
    fn an_initramfs_digest_projects_the_checked_initramfs_without_frozen_images() {
        let spec = spec_with(KernelImage::Path("/k/Image".into()), vec![], vec![]);
        let digest = "cd".repeat(32);
        let project = |initramfs_sha256| {
            let mut cfg = relay_supervisor_config(&spec, &sample_paths()).unwrap();
            BootInputFiles {
                kernel: None,
                images: None,
                initramfs_sha256,
                writable: None,
                data: None,
            }
            .project(&spec, &mut cfg)
            .map(|()| cfg.initramfs)
        };

        assert_eq!(
            project(Some(&digest)).unwrap(),
            Some(crate::host::hvf_supervisor::HvfInitramfs::Checked {
                path: "/img/initrd.cpio".into(),
                sha256: digest.clone(),
            })
        );
        assert_eq!(
            project(None).unwrap(),
            Some(crate::host::hvf_supervisor::HvfInitramfs::Path(
                "/img/initrd.cpio".into()
            )),
            "a launch without a digest keeps its legacy form"
        );
    }

    #[test]
    fn readonly_data_projects_original_fd_inherits_only_selected_child_and_refuses_cold_owner() {
        use crate::driver::readonly_data::{DataDiskExpectation, PreparedReadOnlyDataDisk};
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.img");
        let bytes = [17; 512];
        std::fs::write(&path, bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let fd = file.as_raw_fd();
        let mut spec = spec_with(
            KernelImage::Path("/unused-kernel".into()),
            vec![],
            (0..4)
                .map(|slot| crate::driver::spec::BlockDev {
                    slot,
                    source: path.clone(),
                    read_only: true,
                    ephemeral: false,
                })
                .collect(),
        );
        spec.cmdline = "init=/init mvm.hostname=w".into();
        spec.blocks.reverse();
        let data = PreparedReadOnlyDataDisk::bind(
            &spec,
            file,
            DataDiskExpectation {
                len: 512,
                sha256: mvm_core::plan::bundle::sha256_hex(&bytes),
            },
        )
        .unwrap();
        let mut cfg = relay_supervisor_config(&spec, &sample_paths()).unwrap();
        BootInputFiles {
            kernel: None,
            images: None,
            initramfs_sha256: None,
            writable: None,
            data: Some(&data),
        }
        .project(&spec, &mut cfg)
        .unwrap();
        assert_eq!(cfg.readonly_data_disk_fds[0].disk, 2);
        assert_eq!(cfg.readonly_data_disk_fds[0].fd, fd);
        assert!(
            cfg.boot_image_fds.is_none(),
            "DATA is not a fifth boot image"
        );
        let inherited = BootInputFiles::inheritance_vector(&cfg).unwrap();
        assert_eq!(inherited, vec![fd]);
        assert!(
            require_cold_config(&cfg)
                .unwrap_err()
                .to_string()
                .contains("builder")
        );
        let probe = format!("test -f /dev/fd/{fd}");
        let mut selected = std::process::Command::new("/bin/sh");
        selected.args(["-c", &probe]);
        mvm_core::env_hygiene::keep_fds(&mut selected, &inherited);
        assert!(selected.status().unwrap().success());
        assert!(
            !std::process::Command::new("/bin/sh")
                .args(["-c", &probe])
                .status()
                .unwrap()
                .success()
        );
        assert_ne!(
            // SAFETY: fcntl(F_GETFD) only reads the flags of `fd`, the original parent descriptor,
            //         which is still open here.
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let alias = data.file().try_clone().unwrap();
        for kernel in [fd, alias.as_raw_fd()] {
            cfg.kernel_fd = Some(kernel);
            assert!(
                BootInputFiles::inheritance_vector(&cfg).is_err(),
                "boot/DATA alias"
            );
        }
        cfg.kernel_fd = None;
        // SAFETY: change only descriptor flags on this owned synthetic fixture.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        assert!(
            BootInputFiles {
                kernel: None,
                images: None,
                initramfs_sha256: None,
                writable: None,
                data: Some(&data),
            }
            .project(&spec, &mut cfg)
            .is_err(),
            "projection must refuse DATA that lost parent close-on-exec protection"
        );
    }

    #[test]
    fn prelaunch_failure_releases_support_and_survives_legacy_anyhow_boundary() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        struct Guard(Arc<AtomicUsize>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let drops = Arc::new(AtomicUsize::new(0));
        let failure = ColdHvfBootFailure {
            error: Some(anyhow::anyhow!("prelaunch refusal")),
            custody: Some(Box::new(std::sync::Mutex::new(FailedLaunchCustody {
                outcome: FailedLaunchOutcome::NeverLaunched,
                supporting: Vec::new(),
            }))),
        }
        .retain_support(Guard(Arc::clone(&drops)));
        let legacy = anyhow::Error::new(failure).context("legacy caller");
        let failure = legacy.downcast::<ColdHvfBootFailure>().unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(failure.into_released_error().is_ok());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn cold_config_refuses_restore_handoff_and_identity_free_parent() {
        let spec = spec_with(KernelImage::Path("/test-kernel".into()), vec![], vec![]);
        let paths = sample_paths();
        let mut config = relay_supervisor_config(&spec, &paths).unwrap();
        config.restore_ram = Some("/test-ram".into());
        assert!(
            require_cold_config(&config)
                .unwrap_err()
                .to_string()
                .contains("restore")
        );
        config.restore_ram = None;
        config.restore_frame = Some("/test-frame".into());
        assert!(
            require_cold_config(&config)
                .unwrap_err()
                .to_string()
                .contains("restore")
        );
        config.restore_frame = None;
        config.handoff_socket = Some("/test-handoff.sock".into());
        assert!(
            require_cold_config(&config)
                .unwrap_err()
                .to_string()
                .contains("handoff")
        );
        config.handoff_socket = None;
        config.cmdline = Some("init=/init".into());
        assert!(
            require_cold_config(&config)
                .unwrap_err()
                .to_string()
                .contains("factory-parent")
        );
        config.cmdline = Some(format!("init=/init mvm.hostname={}", config.vm_name));
        #[cfg(target_os = "macos")]
        assert!(require_cold_config(&config).is_ok());
    }

    #[test]
    fn attached_handle_refuses_cold_open_and_stop_without_losing_retained_stream() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        let directory = tempfile::tempdir().unwrap();
        // Mirrors the actual attach representation, deliberately owned: None.
        // This is a refusal test, not a fabricated native positive witness.
        let mut owner = ColdHvfOwner {
            custody: Some(ColdNativeCustody {
                vm: HvfRunningVm {
                    id: VmId("attached-only".into()),
                    state_dir: directory.path().into(),
                    pid_file: directory.path().join(PID_FILE_NAME),
                    agent_socket: directory.path().join("absent-agent.sock"),
                    instance: HvfInstance {
                        vm_id: "attached-only".into(),
                        boot_nonce: [0; 32],
                    },
                    owned: None,
                },
                bridge: ColdBridge::unopened(),
            }),
        };
        assert!(
            owner
                .open()
                .unwrap_err()
                .to_string()
                .contains("original child")
        );
        assert!(owner.inner().bridge.state == ColdChannelState::Uncertain);
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let fd = stream.as_raw_fd();
        owner.inner_mut().bridge.stream = Some(stream);
        assert!(owner.stop().is_err());
        assert_eq!(
            owner.inner().bridge.stream.as_ref().unwrap().as_raw_fd(),
            fd
        );
        assert!(owner.inner().bridge.state == ColdChannelState::Uncertain);
        assert!(owner.open().unwrap_err().to_string().contains("reconnect"));
        drop(owner);
        // No native child existed in this refusal fixture, so ordinary RAII
        // must release its socket rather than conservatively abandoning it.
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}
