//! The volumes an image-backed `mvm.toml` declares, created on the host and
//! attached read-write to the machine that declares them.
//!
//! A declared volume `NAME` of machine `M` is the managed volume `M_NAME`.
//! Machine names cannot contain `_`, so the split is unambiguous and two
//! machines declaring the same name get separate volumes. Nothing here
//! deletes a volume: a dropped declaration only detaches it.

use anyhow::{Context, Result, anyhow, bail};
use mvm_client::machine_spec::{MachineSpec, overwrite_machine_spec};
use mvm_client::volume::{
    AccessMode, AdmittedProfile, AttachmentRecord, AttachmentRequest, CreateBlockVolumeRequest,
    EncryptionState, VolumeService, VolumeSourceKind,
};
use mvm_core::manifest::DeclaredVolume;
use mvm_core::volume::VolumeName;

/// The host volume that holds `declared` for `machine`: `{machine}_{declared}`.
pub(super) fn volume_name_for(machine: &str, declared: &VolumeName) -> Result<VolumeName> {
    super::validate_machine_name(machine)?;
    VolumeName::new(format!("{machine}_{declared}")).with_context(|| {
        format!(
            "declared volume {declared:?} of machine {machine:?} is stored as \
             {machine}_{declared}, which must fit a volume name; shorten one of them"
        )
    })
}

/// Make `machine`'s declared attachments match `declared`: create each missing
/// volume, attach each one read-write at its guest path, and detach the
/// attachments `previous` (the host names the last reconcile returned) holds
/// that are no longer declared. Attachments not in `previous` were made by
/// hand and are never detached. Returns the host names in declaration order.
///
/// Every declaration is checked before anything changes. A failure after
/// that undoes the attachment changes this call made, so the machine's
/// attachments are what they were; a volume created here stays.
pub(super) fn reconcile_declared(
    service: &dyn VolumeService,
    machine: &str,
    previous: &[String],
    declared: &[DeclaredVolume],
    profile: AdmittedProfile,
) -> Result<Vec<String>> {
    let volumes = service.list_volumes()?;
    let attachments = service.list_attachments(machine)?;
    let mut plan = Vec::with_capacity(declared.len());
    for volume in declared {
        let name = volume_name_for(machine, &volume.name)?;
        let request = AttachmentRequest::builder(machine, name.as_str())?
            .guest_path(&volume.guest)
            .access(AccessMode::ReadWrite)
            .profile(profile)
            .build()?;
        let existing = volumes.iter().find(|record| record.name == name.as_str());
        match existing.map(|record| &record.source) {
            None => {}
            Some(VolumeSourceKind::ManagedBlock { capacity_mib })
                if *capacity_mib == volume.size_mib => {}
            Some(VolumeSourceKind::ManagedBlock { capacity_mib }) => bail!(
                "volume {name} is {capacity_mib} MiB but the manifest declares {} MiB for {:?}; \
                 a declared volume cannot change size",
                volume.size_mib,
                volume.name.as_str()
            ),
            Some(_) => bail!("volume {name} exists and is not a managed block volume"),
        }
        let in_place = match attachments.iter().find(|a| a.guest_path == volume.guest) {
            None => false,
            Some(a) if a.volume == name.as_str() && a.access == AccessMode::ReadWrite => true,
            Some(a) if previous.contains(&a.volume) => false,
            Some(a) => bail!(
                "machine {machine:?} already has volume {:?} attached at {}, where the manifest \
                 declares {:?}; detach it first",
                a.volume,
                a.guest_path,
                volume.name.as_str()
            ),
        };
        if let Some(elsewhere) = attachments.iter().find(|a| {
            a.volume == name.as_str()
                && a.guest_path != volume.guest
                && !previous.contains(&a.volume)
        }) {
            bail!(
                "volume {name} is already attached to machine {machine:?} at {}, but the \
                 manifest declares it at {}; detach it first",
                elsewhere.guest_path,
                volume.guest
            );
        }
        plan.push(Step {
            name,
            request,
            guest: volume.guest.clone(),
            size_mib: volume.size_mib,
            exists: existing.is_some(),
            in_place,
        });
    }

    let mut changes = Vec::new();
    match apply(
        service,
        machine,
        previous,
        &attachments,
        &plan,
        &mut changes,
    ) {
        Ok(()) => Ok(plan
            .into_iter()
            .map(|step| step.name.as_str().to_owned())
            .collect()),
        Err(error) => Err(undo(service, machine, profile, changes, error)),
    }
}

/// One attachment change a reconcile made, kept so a failure can undo it.
enum Change {
    Detached(AttachmentRecord),
    Attached { volume: String, guest_path: String },
}

fn apply(
    service: &dyn VolumeService,
    machine: &str,
    previous: &[String],
    attachments: &[AttachmentRecord],
    plan: &[Step],
    changes: &mut Vec<Change>,
) -> Result<()> {
    for attachment in attachments {
        let kept = plan.iter().any(|step| {
            step.in_place
                && attachment.volume == step.name.as_str()
                && attachment.guest_path == step.guest
        });
        if !kept && previous.contains(&attachment.volume) {
            service.detach(machine, &attachment.guest_path)?;
            changes.push(Change::Detached(attachment.clone()));
        }
    }
    for step in plan.iter().filter(|step| !step.in_place) {
        let name = step.name.as_str();
        if !step.exists {
            let create = CreateBlockVolumeRequest::builder(name)?
                .capacity_mib(step.size_mib)
                .build()?;
            service.create_block_volume(&create)?;
        }
        let (attached, outcome) = attach_volume(service, &step.request, name, &step.guest);
        if attached {
            changes.push(Change::Attached {
                volume: name.to_owned(),
                guest_path: step.guest.clone(),
            });
        }
        outcome?;
    }
    Ok(())
}

/// Attach `request`'s volume, unlocking it for the attach and sealing it again
/// if it was sealed. Says whether the attachment was registered, which can be
/// true even when the result is an error (the volume could not be sealed).
fn attach_volume(
    service: &dyn VolumeService,
    request: &AttachmentRequest,
    name: &str,
    guest: &str,
) -> (bool, Result<()>) {
    let locked = match service.describe_volume(name) {
        Ok(record) => record.encryption == EncryptionState::Locked,
        Err(error) => return (false, Err(error)),
    };
    if locked && let Err(error) = service.unlock_volume(name) {
        return (false, Err(error));
    }
    let attached = service
        .prepare_attachment(request)
        .map(drop)
        .with_context(|| format!("attaching volume {name} at {guest}"));
    let registered = attached.is_ok();
    if !locked {
        return (registered, attached);
    }
    let Err(lock) = service.lock_volume(name) else {
        return (registered, attached);
    };
    let unsealed = format!(
        "volume {name} could not be sealed again ({lock:#}); it is left unlocked with its \
         plaintext on the host: run `mvmctl machine volume lock {name}`"
    );
    let outcome = match attached {
        Ok(()) => Err(anyhow!(unsealed)),
        Err(error) => Err(error.context(unsealed)),
    };
    (registered, outcome)
}

/// Undo `changes` newest first and return `error`, naming any attachment the
/// undo could not put back.
fn undo(
    service: &dyn VolumeService,
    machine: &str,
    profile: AdmittedProfile,
    changes: Vec<Change>,
    error: anyhow::Error,
) -> anyhow::Error {
    let mut wrong = Vec::new();
    for change in changes.into_iter().rev() {
        match change {
            Change::Attached { volume, guest_path } => {
                if let Err(failed) = service.detach(machine, &guest_path) {
                    wrong.push(format!(
                        "{volume} is still attached at {guest_path} ({failed:#})"
                    ));
                }
            }
            Change::Detached(record) => {
                let reattached = AttachmentRequest::builder(machine, &record.volume)
                    .and_then(|builder| {
                        builder
                            .guest_path(&record.guest_path)
                            .access(record.access)
                            .profile(profile)
                            .build()
                    })
                    .and_then(|request| {
                        let (attached, outcome) =
                            attach_volume(service, &request, &record.volume, &record.guest_path);
                        match outcome {
                            Err(failed) if attached => Err(failed.context(format!(
                                "{} was reattached at {}",
                                record.volume, record.guest_path
                            ))),
                            other => other,
                        }
                    });
                if let Err(failed) = reattached {
                    wrong.push(format!(
                        "{} is no longer attached at {} ({failed:#})",
                        record.volume, record.guest_path
                    ));
                }
            }
        }
    }
    if wrong.is_empty() {
        return error;
    }
    error.context(format!(
        "undoing the failed reconcile also failed; machine {machine:?} attachments are now \
         wrong: {}",
        wrong.join("; ")
    ))
}

/// The host names [`reconcile_declared`] will return for `declared`, known
/// before anything changes so the spec can record them.
pub(super) fn host_names(machine: &str, declared: &[DeclaredVolume]) -> Result<Vec<String>> {
    declared
        .iter()
        .map(|volume| Ok(volume_name_for(machine, &volume.name)?.as_str().to_owned()))
        .collect()
}

/// Reconcile the declared volumes of `spec`, which was just saved over
/// `previous` (absent when the machine is new). A refusal puts `previous`
/// back, or removes the new machine and its now-empty attachment registry, so
/// no machine is left that would boot without the volumes its manifest
/// declares.
pub(super) fn attach_or_restore(
    service: &dyn VolumeService,
    spec: &MachineSpec,
    previous: Option<&MachineSpec>,
    declared: &[DeclaredVolume],
) -> Result<()> {
    let previous_names = previous.map_or(&[][..], |old| old.declared_volumes.as_slice());
    if declared.is_empty() && previous_names.is_empty() {
        return Ok(());
    }
    let reconciled = reconcile_declared(
        service,
        &spec.name,
        previous_names,
        declared,
        AdmittedProfile::from_profile_name(&spec.profile),
    );
    let Err(error) = reconciled else {
        return Ok(());
    };
    let restored = match previous {
        Some(old) => overwrite_machine_spec(old),
        None => remove_new_machine(&spec.name),
    };
    match restored {
        Ok(()) => Err(error),
        Err(restore) => Err(error.context(format!(
            "machine {:?} kept its new spec: {restore:#}",
            spec.name
        ))),
    }
}

fn remove_new_machine(name: &str) -> Result<()> {
    let dir = mvm_core::config::machine_state_dir(name);
    std::fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    mvm_client::volume::remove_empty_attachment_registry(name)
}

/// Detach the volumes `spec` declares, keeping the volumes themselves, so a
/// machine created again under the same name reattaches the same data.
pub(super) fn detach_declared(service: &dyn VolumeService, spec: &MachineSpec) -> Result<()> {
    if spec.declared_volumes.is_empty() {
        return Ok(());
    }
    reconcile_declared(
        service,
        &spec.name,
        &spec.declared_volumes,
        &[],
        AdmittedProfile::from_profile_name(&spec.profile),
    )
    .map(drop)
}

struct Step {
    name: VolumeName,
    request: AttachmentRequest,
    guest: String,
    size_mib: u32,
    exists: bool,
    in_place: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_client::profile::RunProfile;
    use mvm_client::volume::{
        AccessMode, AttachmentRequest, CreateBlockVolumeRequest, EncryptionState,
        LocalVolumeService, VolumeSourceKind, probe_from_fn,
    };
    use mvm_core::util::test_env::TestEnv;

    /// An isolated `MVM_HOME` and a service whose storage probe accepts every
    /// path, so no test touches the real `~/.mvm` or runs host tools.
    struct Home {
        _env: TestEnv,
        _root: tempfile::TempDir,
        service: LocalVolumeService,
    }

    impl Home {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("tempdir");
            let mut env = TestEnv::new();
            env.set("MVM_HOME", root.path());
            env.remove(mvm_core::host_storage_encryption::ALLOW_UNVERIFIED_STORAGE_ENV);
            Self {
                _env: env,
                _root: root,
                service: LocalVolumeService::with_host_encryption_probe(probe_from_fn(|_| Ok(()))),
            }
        }

        fn reconcile(
            &self,
            machine: &str,
            previous: &[String],
            declared: &[DeclaredVolume],
        ) -> Result<Vec<String>> {
            reconcile_declared(
                &self.service,
                machine,
                previous,
                declared,
                RunProfile::Standard.into(),
            )
        }

        fn attachments(&self, machine: &str) -> Vec<(String, String, AccessMode)> {
            self.service
                .list_attachments(machine)
                .expect("list attachments")
                .into_iter()
                .map(|record| (record.volume, record.guest_path, record.access))
                .collect()
        }

        fn volume_names(&self) -> Vec<String> {
            let mut names: Vec<String> = self
                .service
                .list_volumes()
                .expect("list volumes")
                .into_iter()
                .map(|record| record.name)
                .collect();
            names.sort();
            names
        }
    }

    fn declared(specs: &[&str]) -> Vec<DeclaredVolume> {
        specs
            .iter()
            .map(|spec| spec.parse().expect("declared volume"))
            .collect()
    }

    fn name(value: &str) -> VolumeName {
        VolumeName::new(value).expect("volume name")
    }

    #[test]
    fn volume_name_joins_machine_and_declared_name() {
        assert_eq!(
            volume_name_for("web", &name("data"))
                .expect("name")
                .as_str(),
            "web_data"
        );
        let long = "a".repeat(60);
        let message = format!(
            "{:#}",
            volume_name_for("web", &name(&long)).expect_err("64 characters")
        );
        assert!(message.contains(&long), "{message}");
        volume_name_for("Web", &name("data")).expect_err("not a machine name");
        volume_name_for("we_b", &name("data")).expect_err("not a machine name");
    }

    #[test]
    fn create_makes_one_rw_attachment_per_declaration() {
        let home = Home::new();
        let names = home
            .reconcile(
                "web",
                &[],
                &declared(&["data:/data:3M", "src:/work/src:3M"]),
            )
            .expect("reconcile");
        assert_eq!(names, ["web_data", "web_src"]);
        let mut attachments = home.attachments("web");
        attachments.sort_by(|left, right| left.1.cmp(&right.1));
        assert_eq!(
            attachments,
            [
                (
                    "web_data".to_string(),
                    "/data".to_string(),
                    AccessMode::ReadWrite
                ),
                (
                    "web_src".to_string(),
                    "/work/src".to_string(),
                    AccessMode::ReadWrite
                ),
            ]
        );
        for volume in home.service.list_volumes().expect("list") {
            assert_eq!(
                volume.source,
                VolumeSourceKind::ManagedBlock { capacity_mib: 3 }
            );
            assert_eq!(
                volume.encryption,
                EncryptionState::Locked,
                "{}",
                volume.name
            );
        }
    }

    #[test]
    fn two_machines_get_separate_volumes() {
        let home = Home::new();
        let volumes = declared(&["data:/data:3M"]);
        home.reconcile("web", &[], &volumes).expect("web");
        home.reconcile("api", &[], &volumes).expect("api");
        assert_eq!(home.volume_names(), ["api_data", "web_data"]);
        assert_eq!(home.attachments("web")[0].0, "web_data");
        assert_eq!(home.attachments("api")[0].0, "api_data");
    }

    #[test]
    fn recreate_reattaches_existing_volume() {
        let home = Home::new();
        let volumes = declared(&["data:/data:3M"]);
        let names = home.reconcile("web", &[], &volumes).expect("first");
        let before = home.service.describe_volume("web_data").expect("describe");

        // Again with the attachment in place, then again after it was
        // detached (a removed machine created again under the same name).
        home.reconcile("web", &names, &volumes).expect("second");
        assert_eq!(home.attachments("web").len(), 1);
        home.reconcile("web", &names, &[]).expect("detach");
        assert!(home.attachments("web").is_empty());
        home.reconcile("web", &[], &volumes).expect("third");

        assert_eq!(home.attachments("web").len(), 1);
        let after = home.service.describe_volume("web_data").expect("describe");
        assert_eq!(after, before);
        assert_eq!(after.created_at, before.created_at);
    }

    #[test]
    fn size_change_is_refused() {
        let home = Home::new();
        let names = home
            .reconcile("web", &[], &declared(&["data:/data:3M"]))
            .expect("first");
        for size in ["4M", "2M"] {
            let message = format!(
                "{:#}",
                home.reconcile("web", &names, &declared(&[&format!("data:/data:{size}")]))
                    .expect_err("size change")
            );
            assert!(message.contains("web_data"), "{message}");
            assert!(message.contains("3 MiB"), "{message}");
            assert!(
                message.contains(&format!("{} MiB", &size[..1])),
                "{message}"
            );
        }
        assert_eq!(home.attachments("web").len(), 1);
    }

    #[test]
    fn removed_declaration_detaches_and_keeps_volume() {
        let home = Home::new();
        let names = home
            .reconcile("web", &[], &declared(&["data:/data:3M", "src:/work:3M"]))
            .expect("first");
        let kept = home
            .reconcile("web", &names, &declared(&["src:/work:3M"]))
            .expect("second");
        assert_eq!(kept, ["web_src"]);
        assert_eq!(
            home.attachments("web"),
            [(
                "web_src".to_string(),
                "/work".to_string(),
                AccessMode::ReadWrite
            )]
        );
        assert_eq!(home.volume_names(), ["web_data", "web_src"]);
    }

    #[test]
    fn a_hand_made_attachment_is_never_detached() {
        let home = Home::new();
        let request = CreateBlockVolumeRequest::builder("mine")
            .expect("name")
            .capacity_mib(3)
            .build()
            .expect("request");
        home.service.create_block_volume(&request).expect("create");
        home.service.unlock_volume("mine").expect("unlock");
        home.service
            .prepare_attachment(
                &AttachmentRequest::builder("web", "mine")
                    .expect("request")
                    .guest_path("/data/mine")
                    .build()
                    .expect("request"),
            )
            .expect("attach by hand");

        let names = home
            .reconcile("web", &[], &declared(&["data:/data/state:3M"]))
            .expect("declared beside a hand-made attachment");
        home.reconcile("web", &names, &[])
            .expect("drop declaration");
        assert_eq!(
            home.attachments("web"),
            [(
                "mine".to_string(),
                "/data/mine".to_string(),
                AccessMode::ReadOnly
            )]
        );

        let message = format!(
            "{:#}",
            home.reconcile("web", &[], &declared(&["data:/data/mine:3M"]))
                .expect_err("the guest path is taken")
        );
        assert!(message.contains("/data/mine"), "{message}");
        assert_eq!(home.attachments("web").len(), 1);
    }

    #[test]
    fn refused_under_restrictive_profile() {
        let home = Home::new();
        let message = format!(
            "{:#}",
            reconcile_declared(
                &home.service,
                "web",
                &[],
                &declared(&["data:/data:3M"]),
                RunProfile::Restrictive.into(),
            )
            .expect_err("restrictive grants no writable volume")
        );
        assert!(message.contains("does not permit writable"), "{message}");
        assert!(home.volume_names().is_empty());
        assert!(home.attachments("web").is_empty());
    }

    #[test]
    fn partial_failure_creates_no_attachment() {
        let home = Home::new();
        let too_long = format!("{}:/work:3M", "b".repeat(61));
        let error = home
            .reconcile("web", &[], &declared(&["data:/data:3M", &too_long]))
            .expect_err("the second name does not fit");
        assert!(format!("{error:#}").contains("63"), "{error:#}");
        assert!(home.volume_names().is_empty());
        assert!(home.attachments("web").is_empty());
    }

    /// A [`VolumeService`] that fails the `n`th call of an operation, as
    /// `fails(operation, n)` decides, and otherwise passes through.
    struct Failing {
        inner: LocalVolumeService,
        fails: fn(&str, usize) -> bool,
        calls: std::sync::Mutex<std::collections::HashMap<&'static str, usize>>,
    }

    impl Failing {
        fn new(fails: fn(&str, usize) -> bool) -> Self {
            Self {
                inner: LocalVolumeService::with_host_encryption_probe(probe_from_fn(|_| Ok(()))),
                fails,
                calls: Default::default(),
            }
        }

        fn check(&self, operation: &'static str) -> Result<()> {
            let mut calls = self.calls.lock().expect("calls");
            let count = calls.entry(operation).or_default();
            *count += 1;
            if (self.fails)(operation, *count) {
                bail!("synthetic {operation} failure");
            }
            Ok(())
        }
    }

    impl VolumeService for Failing {
        fn recover(&self) -> Result<()> {
            self.inner.recover()
        }
        fn list_volumes(&self) -> Result<Vec<mvm_client::volume::VolumeRecord>> {
            self.inner.list_volumes()
        }
        fn describe_volume(&self, name: &str) -> Result<mvm_client::volume::VolumeRecord> {
            self.inner.describe_volume(name)
        }
        fn create_block_volume(
            &self,
            request: &CreateBlockVolumeRequest,
        ) -> Result<mvm_client::volume::VolumeRecord> {
            self.check("create")?;
            self.inner.create_block_volume(request)
        }
        fn unlock_volume(&self, name: &str) -> Result<mvm_client::volume::VolumeRecord> {
            self.inner.unlock_volume(name)
        }
        fn lock_volume(&self, name: &str) -> Result<mvm_client::volume::VolumeRecord> {
            self.check("lock")?;
            self.inner.lock_volume(name)
        }
        fn prepare_attachment(&self, request: &AttachmentRequest) -> Result<AttachmentRecord> {
            self.check("attach")?;
            self.inner.prepare_attachment(request)
        }
        fn detach(&self, owner: &str, guest_path: &str) -> Result<AttachmentRecord> {
            self.inner.detach(owner, guest_path)
        }
        fn list_attachments(&self, owner: &str) -> Result<Vec<AttachmentRecord>> {
            self.inner.list_attachments(owner)
        }
        fn acquire_launch_lease(
            &self,
            request: &mvm_client::volume::LaunchLeaseRequest,
        ) -> Result<mvm_client::volume::LaunchPreparation> {
            self.inner.acquire_launch_lease(request)
        }
        fn release_owner_leases(&self, owner: &str) -> Result<mvm_client::volume::ReleaseOutcome> {
            self.inner.release_owner_leases(owner)
        }
        fn delete_volume(&self, name: &str) -> Result<()> {
            self.inner.delete_volume(name)
        }
    }

    fn fail_second_create(operation: &str, n: usize) -> bool {
        operation == "create" && n == 2
    }

    fn fail_second_attach(operation: &str, n: usize) -> bool {
        operation == "attach" && n == 2
    }

    fn fail_attach_from_second(operation: &str, n: usize) -> bool {
        operation == "attach" && n >= 2
    }

    fn spec_declaring(machine: &str, declared: &[DeclaredVolume]) -> MachineSpec {
        let mut spec = super::super::tests::spec_fixture(machine);
        spec.declared_volumes = host_names(machine, declared).expect("names");
        spec
    }

    /// A new machine whose second declared volume fails to create or attach
    /// leaves no spec, no attachment and no registry; created volumes stay.
    #[test]
    fn a_failed_create_leaves_a_new_machine_nothing() {
        for fails in [fail_second_create, fail_second_attach] {
            let home = Home::new();
            let volumes = declared(&["a:/data/a:3M", "b:/data/b:3M"]);
            let spec = spec_declaring("web", &volumes);
            mvm_client::machine_spec::save_machine_spec(&spec, false).expect("save");

            attach_or_restore(&Failing::new(fails), &spec, None, &volumes)
                .expect_err("the second volume fails");

            assert!(mvm_client::machine_spec::load_machine_spec("web").is_err());
            assert!(home.attachments("web").is_empty());
            assert!(
                !mvm_core::config::instance_dir("web")
                    .join("volume_mounts.json")
                    .exists()
            );
            assert!(home.volume_names().contains(&"web_a".to_string()));
        }
    }

    /// `create --force` (or a start recreate) that fails on its second new
    /// volume puts back both the previous spec and its attachments.
    #[test]
    fn a_failed_recreate_restores_spec_and_attachments() {
        for fails in [fail_second_create, fail_second_attach] {
            let home = Home::new();
            let old_volumes = declared(&["a:/data/a:3M", "b:/data/b:3M"]);
            let old = spec_declaring("web", &old_volumes);
            mvm_client::machine_spec::save_machine_spec(&old, false).expect("save");
            home.reconcile("web", &[], &old_volumes).expect("first");
            let before = home.attachments("web");

            let new_volumes = declared(&["c:/data/c:3M", "d:/data/d:3M"]);
            let new = spec_declaring("web", &new_volumes);
            mvm_client::machine_spec::overwrite_machine_spec(&new).expect("overwrite");
            attach_or_restore(&Failing::new(fails), &new, Some(&old), &new_volumes)
                .expect_err("the second new volume fails");

            assert_eq!(
                mvm_client::machine_spec::load_machine_spec("web").expect("spec"),
                old
            );
            assert_eq!(home.attachments("web"), before);
            assert!(
                before
                    .iter()
                    .all(|(_, _, access)| *access == AccessMode::ReadWrite)
            );
        }
    }

    /// When the undo itself fails, the error names each attachment left wrong.
    #[test]
    fn a_failed_undo_names_the_wrong_attachments() {
        let home = Home::new();
        let old_volumes = declared(&["a:/data/a:3M", "b:/data/b:3M"]);
        let names = home.reconcile("web", &[], &old_volumes).expect("first");
        let message = format!(
            "{:#}",
            reconcile_declared(
                &Failing::new(fail_attach_from_second),
                "web",
                &names,
                &declared(&["c:/data/c:3M", "d:/data/d:3M"]),
                RunProfile::Standard.into(),
            )
            .expect_err("the second attach fails and so does every undo")
        );
        assert!(message.contains("attachments are now wrong"), "{message}");
        assert!(
            message.contains("web_a is no longer attached at /data/a"),
            "{message}"
        );
        assert!(
            message.contains("web_b is no longer attached at /data/b"),
            "{message}"
        );
    }

    /// A volume that cannot be sealed after its attach says so and names the
    /// lock command; an attach failure alongside is reported, not dropped.
    #[test]
    fn a_failed_relock_is_reported_with_the_attach_error() {
        let home = Home::new();
        let message = format!(
            "{:#}",
            reconcile_declared(
                &Failing::new(|operation, _| operation == "lock"),
                "web",
                &[],
                &declared(&["data:/data:3M"]),
                RunProfile::Standard.into(),
            )
            .expect_err("the lock fails")
        );
        assert!(message.contains("synthetic lock failure"), "{message}");
        assert!(
            message.contains("left unlocked with its plaintext"),
            "{message}"
        );
        assert!(
            message.contains("mvmctl machine volume lock web_data"),
            "{message}"
        );
        assert!(home.attachments("web").is_empty(), "the attach is undone");

        let message = format!(
            "{:#}",
            reconcile_declared(
                &Failing::new(|operation, _| operation == "lock" || operation == "attach"),
                "api",
                &[],
                &declared(&["data:/data:3M"]),
                RunProfile::Standard.into(),
            )
            .expect_err("attach and lock fail")
        );
        assert!(message.contains("synthetic attach failure"), "{message}");
        assert!(message.contains("synthetic lock failure"), "{message}");
        assert!(
            message.contains("mvmctl machine volume lock api_data"),
            "{message}"
        );
    }

    fn attach_by_hand(home: &Home, machine: &str, volume: &str, guest: &str) {
        home.service.unlock_volume(volume).expect("unlock");
        home.service
            .prepare_attachment(
                &AttachmentRequest::builder(machine, volume)
                    .expect("request")
                    .guest_path(guest)
                    .build()
                    .expect("request"),
            )
            .expect("attach by hand");
        home.service.lock_volume(volume).expect("lock");
    }

    #[test]
    fn a_declared_volume_attached_elsewhere_by_hand_is_refused() {
        let home = Home::new();
        let request = CreateBlockVolumeRequest::builder("web_data")
            .expect("name")
            .capacity_mib(3)
            .build()
            .expect("request");
        home.service.create_block_volume(&request).expect("create");
        attach_by_hand(&home, "web", "web_data", "/data/old");

        let message = format!(
            "{:#}",
            home.reconcile("web", &[], &declared(&["data:/data:3M"]))
                .expect_err("attached elsewhere")
        );
        assert!(message.contains("/data/old"), "{message}");
        assert_eq!(home.attachments("web").len(), 1);
    }

    #[test]
    fn a_stale_second_attachment_listed_in_previous_is_detached() {
        let home = Home::new();
        let volumes = declared(&["data:/data:3M"]);
        let names = home.reconcile("web", &[], &volumes).expect("first");
        attach_by_hand(&home, "web", "web_data", "/data/extra");

        home.reconcile("web", &names, &volumes).expect("second");
        assert_eq!(
            home.attachments("web"),
            [(
                "web_data".to_string(),
                "/data".to_string(),
                AccessMode::ReadWrite
            )]
        );
    }
}
