//! The volumes an image-backed `mvm.toml` declares, created on the host and
//! attached read-write to the machine that declares them.
//!
//! A declared volume `NAME` of machine `M` is the managed volume `M_NAME`.
//! Machine names cannot contain `_`, so the split is unambiguous and two
//! machines declaring the same name get separate volumes. Nothing here
//! deletes a volume: a dropped declaration only detaches it.

use anyhow::{Context, Result, bail};
use mvm_client::machine_spec::{MachineSpec, overwrite_machine_spec};
use mvm_client::volume::{
    AccessMode, AdmittedProfile, AttachmentRequest, CreateBlockVolumeRequest, EncryptionState,
    VolumeService, VolumeSourceKind,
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
/// Every declaration is checked before anything changes. A volume created
/// here stays even if attaching it then fails.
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
        plan.push(Step {
            name,
            request,
            size_mib: volume.size_mib,
            encryption: existing.map(|record| record.encryption),
            in_place,
        });
    }

    for attachment in &attachments {
        let kept = plan
            .iter()
            .any(|step| step.in_place && attachment.volume == step.name.as_str());
        if !kept && previous.contains(&attachment.volume) {
            service.detach(machine, &attachment.guest_path)?;
        }
    }
    for step in plan.iter().filter(|step| !step.in_place) {
        let name = step.name.as_str();
        let encryption = match step.encryption {
            Some(encryption) => encryption,
            None => {
                let create = CreateBlockVolumeRequest::builder(name)?
                    .capacity_mib(step.size_mib)
                    .build()?;
                service.create_block_volume(&create)?.encryption
            }
        };
        // Attaching needs the plaintext; a volume that was sealed is sealed again.
        let relock = encryption == EncryptionState::Locked;
        if relock {
            service.unlock_volume(name)?;
        }
        let attached = service.prepare_attachment(&step.request);
        if relock {
            service.lock_volume(name)?;
        }
        attached.with_context(|| format!("attaching declared volume {name}"))?;
    }
    Ok(plan
        .into_iter()
        .map(|step| step.name.as_str().to_owned())
        .collect())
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
/// back, or removes the new machine, so no machine is left that would boot
/// without the volumes its manifest declares.
pub(super) fn attach_or_restore(
    spec: &MachineSpec,
    previous: Option<&MachineSpec>,
    declared: &[DeclaredVolume],
) -> Result<()> {
    let previous_names = previous.map_or(&[][..], |old| old.declared_volumes.as_slice());
    if declared.is_empty() && previous_names.is_empty() {
        return Ok(());
    }
    let reconciled = reconcile_declared(
        &crate::commands::vm::volume::service(),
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
        None => {
            let dir = mvm_core::config::machine_state_dir(&spec.name);
            std::fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))
        }
    };
    match restored {
        Ok(()) => Err(error),
        Err(restore) => Err(error.context(format!(
            "machine {:?} kept its new spec: {restore:#}",
            spec.name
        ))),
    }
}

/// Detach the volumes `spec` declares, keeping the volumes themselves, so a
/// machine created again under the same name reattaches the same data.
pub(super) fn detach_declared(spec: &MachineSpec) -> Result<()> {
    if spec.declared_volumes.is_empty() {
        return Ok(());
    }
    reconcile_declared(
        &crate::commands::vm::volume::service(),
        &spec.name,
        &spec.declared_volumes,
        &[],
        AdmittedProfile::default(),
    )
    .map(drop)
}

struct Step {
    name: VolumeName,
    request: AttachmentRequest,
    size_mib: u32,
    encryption: Option<EncryptionState>,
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
}
