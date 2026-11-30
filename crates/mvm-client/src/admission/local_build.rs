//! Signed-plan identities for a sealed local build booted on the owned HVF
//! route: one per frozen boot member, plus the source runtime archive.

use anyhow::{Context, Result};
use mvm_core::plan::{AssetIdentity, AssetKind};
use mvm_core::registry_pack_boot::{
    LOCAL_BUILD_METADATA, LOCAL_BUILD_ROOT_HASH, LOCAL_BUILD_ROOTFS, LOCAL_BUILD_RUNTIME_ARCHIVE,
    LOCAL_BUILD_VERITY,
};
use mvm_core::vm_backend::VmStartConfig;
use std::path::Path;

/// A local build is this checkout's own slot: never a registry pack and never
/// an installed bundle, which keep their own signed routes. Checked before any
/// hashing.
pub(super) fn refuse_other_origins(assets: &[super::AssetSpec], bundle_pinned: bool) -> Result<()> {
    if !assets.contains(&super::AssetSpec::LocalBuildBoot) {
        return Ok(());
    }
    anyhow::ensure!(
        !assets
            .iter()
            .any(|spec| matches!(spec, super::AssetSpec::RegistryPack(_))),
        "a plan cannot bind both a local build and a registry pack"
    );
    anyhow::ensure!(
        !bundle_pinned,
        "an installed bundle is not a local build: on HVF it runs only as an installed application"
    );
    Ok(())
}

/// Hash the selected slot's boot members and check its source runtime.
///
/// `image_sha256` is the admitted rootfs digest; the rootfs identity reuses it
/// so the two cannot differ. The members are read from the same locations the
/// native freeze opens: the config's rootfs and verity paths, and
/// `mvm-meta.json` and `rootfs.roothash` beside the rootfs.
///
/// # Errors
/// Refuses a launch without its selected config, an unsealed slot, a config
/// naming another rootfs, an unreadable member, or a runtime that is not this
/// checkout's checked source archive.
pub(super) fn identities(
    rootfs: &Path,
    image_sha256: &str,
    config: Option<&VmStartConfig>,
) -> Result<Vec<AssetIdentity>> {
    let config = config.context("a local-build boot needs its selected launch config")?;
    anyhow::ensure!(
        Path::new(&config.rootfs_path) == rootfs,
        "local-build launch config names a different rootfs"
    );
    let verity = config
        .verity_path
        .as_deref()
        .filter(|_| config.roothash.is_some())
        .context(
            "a locally built entrypoint boots on HVF only from a sealed slot: this build has \
             no dm-verity pair (rootfs.verity and rootfs.roothash); seal it, or run it on \
             Firecracker",
        )?;
    let directory = rootfs
        .parent()
        .context("local-build rootfs has no directory")?;
    let member = |name: &str, path: &Path| -> Result<AssetIdentity> {
        let digest = mvm_core::crypto::image_verify::sha256_file(path)
            .with_context(|| format!("hashing local-build member {}", path.display()))?;
        Ok(
            AssetIdentity::new(AssetKind::LocalBuildBootMember, name, digest)?
                .with_size_bytes(std::fs::metadata(path)?.len()),
        )
    };
    let archive = mvm_runtime::runtime_evidence::verify_local_build_source_runtime(config, None)?;
    Ok(vec![
        AssetIdentity::new(
            AssetKind::LocalBuildBootMember,
            LOCAL_BUILD_ROOTFS,
            image_sha256,
        )?
        .with_size_bytes(std::fs::metadata(rootfs)?.len()),
        member(LOCAL_BUILD_VERITY, Path::new(verity))?,
        member(
            LOCAL_BUILD_METADATA,
            &directory.join(mvm_core::guest_sidecar::SIDECAR_FILENAME),
        )?,
        member(LOCAL_BUILD_ROOT_HASH, &directory.join("rootfs.roothash"))?,
        AssetIdentity::new(
            AssetKind::LocalBuildBootMember,
            LOCAL_BUILD_RUNTIME_ARCHIVE,
            archive,
        )?,
    ])
}

#[cfg(test)]
mod tests {
    use super::super::admit_plan_tests::{isolated_home, pinning_params, write_rootfs};
    use super::super::{AssetSpec, admit_plan_for_boot};
    use super::*;
    use mvm_hostd::plan_admission::InMemoryNonceLedger;

    fn sealed_slot(dir: &Path) -> (std::path::PathBuf, VmStartConfig) {
        let rootfs = write_rootfs(dir, b"local rootfs bytes");
        std::fs::write(dir.join("rootfs.verity"), b"verity tree").unwrap();
        std::fs::write(dir.join("mvm-meta.json"), b"{}").unwrap();
        std::fs::write(dir.join("rootfs.roothash"), format!("{}\n", "b".repeat(64))).unwrap();
        let config = VmStartConfig {
            rootfs_path: rootfs.display().to_string(),
            verity_path: Some(dir.join("rootfs.verity").display().to_string()),
            roothash: Some("b".repeat(64)),
            ..Default::default()
        };
        (rootfs, config)
    }

    fn refusal(change: impl FnOnce(&mut VmStartConfig, &mut Vec<AssetSpec>)) -> String {
        let _home = isolated_home();
        let dir = tempfile::tempdir().unwrap();
        let (rootfs, mut config) = sealed_slot(dir.path());
        let keys_dir = dir.path().join("keys");
        let ledger = InMemoryNonceLedger::new();
        let mut assets = vec![AssetSpec::LocalBuildBoot];
        change(&mut config, &mut assets);
        let mut params = pinning_params(&rootfs, &ledger);
        params.keys_dir = Some(&keys_dir);
        params.runtime_config = Some(&config);
        params.assets = assets;
        let error = admit_plan_for_boot(params).expect_err("refused");
        assert!(
            !keys_dir.exists(),
            "refusal must not initialize signer keys"
        );
        format!("{error:#}")
    }

    #[test]
    fn an_unsealed_local_build_is_refused_before_signing() {
        let error = refusal(|config, _| config.verity_path = None);
        assert!(error.contains("only from a sealed slot"), "{error}");
        let error = refusal(|config, _| config.roothash = None);
        assert!(error.contains("only from a sealed slot"), "{error}");
    }

    #[test]
    fn a_local_build_names_its_own_rootfs() {
        let error = refusal(|config, _| config.rootfs_path = "/elsewhere/rootfs.ext4".into());
        assert!(error.contains("different rootfs"), "{error}");
    }

    #[test]
    fn a_local_build_cannot_share_a_plan_with_a_registry_pack() {
        let error = refusal(|_, assets| {
            assets.push(AssetSpec::RegistryPack(
                mvm_core::registry_pack::PackPin::new(
                    "runtime/python@1.0.0".parse().unwrap(),
                    mvm_core::packs::Sha256Hex::from_bytes(b"manifest"),
                )
                .unwrap(),
            ));
        });
        assert!(
            error.contains("both a local build and a registry pack"),
            "{error}"
        );
    }

    #[test]
    fn an_installed_bundle_is_not_a_local_build() {
        let archive = Path::new("/nonexistent/bundle.mvmpkg");
        let _home = isolated_home();
        let dir = tempfile::tempdir().unwrap();
        let (rootfs, config) = sealed_slot(dir.path());
        let ledger = InMemoryNonceLedger::new();
        let mut params = pinning_params(&rootfs, &ledger);
        params.runtime_config = Some(&config);
        params.assets = vec![AssetSpec::LocalBuildBoot];
        params.bundle_pin = Some(super::super::BundlePin::boots(archive));
        let error = admit_plan_for_boot(params).expect_err("installed bundle refused");
        assert!(
            format!("{error:#}").contains("an installed bundle is not a local build"),
            "{error:#}"
        );
    }

    #[test]
    fn a_declared_file_cannot_claim_the_local_build_kind() {
        let error = refusal(|_, assets| {
            *assets = vec![AssetSpec::File {
                kind: AssetKind::LocalBuildBootMember,
                host_path: "/dev/null".into(),
            }];
        });
        assert!(error.contains("cannot be declared"), "{error}");
    }

    #[test]
    fn a_release_selection_is_refused_for_a_local_build() {
        let error = refusal(|config, _| {
            config.runtime_release_proof =
                Some(mvm_core::protocol::runtime_release::RuntimeReleaseProof {
                    archive: "/nonexistent/release".into(),
                    checksum: "/nonexistent/checksum".into(),
                    signature_bundle: "/nonexistent/bundle".into(),
                    archive_sha256: "a".repeat(64),
                    version: env!("CARGO_PKG_VERSION").into(),
                    arch: mvm_core::arch::GuestArch::host(),
                });
        });
        assert!(error.contains("not a release"), "{error}");
    }

    /// Needs the checked-source runtime fixture (`mvm-runtime/test-support`).
    #[cfg(feature = "test-support")]
    #[test]
    fn a_sealed_local_build_is_admitted_with_five_audited_identities() {
        let _home = isolated_home();
        let dir = tempfile::tempdir().unwrap();
        let (rootfs, sealed) = sealed_slot(dir.path());
        let (mut config, _) = mvm_runtime::runtime_evidence::checked_source_runtime_fixture(
            "local-build-vm",
            &rootfs,
        )
        .unwrap();
        config.verity_path = sealed.verity_path;
        config.roothash = sealed.roothash;
        let archive = config.source_runtime_archive_sha256.clone().unwrap();
        let keys_dir = dir.path().join("keys");
        let audit_dir = dir.path().join("audit");
        let ledger = InMemoryNonceLedger::new();
        let mut params = pinning_params(&rootfs, &ledger);
        params.keys_dir = Some(&keys_dir);
        params.audit_dir = Some(&audit_dir);
        params.runtime_config = Some(&config);
        params.assets = vec![AssetSpec::LocalBuildBoot];

        let admitted = admit_plan_for_boot(params).expect("sealed local build admits");
        let plan = admitted.admitted.plan();
        let sha = |bytes: &[u8]| {
            mvm_core::packs::Sha256Hex::from_bytes(bytes)
                .as_str()
                .to_owned()
        };
        let roothash = format!("{}\n", "b".repeat(64));
        let expected = [
            (LOCAL_BUILD_ROOTFS, sha(b"local rootfs bytes"), Some(18)),
            (LOCAL_BUILD_VERITY, sha(b"verity tree"), Some(11)),
            (LOCAL_BUILD_METADATA, sha(b"{}"), Some(2)),
            (LOCAL_BUILD_ROOT_HASH, sha(roothash.as_bytes()), Some(65)),
            (LOCAL_BUILD_RUNTIME_ARCHIVE, archive, None),
        ];
        let local: Vec<_> = plan
            .asset_identities
            .iter()
            .filter(|asset| asset.kind == AssetKind::LocalBuildBootMember)
            .collect();
        assert_eq!(local.len(), 5);
        for (name, digest, size) in &expected {
            let asset = local
                .iter()
                .find(|asset| asset.name == *name)
                .unwrap_or_else(|| panic!("{name} recorded"));
            assert_eq!(&asset.digest, digest, "{name}");
            assert_eq!(asset.size_bytes, *size, "{name}");
        }
        assert_eq!(expected[0].1, plan.image.sha256);

        let chain = std::fs::read_to_string(audit_dir.join("local.jsonl")).unwrap();
        let entry = chain
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|envelope| envelope["entry"]["event"] == "plan.asset_identities")
            .expect("asset identities audited");
        let labels = entry["entry"]["labels"].as_object().unwrap();
        assert_eq!(labels["runtime_provenance"], "source-unverified");
        for (name, digest, size) in &expected {
            let index = (0..labels.len())
                .find(|i| {
                    labels
                        .get(&format!("asset_{i}_name"))
                        .and_then(|v| v.as_str())
                        == Some(name)
                })
                .unwrap();
            assert_eq!(
                labels[&format!("asset_{index}_kind")],
                "local_build_boot_member"
            );
            assert_eq!(labels[&format!("asset_{index}_digest")], digest.as_str());
            assert_eq!(
                labels
                    .get(&format!("asset_{index}_size_bytes"))
                    .and_then(|v| v.as_str()),
                size.map(|size: u64| size.to_string()).as_deref()
            );
        }
    }
}
