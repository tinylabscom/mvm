//! `mvmctl backend add <name>` — fetch this install's own release archive,
//! verify it (checksum manifest + release-workflow signature, nothing
//! skippable), and place the backend's component files from it. A component
//! is a path set inside the already-signed archive, so every byte placed is
//! covered by the same trust root as the first install. Idempotent: a fully
//! staged backend is reported, not re-fetched.

use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::Args as ClapArgs;

use super::layout::{ManagedInstall, managed_install};
use crate::host_binaries::backend_components::{
    BackendComponentSet, ComponentKind, component_files_present, live_host, not_available_reason,
    row_for_name, viable_for,
};

#[derive(ClapArgs, Debug, Clone)]
pub(in crate::commands) struct Args {
    /// The backend to add, by its stable label (e.g. `firecracker`)
    pub name: String,
}

pub(in crate::commands) fn run(args: Args) -> Result<()> {
    let row = row_for_name(&args.name).with_context(|| {
        format!(
            "unknown backend {:?} — known backends: {}",
            args.name,
            known_names()
        )
    })?;
    let host = live_host().context("this build has no release archive target")?;
    if let Some(reason) = not_available_reason(row, &host) {
        bail!(
            "backend {} is not supported on this host: {reason}. Valid here: {}",
            row.backend.as_str(),
            valid_here(&host)
        );
    }
    if row.files.is_empty() {
        println!(
            "{} ships no host components; nothing to install.",
            row.backend.as_str()
        );
        return Ok(());
    }
    if !viable_for(&host)
        .iter()
        .any(|viable| viable.backend == row.backend)
    {
        bail!(
            "backend {} is not offered on this host. Valid here: {}",
            row.backend.as_str(),
            valid_here(&host)
        );
    }

    add_to_install(row, host.target, &managed_install()?)
}

/// Place `row`'s components into `install` from its own release archive.
fn add_to_install(
    row: &BackendComponentSet,
    target: &'static str,
    install: &ManagedInstall,
) -> Result<()> {
    if component_files_present(row, std::slice::from_ref(&install.release_dir)) {
        println!(
            "{} is already installed ({}).",
            row.backend.as_str(),
            install.release_dir.display()
        );
        return Ok(());
    }

    require_writable_install(row, install)?;

    let extracted = fetch_verified_release(install, target)?;
    let archive_root = extracted.path().join(format!("mvmctl-{target}"));
    for file in row.files {
        let source = archive_root.join(file.path);
        if !source.exists() {
            bail!(
                "the verified {} archive does not carry {}; the release is incomplete",
                install.tag,
                file.path
            );
        }
    }

    for file in row.files {
        place(
            &archive_root.join(file.path),
            &install.release_dir.join(file.path),
            file.kind,
        )
        .with_context(|| format!("placing {}", file.path))?;
    }
    for file in row
        .files
        .iter()
        .filter(|file| file.kind == ComponentKind::Binary)
    {
        link_into_install_dir(install, file.path)
            .with_context(|| format!("linking {}", file.path))?;
    }
    sign_placed_binaries(row, install)?;

    println!(
        "Installed backend component: {} (from the verified {} archive).",
        row.backend.as_str(),
        install.tag
    );
    mvm_core::audit_emit!(
        ConfigChange,
        "verb=backend.add backend={} release={}",
        row.backend.as_str(),
        install.tag
    );
    Ok(())
}

/// Refuse, before anything is downloaded, an install this user cannot write.
/// The command named stages the backend into an install they own.
fn require_writable_install(row: &BackendComponentSet, install: &ManagedInstall) -> Result<()> {
    let env = format!(
        "MVM_VERSION={} MVM_INSTALL_BACKEND={} ",
        install.tag,
        row.backend.as_str()
    );
    crate::update::require_writable(&install.release_dir, &env)?;
    if row
        .files
        .iter()
        .any(|file| file.kind == ComponentKind::Binary)
    {
        crate::update::require_writable(&install.install_dir, &env)?;
    }
    Ok(())
}

fn known_names() -> String {
    crate::host_binaries::backend_components::component_table()
        .iter()
        .map(|row| row.backend.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn valid_here(host: &crate::host_binaries::backend_components::HostFacts) -> String {
    let names: Vec<_> = viable_for(host)
        .iter()
        .map(|row| row.backend.as_str())
        .collect();
    if names.is_empty() {
        "none — no backend supports this host".to_string()
    } else {
        names.join(", ")
    }
}

/// Download, checksum-verify and signature-verify this install's own release
/// archive, then extract it under a temporary directory kept alive for the
/// caller. The same in-process verifier and the same tag as the install; no
/// skip hatch.
fn fetch_verified_release(
    install: &ManagedInstall,
    target: &'static str,
) -> Result<tempfile::TempDir> {
    let tmp = tempfile::tempdir().context("failed to create a temporary directory")?;
    crate::update::download_release(&install.tag, target, tmp.path())
        .with_context(|| format!("downloading the {} release archive", install.tag))?;
    let archive_name = format!("mvmctl-{target}.tar.gz");
    let archive_path = tmp.path().join(&archive_name);
    crate::update::verify_checksum(&install.tag, &archive_name, &archive_path)?;
    crate::update::verify_signature(&install.tag, &archive_name, &archive_path)?;
    mvm_core::util::tar_gz::unpack(&archive_path, tmp.path())
        .context("failed to extract the verified archive")?;
    Ok(tmp)
}

/// Place one component file or directory at its path in the release
/// directory, replacing what the path held.
fn place(source: &Path, destination: &Path, kind: ComponentKind) -> Result<()> {
    match kind {
        ComponentKind::Directory => {
            if destination.exists() {
                std::fs::remove_dir_all(destination)
                    .with_context(|| format!("removing {}", destination.display()))?;
            }
            crate::update::copy_dir_recursive(source, destination)?;
        }
        ComponentKind::Binary | ComponentKind::Data => {
            std::fs::copy(source, destination).with_context(|| {
                format!("copying {} to {}", source.display(), destination.display())
            })?;
            if kind == ComponentKind::Binary {
                set_executable(destination)?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .with_context(|| format!("chmod +x {}", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}

/// Link a placed binary into the PATH directory through `current`, the way
/// install.sh's `link_release` does: staged link, then a single rename.
#[cfg(unix)]
fn link_into_install_dir(install: &ManagedInstall, name: &str) -> Result<()> {
    let target = install.lib_dir.join("current").join(name);
    let link = install.install_dir.join(name);
    let staged = install.install_dir.join(format!("{name}.mvm-backend-new"));
    let link_existing = std::fs::symlink_metadata(&link).is_ok();
    if link_existing {
        let points_here = std::fs::read_link(&link).is_ok_and(|existing| existing == target);
        if points_here {
            return Ok(());
        }
        if !link.is_symlink() {
            bail!(
                "refusing to replace {}: install.sh did not create it. Move it aside and re-run.",
                link.display()
            );
        }
    }
    std::os::unix::fs::symlink(&target, &staged)
        .with_context(|| format!("creating {}", staged.display()))?;
    if let Err(error) = std::fs::rename(&staged, &link) {
        let _ = std::fs::remove_file(&staged);
        return Err(error).with_context(|| format!("renaming onto {}", link.display()));
    }
    Ok(())
}

/// install.sh installs exist only on unix; a component link cannot be made
/// anywhere else.
#[cfg(not(unix))]
fn link_into_install_dir(_install: &ManagedInstall, name: &str) -> Result<()> {
    bail!("backend component {name} cannot be linked on this platform")
}

/// macOS: a placed supervisor must carry its hypervisor entitlement before
/// the first launch, exactly as install.sh's signing step guarantees at
/// install time. A released supervisor already carries it and is left alone.
#[cfg(target_os = "macos")]
fn sign_placed_binaries(row: &BackendComponentSet, install: &ManagedInstall) -> Result<()> {
    let targets: Vec<_> = row
        .files
        .iter()
        .filter(|file| file.kind == ComponentKind::Binary)
        .map(|file| mvm_vmm::host::codesign::SignTarget {
            path: install.release_dir.join(file.path),
            required: mvm_vmm::host::codesign::RequiredEntitlement::Hypervisor,
        })
        .collect();
    if targets.is_empty() {
        return Ok(());
    }
    let mut problems = Vec::new();
    for report in mvm_vmm::host::codesign::sign_targets(&targets) {
        if let Some(error) = report.error {
            problems.push(format!("{}: {error}", report.path.display()));
        }
    }
    if !problems.is_empty() {
        bail!("codesign failed: {}", problems.join("; "));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn sign_placed_binaries(_row: &BackendComponentSet, _install: &ManagedInstall) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_binaries::backend_components::row_for;
    use mvm_core::vm_backend::BackendKind;

    fn fake_install() -> (tempfile::TempDir, ManagedInstall) {
        let root = tempfile::tempdir().unwrap();
        let lib = root.path().join("lib");
        let release = lib.join("1-v9.9.9");
        let bin = root.path().join("bin");
        std::fs::create_dir_all(&release).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(&release, lib.join("current")).unwrap();
        (
            root,
            ManagedInstall {
                release_dir: release,
                lib_dir: lib,
                install_dir: bin,
                tag: "v9.9.9".to_string(),
            },
        )
    }

    #[test]
    fn place_copies_files_and_directories_and_replaces_them() {
        let (_root, install) = fake_install();
        let work = tempfile::tempdir().unwrap();
        let source = work.path().join("lib");
        std::fs::create_dir_all(source.join("nested")).unwrap();
        std::fs::write(source.join("nested/libkrunfw.5.dylib"), b"v1").unwrap();

        let destination = install.release_dir.join("lib");
        place(&source, &destination, ComponentKind::Directory).unwrap();
        assert_eq!(
            std::fs::read(destination.join("nested/libkrunfw.5.dylib")).unwrap(),
            b"v1"
        );

        // Re-placement replaces rather than merges: a file the new set drops
        // must not linger.
        std::fs::write(destination.join("stale.dylib"), b"old").unwrap();
        place(&source, &destination, ComponentKind::Directory).unwrap();
        assert!(!destination.join("stale.dylib").exists());
    }

    #[test]
    fn a_component_binary_lands_executable() {
        let (_root, install) = fake_install();
        let work = tempfile::tempdir().unwrap();
        let source = work.path().join("mvm-libkrun-supervisor");
        std::fs::write(&source, b"#!/bin/sh\n").unwrap();

        let destination = install.release_dir.join("mvm-libkrun-supervisor");
        place(&source, &destination, ComponentKind::Binary).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&destination)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o111,
                0o111
            );
        }
    }

    #[test]
    fn link_into_install_dir_points_through_current_and_is_idempotent() {
        let (_root, install) = fake_install();
        link_into_install_dir(&install, "mvm-libkrun-supervisor").unwrap();
        let link = install.install_dir.join("mvm-libkrun-supervisor");
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            install.lib_dir.join("current/mvm-libkrun-supervisor")
        );
        // A second run recognises its own link.
        link_into_install_dir(&install, "mvm-libkrun-supervisor").unwrap();
    }

    #[test]
    fn link_into_install_dir_refuses_a_file_it_did_not_make() {
        let (_root, install) = fake_install();
        let link = install.install_dir.join("mvm-libkrun-supervisor");
        std::fs::write(&link, b"someone else's binary").unwrap();
        let error = link_into_install_dir(&install, "mvm-libkrun-supervisor")
            .expect_err("a regular file in the way is refused");
        assert!(format!("{error:#}").contains("did not create"), "{error:#}");
        assert_eq!(std::fs::read(&link).unwrap(), b"someone else's binary");
    }

    #[test]
    fn link_into_install_dir_replaces_a_stale_symlink() {
        let (_root, install) = fake_install();
        let link = install.install_dir.join("mvm-libkrun-supervisor");
        std::os::unix::fs::symlink(
            install.lib_dir.join("0-v0.0.0/mvm-libkrun-supervisor"),
            &link,
        )
        .unwrap();
        link_into_install_dir(&install, "mvm-libkrun-supervisor").unwrap();
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            install.lib_dir.join("current/mvm-libkrun-supervisor")
        );
        // No staging link left behind.
        assert!(
            !install
                .install_dir
                .join("mvm-libkrun-supervisor.mvm-backend-new")
                .exists()
        );
    }

    /// Refused before the release is fetched: nothing listens at the download
    /// URL, so a later refusal would report the download instead.
    #[test]
    fn an_unwritable_install_is_refused_before_the_release_is_fetched() {
        use std::os::unix::fs::PermissionsExt;
        // HVF links a binary, so the PATH directory is written too.
        let row = row_for(BackendKind::Hvf);
        let (_root, install) = fake_install();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set("MVM_UPDATE_DOWNLOAD_URL", "http://127.0.0.1:1");
        for locked in [&install.release_dir, &install.install_dir] {
            std::fs::set_permissions(locked, std::fs::Permissions::from_mode(0o555)).unwrap();
            if crate::update::is_writable(locked) {
                eprintln!("skipped: a 0555 directory is still writable for this user");
                return;
            }
            let result = add_to_install(row, "unit-test", &install);
            std::fs::set_permissions(locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            let error = format!("{:#}", result.expect_err("a host-owned install is refused"));
            assert!(error.contains(&locked.display().to_string()), "{error}");
            assert!(
                error.contains("MVM_VERSION=v9.9.9 MVM_INSTALL_BACKEND=hvf "),
                "{error}"
            );
            assert!(!error.contains("sudo"), "{error}");
        }
    }

    /// The no-op answers hold before any install-layout question: they are
    /// what a hermetic host (no install.sh layout) can always rely on.
    #[test]
    fn componentless_backends_have_nothing_to_add() {
        assert!(row_for(BackendKind::Wasm).files.is_empty());
        assert!(row_for(BackendKind::Qemu).files.is_empty());
        assert!(row_for(BackendKind::Libkrun).files.is_empty());
    }

    /// Firecracker ships its pinned binary now, so `backend add firecracker`
    /// has something to place and is no longer a no-op.
    #[test]
    fn firecracker_has_a_component_to_add() {
        assert!(!row_for(BackendKind::Firecracker).files.is_empty());
    }
}
