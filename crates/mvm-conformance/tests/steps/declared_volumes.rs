//! Volumes declared in an image-backed `mvm.toml`.
//!
//! The project directory sits inside the scenario's isolated home, so a
//! documented relative `--manifest mvm.toml` resolves the way it does for a
//! reader standing in their project, and the scenario leaves nothing behind.

use std::fs;
use std::path::PathBuf;

use cucumber::{given, when};
use mvm_conformance::IsolatedHome;

use crate::world::CliWorld;

fn project_dir(world: &CliWorld) -> PathBuf {
    world
        .isolated_home
        .as_ref()
        .expect("an isolated mvm home must be created first")
        .path()
        .join("project")
}

/// One vCPU and 512 MiB so the same manifest boots on HVF, which supports
/// exactly one vCPU, as well as on Firecracker.
fn write_manifest(world: &CliWorld, image: &str, volume: &str) {
    let dir = project_dir(world);
    fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("create {dir:?}: {error}"));
    fs::write(
        dir.join("mvm.toml"),
        format!("image = \"{image}\"\ncpus = 1\nmem = \"512M\"\nvolumes = [\"{volume}\"]\n"),
    )
    .expect("write the project manifest");
}

#[given(expr = "a project manifest for image {string} declaring volume {string}")]
fn project_manifest(world: &mut CliWorld, image: String, volume: String) {
    write_manifest(world, &image, &volume);
}

#[when(expr = "the project manifest declares volume {string} instead")]
fn redeclare_volume(world: &mut CliWorld, volume: String) {
    let path = project_dir(world).join("mvm.toml");
    let manifest = fs::read_to_string(&path).expect("a project manifest must be written first");
    let rewritten: Vec<String> = manifest
        .lines()
        .map(|line| {
            if line.starts_with("volumes = ") {
                format!("volumes = [\"{volume}\"]")
            } else {
                line.to_owned()
            }
        })
        .collect();
    fs::write(&path, rewritten.join("\n") + "\n").expect("rewrite the project manifest");
}

#[when(expr = "I run mvmctl in the project directory with {string}")]
fn run_in_project_directory(world: &mut CliWorld, args: String) {
    let home = world
        .isolated_home
        .as_ref()
        .expect("an isolated mvm home must be created first")
        .path()
        .to_path_buf();
    let mut command = super::cli::mvmctl_command();
    command
        .current_dir(project_dir(world))
        .args(mvm_conformance::doc_examples::tokenize(&args))
        .isolated_home(&home);
    if super::live_home::is_prepared_live_home(&home) {
        super::live_home::use_seeded_runtime(&mut command);
    }
    if let Some(path) = &world.encrypted_volume_probe_path {
        command.env("PATH", path);
    }
    world.last_run = Some(command.output().expect("failed to spawn mvmctl"));
}
