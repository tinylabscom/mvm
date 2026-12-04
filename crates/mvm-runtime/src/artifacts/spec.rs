//! Input specifications describing what to build.
//!
//! `KernelSpec` / `RootfsSpec` capture the caller's
//! requirements before any build runs. Implementations of the builder traits
//! consume these and produce the corresponding `*Artifact` types.

use std::path::PathBuf;

use mvm_core::arch::GuestArch;
use mvm_core::kernel_format::KernelFormat;
// The rootfs declaration is named by callers that sit below this crate, so the
// type lives in `mvm-core`; the build spec keeps naming it here.
pub use mvm_core::rootfs_source::{RootfsSource, RootfsSourceParseError};
use serde::{Deserialize, Serialize};

use crate::compat::RootfsFormat;

/// Where the kernel comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelSource {
    /// Build from a Nix flake output at the given path/URL.
    Flake { flake_ref: String, attr: String },
    /// Use a pre-built kernel at the given local path.
    LocalPath(PathBuf),
    /// Use the builder VM's bundled kernel (libkrun embedded kernel).
    Bundled,
}

/// What kernel to produce (or consume).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelSpec {
    pub arch: GuestArch,
    pub format: KernelFormat,
    pub source: KernelSource,
    /// Minimum version string (informational; not enforced at build time).
    pub min_version: Option<String>,
}

/// What rootfs to produce (or consume).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsSpec {
    pub arch: GuestArch,
    pub format: RootfsFormat,
    pub source: RootfsSource,
    /// Path inside the rootfs where the init binary must exist.
    /// Defaults to `/sbin/init` when `None`.
    pub init_path: Option<String>,
}
