#![forbid(unsafe_code)]
//! The `MvmClient` facade users touch. One import surface fronts every piece:
//! the trait + DTOs + `MockBackend` (re-exported from `mvm-core`'s `client`
//! module), the in-process [`LocalBackend`], and the [`connect`] selector. A
//! remote fleet is reached with the `remote` feature (the `GatewayBackend`).
//!
//! The contract itself lives in `mvm-core` (behind its `client` feature) so this
//! crate and `mvm-sdk` share one trait without a dependency cycle — but callers
//! depend only on `mvm-client` and never name `mvm-core` directly.
//!
//! [`stream`] adds the read side of a workload's captured output on the same
//! terms: the trait and transport live in `mvm-core`, this crate is the
//! surface consumers import. [`stream_tracing`] republishes that stream into
//! a consumer's `tracing` setup, behind the `tracing-bridge` feature.
//!
//! ## One library
//!
//! A Rust program that authors, launches or drives a workload depends on this
//! crate alone. Everything it needs to name is re-exported here: the launch
//! request and its parts ([`LaunchRequest`], [`RootfsSource`], [`Grants`],
//! [`HostPort`]), the results ([`LaunchOutcome`], [`MachineState`], the
//! [`inventory`] records), the guest operations and their payloads
//! ([`guest`]), the typed errors and their stable codes ([`MvmError`],
//! [`error_codes`]), and signed plans ([`SignedExecutionPlan`]). Workload
//! authoring requires an explicit `mvm-sdk` dependency. The language SDKs
//! reach the runtime surface through `libmvm_hostlib`, a C ABI over this crate.
//!
//! Generic prepared-start functions are intentionally not part of this facade:
//!
//! ```compile_fail
//! use mvm_client::boot::{
//!     start_prepared, start_prepared_custodied,
//!     start_prepared_custodied_with_verified_runtime,
//! };
//! ```
//!
//! ```no_run
//! use mvm_client::{LaunchRequest, LifecycleMode, LocalBackend, RootfsSource};
//!
//! # async fn demo() -> mvm_client::Result<()> {
//! let image: RootfsSource = "docker.io/library/alpine:3.20".parse().expect("an OCI reference");
//! let request = LaunchRequest::builder(LifecycleMode::Transient, image)
//!     .name("hello")
//!     .memory_mib(256)
//!     .allow_egress("api.example.com", 443)
//!     .ttl_seconds(600)
//!     .build()?;
//! let launched = LocalBackend::new().launch(request).await?;
//! println!("{} admitted under plan {}", launched.machine.name, launched.plan_id);
//! # Ok(())
//! # }
//! ```

pub mod actor;
pub mod admission;
pub mod agent_prompt;
pub mod application_terminal;
pub mod approval_broker;
pub mod artifacts;
pub mod attestation;
pub mod audit;
pub mod boot;
pub mod build_types;
pub mod builder_bundle;
pub mod bundle;
pub mod bundle_preview;
pub mod cache_admin;
pub mod caller_identity;
pub mod checkpoint;
#[doc(hidden)]
pub mod cli_image;
pub mod codesign;
pub mod connect;
pub mod containment;
pub mod diagnostics;
pub mod display_input;
pub mod drive;
pub mod egress_denials;
pub mod entrypoint;
pub mod event_plan;
pub mod explain;
pub mod firecracker_setup;
pub mod grants;
pub mod grants_resolve;
pub mod guest;
pub mod image_admin;
mod image_cache;
/// Workload-image producers shared by Nix and Yocto pack builds.
pub mod image_producer;
pub mod input_journal;
pub mod instruction_trust;
pub mod inventory;
pub mod launch;
pub mod lifecycle;
pub mod linux_shell;
pub mod local;
pub mod mailbox;
pub mod maintenance;
pub mod manifest;
pub mod notices;
pub mod oci_bundle;
pub mod output_audit;
pub mod pack_scenario;
pub mod policy_profiles;
pub mod portable_boot_assets;
pub mod prepared_image;
pub mod profile;
pub mod readiness;
pub mod reconcile;
pub mod registration;
pub mod registry_application;
pub mod registry_pack_local;
pub mod release;
pub mod replay;
pub mod secret;
pub mod session_store;
pub mod snapshot;
pub mod standby;
pub mod storage;
pub mod stream;
mod stream_binding;
mod stream_history;
#[cfg(feature = "tracing-bridge")]
pub mod stream_tracing;
pub mod telemetry;
pub mod telemetry_summary;
pub mod template;
pub mod topology;
pub mod transcript;
pub mod ui;
pub mod volume;
pub mod vsock_transport;
pub mod workspace_apply;
/// Import a pinned Yocto workload image through health boot to a local signed pack.
pub mod yocto_pack;

/// The host signing keypair (`host-signer.ed25519`) every admission signs under.
pub use mvm_hostd::audit::host_keypair;

pub use mvm_contract::grants::{CpuGrant, EgressGrant, Grants, WallClockGrant};
pub use mvm_contract::policy::approval;
pub use mvm_contract::policy::network_policy::{HostPort, NetworkPreset};
pub use mvm_contract::protocol::agent_session;
pub use mvm_core::client::dto;
pub use mvm_core::client::dto::{
    ExecResult, LogOpts, MachineFilter, MachineId, MachineSpec, MachineSpecBuilder, MachineState,
    MachineStatus, MailboxExpiry, PauseOpts, PauseOutcome, PortMapping, ReconfigureRequest,
    ResumeOpts, ResumeOutcome,
};
#[cfg(feature = "remote")]
pub use mvm_core::client::gateway;
pub use mvm_core::client::mock::{self, MockBackend};
pub use mvm_core::client::{
    BackendCapabilityReport, ClientOperationCapabilities, ClientOperationCapabilitiesBuilder,
    CollectorState, MvmClient, MvmError, ReceivedRecord, Result, TelemetryCursor,
    TelemetryReadRequest, TelemetryReadRequestBuilder, TelemetryReadResponse, TelemetryStatus,
};
pub use mvm_core::error_codes;
pub use mvm_core::naming::validate_vm_name;
pub use mvm_core::plan::{ExecutionPlan, SignedExecutionPlan};
pub use mvm_core::rootfs_source::{RootfsSource, RootfsSourceParseError};

pub use boot::{
    ResumeBootLocalRequest, ResumeBootLocalRequestBuilder, StartedVm, backend_is_running,
    backend_kind_for, backend_stop_by_name, clamp_vcpus_for_backend, require_hypervisor_selectable,
    resume_and_boot_local,
};
pub use builder_bundle::{
    BuilderBundleRequest, BuilderBundleResult, build_and_export_bundle, build_and_export_bundle_on,
};
pub use connect::{Target, connect};
pub use drive::{DriveError, LocalDrive};
pub use grants::{enforced_grants_of, record_enforced_grants};
pub use inventory::{MachineInventoryRecord, WorkloadPosture};
pub use launch::{
    AccessMode, ExitReport, LaunchNetworkPolicy, LaunchOutcome, LaunchRequest,
    LaunchRequestBuilder, LaunchSource, LaunchVolumeSpec, LifecycleMode, MachineSecretRef,
    RemoveOptions,
};
pub use local::{LocalBackend, auto_selected_backend_name, default_vcpus};
pub use mvm_hostd::parent_death::exit_when_orphaned;
pub use mvm_hostd::supervisor::inspection::secrets_scanner::SecretsScanner;
pub use mvm_runtime::agent_session::replay_input;
pub use mvm_runtime::build_env::default_build_env;
pub use mvm_runtime::builder_runner::{
    DriverBuilderVm, HvfPersistentHostVm, register_driver_backed_builders,
    resolve_driver_builder_image,
};
pub use mvm_runtime::catalog;
pub use mvm_runtime::interrupt_cleanup;
pub use mvm_runtime::linux_env::require_guest_exec_available;
pub use mvm_runtime::machine::persist as machine_spec;
pub use mvm_runtime::microvm::probe_verity_sidecar;
pub use mvm_runtime::shell::{run_in_vm_capture, run_in_vm_visible};
pub use mvm_runtime::vm::name_registry;
pub use mvm_runtime::vm::template::lifecycle::template_artifacts_for_slot;
pub use mvm_runtime::vm::template::lifecycle::{
    installed_bundle_archive, installed_bundle_posture, template_artifacts_dispatched,
};
pub use mvm_runtime::workload_runner::StopTiming;
pub use mvm_runtime::workload_runner::claim;
pub use mvm_runtime::workload_runner::{
    ChildGrantIssuer, ClaimContext, PreloadContext, SpawnContext,
};
pub use mvm_runtime::{AnyBackend, image};
pub use mvm_runtime::{
    WarmArtifactBuildPlan, WarmArtifactKey, WarmArtifactPlanResolver, WarmArtifactStore,
    WarmArtifactWorker, WarmGoldenVmFactory,
};
pub use oci_bundle::{
    MaterializedOciBundle, OciBundleRequest, OciBundleResult, export_materialized_oci_bundle,
    materialize_and_export_oci_bundle, materialize_oci_bundle,
};
pub use readiness::{readiness_of, record_readiness, touch_activity};
pub use registration::{
    MachineRegistration, StaleRegistration, gc_stale_registrations, name_registry_path,
    register_machine,
};
pub use telemetry::{LocalTelemetryReader, TelemetryReadError};
