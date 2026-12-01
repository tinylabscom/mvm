//! `mvm-broker` binary — the general-broker subprocess entry point.
//!
//! Spawn contract:
//!
//! 1. The supervisor cosign-verifies this binary at spawn
//!    (supervisor side).
//! 2. The supervisor spawns this process under a workload-specific
//!    cgroup + PID/mount namespace + seccomp + setpriv
//!    (supervisor side).
//! 3. The supervisor writes a JSON [`SubprocessConfig`] to this
//!    process's stdin, then closes stdin. Today the config is parsed
//!    unsigned; a signed envelope will be required.
//! 4. This process binds a UDS at `cfg.uds_path` (mode 0600 set by the
//!    supervisor on the parent dir) and enters the dispatch loop.
//! 5. It exits when the supervisor dies (parent-death signal — Linux
//!    `PR_SET_PDEATHSIG`, macOS kqueue parent-pid watcher — wired by
//!    the supervisor side; defensive double-attach in this
//!    binary lands at the same time).
//!
//! Handlers registered at startup:
//!
//! - `host.audit.v1` — workload-emitted audit emission. Only
//!   registered when admitted and `cfg.audit_signer_uds_path` is set, since the
//!   handler needs a UDS path to forward to. If the supervisor spawns
//!   without an audit-signer (test fixtures, doctor probes), the
//!   binary logs a warn and `host.audit.v1` calls return `NotBound`.
//! - `host.time.v1` — registered only when named by the exact admitted
//!   service bindings; returns the host-authoritative wall clock.
//! - `host.cell.v1` — registered when bound, when the config names a unit
//!   and epoch, and when an audit signer is configured to record its
//!   refusals on the tenant's chain.
//!
//! `host.cost.v1` and `broker.v1` remain unregistered.

use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::UnixListener;
use tracing::{error, info, warn};

use mvm_hostd::broker::audit_client::AuditClient;
use mvm_hostd::broker::config::{SubprocessConfig, parse as parse_config};
use mvm_hostd::broker::epoch::BrokerEpochGate;
use mvm_hostd::broker::handlers::host_audit_v1::HostAuditV1Handler;
use mvm_hostd::broker::handlers::host_beacon_v1::HostBeaconV1Handler;
use mvm_hostd::broker::handlers::register_bound_handlers;
use mvm_hostd::broker::registry::{ChainCapabilityAudit, Registry};
use mvm_hostd::broker::server::serve_on_listener;

fn main() -> Result<()> {
    // First statement in the process: a panic before this line would
    // print its payload unredacted.
    mvm_hostd::panic_hook::install("broker");
    // Spawn-contract step 5: exit when the supervisor dies. This is the
    // "defensive double-attach in this binary" the contract above promises —
    // the child-side half that also covers macOS and abnormal parent death.
    mvm_hostd::parent_death::exit_when_orphaned();

    // The supervisor spawns with stdout/stderr captured for the audit
    // log; structured logging is the only useful trace.
    tracing_subscriber::fmt()
        .with_target(true)
        .with_level(true)
        .with_writer(std::io::stderr)
        .json()
        .init();

    let raw = mvm_hostd::read_launch_config("mvm-broker")?;
    let cfg: SubprocessConfig = parse_config(&raw).context("mvm-broker config parse failed")?;
    info!(
        workload_id = %cfg.workload_id,
        tenant_id = %cfg.tenant_id,
        uds_path = %cfg.uds_path.display(),
        max_frame_bytes = cfg.max_frame_bytes,
        "mvm-broker config loaded"
    );

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .thread_name("mvm-broker")
        .build()
        .context("mvm-broker tokio runtime build failed")?;

    runtime.block_on(async move {
        let listener = UnixListener::bind(&cfg.uds_path)
            .with_context(|| format!("mvm-broker UDS bind failed on {}", cfg.uds_path.display()))?;
        let mut registry = Registry::new(ChainCapabilityAudit::new(
            cfg.audit_signer_uds_path.clone().map(AuditClient::new),
            cfg.workload_id.clone(),
            cfg.tenant_id.clone(),
        ));
        registry.bind_epoch_gate(BrokerEpochGate::from_registration(
            cfg.workload.as_deref(),
            cfg.execution_epoch,
            mvm_core::config::mvm_home_strict,
        )?);
        registry
            .admit_capabilities(cfg.capability_bindings.clone())
            .context("load admitted extension capability bindings")?;
        for proxy in &cfg.service_proxies {
            proxy
                .validate()
                .map_err(|_| anyhow::anyhow!("invalid actor route binding"))?;
            anyhow::ensure!(
                proxy.service.as_str() == "host.actor.v1"
                    && cfg.services_bindings.contains(&proxy.service)
                    && proxy
                        .capabilities
                        .iter()
                        .all(|descriptor| cfg.capability_bindings.contains(&descriptor.binding())),
                "unadmitted or unsupported broker proxy"
            );
            registry.bind_actor_endpoint(std::path::PathBuf::from(&proxy.endpoint))?;
        }
        register_handlers(&mut registry, &cfg)?;
        registry
            .seal_audit()
            .context("record the capability registration")?;
        let registry = Arc::new(registry);
        info!(
            uds_path = %cfg.uds_path.display(),
            handlers_registered = !registry.is_empty(),
            "mvm-broker listening"
        );
        if let Err(e) = serve_on_listener(
            listener,
            registry,
            cfg.workload_id,
            cfg.tenant_id,
            cfg.max_frame_bytes,
        )
        .await
        {
            error!(error = %e, "mvm-broker serve loop exited with error");
            return Err::<(), _>(e);
        }
        Ok(())
    })?;

    Ok(())
}

/// Register every handler that has a runtime dependency satisfied by
/// the inbound `SubprocessConfig`. Anything missing logs a warn and
/// leaves the registry without that handler; callers get
/// `Err(NotBound)` for the missing service. A typed capability whose
/// registration cannot be audited stops startup.
fn register_handlers(registry: &mut Registry, cfg: &SubprocessConfig) -> Result<()> {
    let refusals = cfg.audit_signer_uds_path.as_ref().map(|path| {
        Arc::new(AuditClient::new(path.clone())) as Arc<dyn mvm_hostd::audit::refusal::RefusalAudit>
    });
    register_bound_handlers(registry, &cfg.services_bindings, refusals)
        .context("register bound host services")?;
    register_beacon(registry, cfg);
    let host_audit = mvm_core::protocol::broker::ServiceId::parse("host.audit.v1")
        .expect("host.audit.v1 is a valid ServiceId");
    if !cfg.services_bindings.contains(&host_audit) {
        return Ok(());
    }
    match &cfg.audit_signer_uds_path {
        Some(path) => {
            let client = AuditClient::new(path.clone());
            let handler = Arc::new(HostAuditV1Handler::new(client));
            registry.register(handler.clone());
            for descriptor in HostAuditV1Handler::capability_descriptors() {
                registry
                    .register_capability(handler.clone(), descriptor)
                    .context("register host.audit typed capability")?;
            }
            info!(
                audit_signer_uds_path = %path.display(),
                "host.audit.v1 handler registered"
            );
        }
        None => {
            warn!(
                "host.audit.v1 NOT registered: SubprocessConfig.audit_signer_uds_path missing; \
                 calls will return NotBound"
            );
        }
    }
    Ok(())
}

/// Register `host.beacon.v1` when the audit-signer UDS is available.
///
/// Deliberately not gated on `services_bindings`: the beacon is emitted by
/// the platform's own guest agent, not by workload code, and it is the
/// default-on liveness signal for deployment evidence. Workloads without an
/// audit signer (dev fixtures, doctor probes) get no registration and the
/// guest's report returns `NotBound`, which the agent logs and ignores.
fn register_beacon(registry: &mut Registry, cfg: &SubprocessConfig) {
    let Some(path) = &cfg.audit_signer_uds_path else {
        return;
    };
    let handler = Arc::new(HostBeaconV1Handler::new(AuditClient::new(path.clone())));
    registry.register(handler);
    info!(
        audit_signer_uds_path = %path.display(),
        "host.beacon.v1 handler registered"
    );
}
