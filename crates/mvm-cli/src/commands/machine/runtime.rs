use super::*;
use crate::commands::shared;
use crate::commands::vm::denial_review::{ReviewOffer, ReviewSource};
use crate::commands::vm::egress_denials::{DenialWatch, Live, finish_and_summarize};
use crate::commands::vm::{invoke, logs, workspace_apply};

pub(super) fn resolve_persistent_spec(
    args: &MachineRunArgs,
    name: &str,
    existing: Option<MachineSpec>,
    resolved_manifest_slot: Option<&str>,
) -> Result<(MachineSpec, SpecReconcile)> {
    let direct_boot = std::env::var("MVM_DIRECT_BOOT").as_deref() == Ok("1");
    let has_source = args.run.image.is_some()
        || args.run.manifest.is_some()
        || args.run.deployment.is_some()
        || resolved_manifest_slot.is_some()
        || args.run.registry_pack_image.is_some()
        || direct_boot;
    if !has_source && existing.is_none() {
        anyhow::bail!(
            "machine {name:?} does not exist; pass --image, --manifest, --deployment, --flake, or a signed image-bearing --policy pack to create it"
        );
    }
    let desired = if has_source {
        Some(machine_run_spec(
            args,
            name.to_string(),
            resolved_manifest_slot,
        )?)
    } else {
        None
    };
    mvm_client::launch::detached::resolve_spec(name, desired, existing, args.force)
}

pub(super) fn effective_hypervisor(explicit: Option<&str>) -> String {
    explicit
        .map(String::from)
        .unwrap_or_else(|| shared::resolve_effective_hypervisor("firecracker"))
}

pub(super) fn preflight_registry_pack_image(
    spec: &MachineSpec,
    hypervisor: Option<&str>,
) -> Result<()> {
    // Match start_machine_spec's distinction: a pin plus Source manifest slot
    // is Source; a pin without a slot is the Built source marker.
    let Some(pin) = spec
        .registry_pack_image
        .as_ref()
        .filter(|_| spec.manifest.is_none())
    else {
        return Ok(());
    };
    let backend_name = effective_hypervisor(hypervisor);
    mvm_client::launch::built_pack::resolve_built_pack_image(pin, &backend_name, &spec.profile)
        .context("preflighting the signed Built pack before persistent reconciliation")?;
    Ok(())
}

pub(super) fn needs_built_pack_preflight(action: &SpecReconcile, machine_running: bool) -> bool {
    !(matches!(action, SpecReconcile::Reuse) && machine_running)
}

fn run_persistent(
    cli: &Cli,
    args: MachineRunArgs,
    cfg: &MvmConfig,
    resolved_flake_slot: Option<&str>,
    review_source: ReviewSource,
) -> Result<()> {
    use std::io::IsTerminal as _;
    if !std::io::stdin().is_terminal() {
        eprintln!(
            "warning: piped stdin is ignored for a persistent (-d/--name) machine; \
             use a transient run or --entrypoint to deliver stdin"
        );
    }
    let name = resolve_machine_run_name(&args)?;
    let lifecycle = if args.run.dry_run {
        None
    } else {
        Some(mvm_client::lifecycle::MachineLifecycleLock::acquire(&name)?)
    };
    let existing = load_machine_spec(&name).ok();
    let (spec, action) = resolve_persistent_spec(&args, &name, existing, resolved_flake_slot)?;
    let barrier = mvm_core::host_interface::activation_barrier::ActivationBarrier::shared()?;
    mvm_client::policy_profiles::coordinator::validate_machine_spec_generation(&spec, &barrier)?;
    let secret_refs = persistent_secret_refs(&args)?;
    anyhow::ensure!(
        spec.policy_generation.is_none() || secret_refs.as_ref().is_none_or(Vec::is_empty),
        "committed persistent machines cannot add secret references outside their stored policy"
    );

    if args.run.dry_run {
        let summary = machine_start_preflight_summary(
            &spec,
            args.run.hypervisor.as_deref(),
            args.run.receipt.as_deref(),
        )?;
        if args.run.json {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            print_machine_start_preflight_human(&summary);
        }
        return Ok(());
    }
    let lifecycle = lifecycle.context("persistent run requires its lifecycle transition")?;

    // Validate the selected immutable pack before a forced reconciliation can
    // stop an existing machine or persist a replacement definition.
    if needs_built_pack_preflight(&action, lifecycle::machine_is_running(&name)) {
        preflight_registry_pack_image(&spec, args.run.hypervisor.as_deref())?;
    }

    // Watch for egress refusals from before the boot, so one the workload
    // hits while it starts is not lost to the moment before the attach.
    let denials = should_watch_denials(&args)
        .then(|| super::super::vm::egress_denials::watch_machine(&name, denial_live(&args)))
        .flatten();

    if let SpecReconcile::Recreate { changed } = &action {
        eprintln!(
            "machine {name:?}: config changed ({changed}) — stopping the old instance and recreating it"
        );
    }
    let start = start_args_with_grant(&args, &name)?;
    let mut pending = None;
    let booted = mvm_client::launch::detached::persist_and_boot(
        mvm_client::launch::detached::DetachedBoot {
            name: &name,
            spec: &spec,
            action,
            secret_refs: secret_refs.as_deref(),
        },
        &lifecycle,
        || {
            pending = lifecycle::start_machine_in_lifecycle(start, &lifecycle)?;
            Ok(())
        },
    )?;
    drop(lifecycle);
    lifecycle::complete_machine_start(pending)?;
    if !booted && !args.run.json && !args.up_json {
        println!("machine {name} already running");
    }

    if let Some(dur_str) = args.ttl.as_deref() {
        apply_machine_ttl(&name, dur_str)?;
    }

    let review = ReviewOffer::new(&name, persistent_review_source(review_source, booted));
    run_persistent_post_start(
        cli,
        cfg,
        &args,
        &name,
        Denials {
            denials,
            review,
            json: args.run.json,
        },
    )
}

/// A persistent machine's refusals, and how to offer them for review once
/// its foreground output ends.
struct Denials {
    denials: Option<DenialWatch>,
    review: ReviewOffer,
    json: bool,
}

impl Denials {
    fn finish(self) -> Result<()> {
        if self.json {
            let tally = self.denials.map(DenialWatch::finish).unwrap_or_default();
            crate::commands::vm::denial_review::emit_json_denial_summary(&tally, &self.review)
        } else {
            finish_and_summarize(self.denials, &self.review);
            Ok(())
        }
    }
}

/// Where a persistent run's policy came from. A machine this invocation did
/// not boot was admitted by the invocation that did, under whatever manifest
/// that one named.
fn persistent_review_source(launch: ReviewSource, booted: bool) -> ReviewSource {
    if booted {
        launch
    } else {
        ReviewSource::admitted_elsewhere()
    }
}

fn check_pack_entrypoint(args: &MachineRunArgs) -> Result<()> {
    anyhow::ensure!(
        !args.entrypoint
            || args.run.registry_pack_image.is_none()
            || args.run.resolved_application.is_some(),
        "machine run --entrypoint cannot carry a signed pack identity through its \
         separate boot path; run the pack without --entrypoint"
    );
    Ok(())
}

fn should_watch_denials(args: &MachineRunArgs) -> bool {
    !args.up_json
        && ((!args.run.argv.is_empty() && command_is_followed(args))
            || post_start_action(args) == PostStart::Attach)
}

fn denial_live(args: &MachineRunArgs) -> Live {
    if args.run.json {
        Live::Quiet
    } else {
        Live::Notices
    }
}

/// The secret references a persistent machine records beside its spec: those
/// its workload IR declares plus its `--secret` flags, validated fail-closed
/// before anything is recorded or booted. `None` when the invocation names no
/// secret source at all, which leaves a machine's existing record untouched.
fn persistent_secret_refs(
    args: &MachineRunArgs,
) -> Result<Option<Vec<mvm_client::secret::MachineSecretRef>>> {
    let declared =
        mvm_client::admission::secrets::load_workload_ir(args.run.from_workload_ir.as_deref())?
            .map(|workload| {
                mvm_client::admission::secrets::workload_machine_refs(&workload, "local")
            });
    let flagged = mvm_client::admission::run_secrets::resolve_run_secret_specs(
        crate::commands::vm::run_secrets::merged_secret_specs(&args.run)?,
        "local",
    )?;
    if declared.is_none() && flagged.is_empty() {
        return Ok(None);
    }
    let references = mvm_client::admission::run_secrets::with_run_secret_flag_refs(
        declared.unwrap_or_default(),
        flagged,
    )?;
    mvm_client::secret::SecretService::local()
        .context("opening the local secret service")?
        .validate_for_admission("local", &references)
        .context("validating workload secret references")?;
    Ok(Some(references))
}

fn run_persistent_post_start(
    cli: &Cli,
    cfg: &MvmConfig,
    args: &MachineRunArgs,
    name: &str,
    denials: Denials,
) -> Result<()> {
    if !args.run.argv.is_empty() && !command_is_followed(args) {
        start_detached_argv(name, &args.run.argv)?;
    } else if !args.run.argv.is_empty() {
        let outcome = if mvm_client::readiness::wait_for_guest_agent(name, 30) {
            console::run_for_exit(
                cli,
                console::Args {
                    name: name.to_string(),
                    command: Some(machine_exec_command(&args.run.argv)),
                    force: false,
                    list: false,
                    detach_timeout: None,
                    env: Vec::new(),
                    pty_argv: Vec::new(),
                },
                cfg,
            )
        } else {
            Err(anyhow::anyhow!(
                "guest agent for {name:?} not reachable to run the command"
            ))
        };
        denials.finish()?;
        let code = outcome?;
        if code != 0 {
            crate::observability::exit(code);
        }
        return Ok(());
    }
    match post_start_action(args) {
        PostStart::Envelope => {
            let build_mode_str = resolve_build_mode_for_envelope(args, name);
            let envelope = serde_json::json!({
                "schema_version": 1,
                "vm_id": name,
                "build_mode": build_mode_str,
            });
            println!("{envelope}");
            Ok(())
        }
        PostStart::Quiet => Ok(()),
        PostStart::PrintId => {
            println!("{name}");
            Ok(())
        }
        PostStart::Attach => attach_to_output(name, denials),
    }
}

/// Whether a command given to a persistent run is followed to its exit.
/// `-d` means return once the machine is started, so it is not.
fn command_is_followed(args: &MachineRunArgs) -> bool {
    !args.detach
}

/// `-d` with a command: start it in the guest and return once the agent has
/// accepted it, rather than following its output.
fn start_detached_argv(name: &str, argv: &[String]) -> Result<()> {
    anyhow::ensure!(
        mvm_client::readiness::wait_for_guest_agent(name, 30),
        "guest agent for {name:?} not reachable to start the command"
    );
    mvm_client::guest::start_process(
        name,
        mvm_client::guest::ProcStart {
            argv: argv.to_vec(),
            ..Default::default()
        },
    )
    .with_context(|| format!("starting the detached command on machine {name:?}"))?;
    Ok(())
}

/// What `machine run` does once a persistent machine is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PostStart {
    /// `--up-json`: the SDK boot envelope, and nothing else on stdout.
    Envelope,
    /// `--json`: the caller is parsing stdout, so say nothing extra.
    Quiet,
    /// `-d`/`--detach`: the machine id, for a caller that will come back later.
    PrintId,
    /// The default: follow the machine's output.
    Attach,
}

/// Whether the human `started machine <name>` banner must be withheld.
///
/// `--up-json` reserves stdout for exactly one JSON envelope. The banner was
/// printed to stdout ahead of it, so a caller doing `json.loads(stdout)` failed
/// on line 1 — which is how the SDK's live transport broke: it shells
/// `machine run -d --up-json ...` and parses the result. `--json` is already
/// withheld inside the start path itself, by the branch that prints the summary
/// instead.
pub(crate) fn banner_suppressed(args: &MachineRunArgs) -> bool {
    args.up_json
}

/// Translate a persistent `machine run` into the start arguments it boots
/// under.
///
/// Split out from the boot call so the `quiet` wiring is testable without a VM.
/// A test that only pinned `banner_suppressed` would keep passing if this
/// mapping stopped calling it, which is the shape of the bug it exists for.
pub(crate) fn start_args_for_run(args: &MachineRunArgs, name: &str) -> MachineStartArgs {
    MachineStartArgs {
        name: name.to_string(),
        create_flags: MachineStartCreateFlags {
            gpu: args.run.gpu,
            gpu_device: args.run.gpu_device,
            ..MachineStartCreateFlags::default()
        },
        receipt: args.run.receipt.clone(),
        json: args.run.json,
        dry_run: false,
        quiet: banner_suppressed(args),
        hypervisor: args.run.hypervisor.clone(),
        kernel_pin: args.kernel_pin.clone(),
        has_ad_hoc_argv: !args.run.argv.is_empty(),
        mailbox: None,
    }
}

/// [`start_args_for_run`] carrying the run's mailbox grant, so a detached or
/// named machine boots under the same grant a transient run would.
pub(crate) fn start_args_with_grant(args: &MachineRunArgs, name: &str) -> Result<MachineStartArgs> {
    let mut start = start_args_for_run(args, name);
    start.mailbox = mvm_client::admission::mailbox_grant::resolve(
        args.run.mailbox.as_deref(),
        args.run.mailbox_retention_ms,
        args.run.from_workload_ir.as_deref(),
    )?;
    Ok(start)
}

/// Resolve the post-start behaviour from the flags alone, so the choice is
/// testable without booting anything.
pub(super) fn post_start_action(args: &MachineRunArgs) -> PostStart {
    if args.up_json {
        PostStart::Envelope
    } else if args.run.json {
        PostStart::Quiet
    } else if args.detach {
        PostStart::PrintId
    } else {
        PostStart::Attach
    }
}

/// Follow a freshly-started machine's output.
///
/// Replaces a hint pointing at `machine shell`, which is the dev-only
/// interactive path a sealed production machine bars outright — so the advice
/// was unusable exactly where output matters most. Attaching to the capture
/// works on every backend and in production, because the host owns it.
///
/// A machine with no capture is a note, not a failure: the machine booted, and
/// that is what `machine run` was asked to do.
///
/// Egress refusals the machine hits while attached print as they happen, and
/// once more as a summary if its output ends.
fn attach_to_output(name: &str, denials: Denials) -> Result<()> {
    // Say what attaching means before it blocks. The machine is persistent, so
    // interrupting detaches from the output and leaves it running — the
    // opposite of what Ctrl-C does to a foreground transient run, and worth
    // stating rather than leaving to be discovered.
    eprintln!("attached to machine {name}; press Ctrl-C to detach (it keeps running)");
    let attached = logs::attach(name);
    denials.finish()?;
    match attached? {
        logs::AttachOutcome::Followed => Ok(()),
        logs::AttachOutcome::NoCapture => {
            eprintln!(
                "note: machine {name} has no output capture to attach to; \
                 `machine logs {name}` will show it once one exists"
            );
            Ok(())
        }
    }
}

/// Say so when a transient run's name carries volume registrations it will not
/// attach.
///
/// `mvmctl machine volume mount <NAME> …` registers against a VM name, but only
/// the *persistent* start path consumes the registry (`start_machine` →
/// `start_persistent_oci_machine` → `merge_registered_volumes_for_launch`). A
/// transient `machine run --name <NAME>` with the same name ignores it.
///
/// Defensible — a transient VM has no `machine stop` to release the exclusive
/// attachment lease with — but it was entirely silent. Measured on macOS 26: a
/// registered mount at `/data/probe` still listed by `machine volume ls`
/// produced `ls: /data/probe: No such file or directory` inside a guest that
/// booted cleanly, with no diagnostic on either side.
///
/// A warning rather than a refusal: attaching would take a lease this run
/// cannot release, and refusing would break a run whose registrations are
/// simply irrelevant to it. Best-effort — a registry that cannot be read must
/// not fail a boot that never depended on it.
fn warn_registered_volumes_are_not_attached(name: Option<&str>) {
    let Some(name) = name else {
        return;
    };
    let Ok(records) = crate::commands::vm::volume::list_registered_attachments(name) else {
        return;
    };
    if records.is_empty() {
        return;
    }
    crate::ui::warn(&transient_volume_warning(name, records.len()));
}

pub(super) fn transient_volume_warning(name: &str, count: usize) -> String {
    format!(
        "machine {name:?} has {n} registered volume mount(s) that a transient run does not \
         attach — those apply to `mvmctl machine start`. Use `--mount` to attach one here, or \
         `mvmctl machine volume ls {name}` to list them.",
        n = count,
    )
}

fn apply_machine_ttl(name: &str, dur_str: &str) -> Result<()> {
    // Parsing the flag is a CLI concern; recording the expiry is the library
    // step every detached run shares.
    let dur = mvm_core::crypto::policy::parse_ttl(dur_str)
        .with_context(|| format!("Invalid --ttl value {dur_str:?}"))?;
    match mvm_client::launch::detached::apply_ttl(name, dur) {
        Ok(()) => Ok(()),
        Err(mvm_client::MvmError::NotFound { .. }) => {
            anyhow::bail!("machine {name:?} is not registered")
        }
        Err(e) => Err(anyhow::anyhow!("{e}"))
            .with_context(|| format!("Failed to set TTL for machine {name:?}")),
    }
}

/// `build_mode` for the SDK boot envelope: the tier of the grant this launch
/// actually carries, not the tier of the image it booted.
///
/// The SDK gates its DevOnly surfaces on this field —
/// `if self.build_mode != "dev": raise SandboxDevOnly`. Reporting the image
/// posture made that gate pass for a launch whose grant is ProdSafe-only, so
/// the SDK went ahead and the *guest* refused instead, with a verb-grant error
/// rather than the documented `SandboxDevOnly`. A caller cannot act on a field
/// that answers a different question than the one it is asked.
///
/// A grant-eligible launch receives the attenuated ProdSafe verb set
/// (`default_agent_verbs`), which admits no DevOnly verb — `--agent-verb`
/// rejects them outright — so `fs`/`proc`/`exec` will be refused no matter how
/// the image was built. That is `prod` from the SDK's point of view whatever
/// the template says.
fn resolve_build_mode_for_envelope(args: &MachineRunArgs, name: &str) -> &'static str {
    if launch_carries_restricted_grant(args) {
        return "prod";
    }
    resolve_machine_build_mode(args.run.manifest.as_deref(), name)
}

/// Whether this launch is admitted with the attenuated ProdSafe-only verb
/// grant. Mirrors the `restrict_agent_verbs` decision the persistent OCI start
/// makes, so the envelope cannot disagree with the grant that was issued.
pub(crate) fn launch_carries_restricted_grant(args: &MachineRunArgs) -> bool {
    crate::commands::vm::agent_verbs::grant_eligible(
        args.tty,
        !args.run.argv.is_empty(),
        matches!(args.run.profile, crate::commands::vm::exec::RunProfile::Dev),
    )
}

/// Resolve a machine's `build_mode` (`"dev"` / `"prod"`) for the boot-time
/// SDK envelope. Delegates to the shared inventory service's fail-closed
/// posture resolution so this envelope, `machine ps --json`, and every other
/// inventory consumer read the same value — only an explicitly dev-built
/// template or an accessible (dev) runtime resolves to `"dev"`.
pub(super) fn resolve_machine_build_mode(manifest: Option<&str>, name: &str) -> &'static str {
    mvm_client::inventory::resolve_workload_posture(manifest, name).label()
}

fn run_entrypoint_action(
    args: MachineRunArgs,
    resolved_flake_slot: Option<String>,
    review_source: ReviewSource,
) -> Result<()> {
    crate::commands::vm::exec::application_source::require_entrypoint_request(&args.run)?;
    if !args.run.outputs.is_empty() {
        anyhow::bail!(
            "machine run --entrypoint does not accept --output; collect outputs from a \
             foreground `machine run -- <cmd>`"
        );
    }
    if args.run.deployment.is_some() {
        anyhow::bail!(
            "machine run --entrypoint does not accept --deployment; use a manifest or flake source"
        );
    }
    if args.run.image.is_some() {
        anyhow::bail!(
            "machine run --entrypoint dispatches a manifest/flake image's baked \
             /etc/mvm/entrypoint; an OCI --image runs its own command via the \
             default argv action — drop --entrypoint"
        );
    }
    let source = if args.attach {
        resolve_machine_run_name(&args)?
    } else if let Some(slot) = resolved_flake_slot {
        slot
    } else if let Some(manifest) = args.run.manifest.clone() {
        manifest
    } else {
        anyhow::bail!(
            "machine run --entrypoint needs `--manifest <path>` or `--flake <path>` \
             (or `--attach --name <NAME>` to dispatch into a running machine)"
        );
    };
    let (memory_mib, _) = validate_machine_memory(&args.run.memory, None)?;
    let machine_name = resolve_entrypoint_machine_name(&args)?;
    // Resolve `--net` / `--allow-host` into the egress policy exactly as the
    // transient argv path does, so a baked entrypoint enforces the same posture.
    let routes = crate::commands::vm::run_routes::launch_routes(&args.run)?;
    crate::approval::configure(crate::commands::vm::run_routes::launch_approval(&args.run)?);
    let network_policy = shared::resolve_run_network_policy(
        args.run.net,
        args.run.network_preset,
        &routes.with_allow_host(&args.run.allow_host),
        &[],
    )?
    .with_ai(crate::commands::vm::exec::application_source::ai_policy(
        &args.run,
    )?)
    .with_routes(routes.routes);
    let stdin = resolve_entrypoint_stdin(args.stdin.as_deref())?;
    let exit_apply = exit_apply_request(&args);
    let call = invoke::EntrypointCall {
        source,
        stdin,
        timeout: args.run.timeout.unwrap_or(30),
        cpus: args.run.cpus,
        memory_mib,
        from_workload_ir: args.run.from_workload_ir.clone(),
        secret_flags: args.run.secret.clone(),
        manifest_secrets: crate::commands::vm::run_secrets::project_secret_specs(&args.run)?,
        agent_verb_override: args.run.agent_verb.clone(),
        caller_commitment: args.run.caller_commitment.clone(),
        machine_name,
        reset: args.reset,
        keep_alive: args.persistent(),
        keep_alive_dev: false,
        session: None,
        r#fn: None,
        attach: args.attach,
        show_denials: show_entrypoint_denials(&args),
        json_denials: args.run.json,
        review_source,
        network_policy,
        hypervisor: args.run.hypervisor.clone(),
        policy_generation: args
            .run
            .committed_generation
            .as_ref()
            .map(mvm_client::policy_profiles::coordinator::ProjectPolicyCandidate::plan_asset)
            .transpose()?,
        portable_boot_assets: None,
    };
    if let Some(application) = args.run.resolved_application {
        return invoke::run_application_entrypoint(call, application);
    }
    if !call.attach {
        return invoke::run_entrypoint(call);
    }
    // A run on a named machine ends here, and that machine may carry a
    // workspace the entrypoint wrote. Its changes are offered back before the
    // entrypoint's own exit status is handed on.
    let machine = call.source.clone();
    let exit_code = invoke::dispatch_attached(call)?;
    workspace_apply::offer_at_exit(&machine, exit_apply)?;
    if exit_code != 0 {
        crate::observability::exit(exit_code);
    }
    Ok(())
}

/// What the end of an attached run does with the machine's workspace changes.
fn exit_apply_request(args: &MachineRunArgs) -> mvm_client::workspace_apply::ExitApplyRequest {
    mvm_client::workspace_apply::ExitApplyRequest {
        apply: args.apply,
        json: args.run.json,
        operator_at_terminal: crate::approval::operator_at_terminal(),
    }
}

fn show_entrypoint_denials(args: &MachineRunArgs) -> bool {
    !args.run.json
}

/// Resolve the VM identity for a fresh entrypoint boot.
///
/// Persistent entrypoint machines use the same explicit-or-generated naming
/// contract as every other persistent `machine run`; transient boots keep the
/// collision-resistant internal session name.
fn resolve_entrypoint_machine_name(args: &MachineRunArgs) -> Result<Option<String>> {
    if args.attach || !args.persistent() {
        return Ok(None);
    }
    resolve_machine_run_name(args).map(Some)
}

/// Turn `--stdin` into what the entrypoint call should do about stdin.
///
/// Three shapes, and the flag's value is what picks between them:
/// - absent — read a piped stdin to the end and send it as one payload, which
///   is what this command has always done and what nothing should change for a
///   caller who did not ask;
/// - `-` — stream this process's own stdin, which is a different contract with
///   the guest (its stdin stays open, EOF is something the host sends) and so
///   needs the input grant on the signed plan;
/// - a path — read that file and send it as one payload; a file has an end the
///   host already knows, so there is nothing to stream.
fn resolve_entrypoint_stdin(spec: Option<&str>) -> Result<invoke::EntrypointStdin> {
    resolve_entrypoint_stdin_with(spec, invoke::read_auto_stdin)
}

/// The mapping itself, with the one arm that reads this process's own stdin
/// supplied rather than reached for — so every shape of the flag is decidable
/// without a real fd behind it.
fn resolve_entrypoint_stdin_with(
    spec: Option<&str>,
    piped: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<invoke::EntrypointStdin> {
    match spec {
        Some("-") => Ok(invoke::EntrypointStdin::Streaming),
        Some(path) => Ok(invoke::EntrypointStdin::OneShot(
            std::fs::read(path)
                .with_context(|| format!("reading the entrypoint's stdin payload from {path}"))?,
        )),
        None => Ok(invoke::EntrypointStdin::OneShot(piped()?)),
    }
}

fn select_application_action(args: &mut MachineRunArgs) -> Result<()> {
    if args.run.resolved_application.is_none() {
        return Ok(());
    }
    if args.run.argv.is_empty() {
        anyhow::ensure!(
            !args.interactive(),
            "an application entrypoint cannot be combined with --tty or --interactive; \
             provide an explicit command after -- instead"
        );
        args.entrypoint = true;
    }
    anyhow::ensure!(
        !args.entrypoint || args.run.argv.is_empty(),
        "an application entrypoint cannot be combined with a command after --"
    );
    Ok(())
}

pub(in crate::commands) fn run_dispatch(
    cli: &Cli,
    mut args: MachineRunArgs,
    cfg: &MvmConfig,
) -> Result<()> {
    let startup_started = std::time::Instant::now();
    // Settle the cold-build policy before any launch phase runs: `machine
    // run` builds what a cold cache lacks and announces the first such build,
    // unless the caller opted into failing fast (`--no-build`,
    // `MVM_COLD_BUILD=refuse`).
    mvm_core::cold_build::set_policy(mvm_core::cold_build::launch_policy(args.cold_build_flag()));
    // Read from `machine run`'s own full command, not `RunArgs` alone, so a
    // flag that only exists on this verb (`--name`, `-d`/`--detach`, …) is
    // still caught when placed right after `--`.
    crate::commands::vm::exec::detect::refuse_machine_run_flag_after_double_dash(&args.run.argv)?;
    // Before the `--prod` check below, which asks whether an image was named:
    // a positional image reference is one. An artifact is verified and
    // installed here, and refused under `--prod` before it is.
    crate::commands::vm::exec::application_source::apply_application_source(&mut args.run)?;
    crate::commands::vm::exec::application_source::require_bound_route(
        args.run.resolved_application.as_ref(),
        args.persistent(),
        args.attach,
    )?;
    select_application_action(&mut args)?;
    if args.entrypoint {
        crate::commands::vm::exec::application_source::apply_entrypoint_resource_defaults(
            &mut args.run,
        )?;
    }
    crate::commands::vm::exec::positional_source::apply_positional_source(&mut args.run)?;
    args.refuse_unsupported_prod()?;
    args.refuse_unsupported_persistent_env()?;
    // Syntax, policy, terminal, dry-run, and host-capability refusals must be
    // decided before launch artifacts are consulted. The actual exec path
    // resolves OCI artifacts and the workload kernel cache-only while carrying
    // `startup_started`, so a real launch miss remains inside the same budget
    // without masking an earlier, more specific refusal.
    // Settle the boot source before `resolve_mode` decides whether one is
    // missing. A transient run may infer one from the command or the working
    // directory; a persistent machine never does, because guessing the base
    // image of a machine that outlives the command from whatever directory it
    // was started in builds machines nobody chose.
    let cwd = std::env::current_dir().context("resolving the working directory")?;
    if !args.run.dry_run && !args.attach {
        mvm_client::policy_profiles::coordinator::recover_workload_ledger()
            .context("recovering the workload ledger")?;
    }
    if cfg!(target_os = "linux") && !args.run.dry_run && !args.attach {
        mvm_client::policy_profiles::coordinator::ensure_if_activated()
            .context("connecting to the host policy lifecycle coordinator")?;
    }
    crate::commands::vm::run_policy::select_pack_image(&mut args.run)?;
    let inference = args.source_inference();
    crate::commands::vm::exec::resolve_run_source(&mut args.run, &cwd, inference)?.announce();
    // Before policy is read: a `--manifest` naming a `.mvmpkg` (written as a
    // flag or as the positional source) becomes the installed bundle's sha256
    // here, so nothing downstream parses the archive as an `mvm.toml` and the
    // boot is a plain `--manifest <bundle-sha256>`.
    crate::commands::bundle::settle_manifest_archive(
        &mut args.run.manifest,
        args.run.dry_run,
        args.run.prod,
    )?;
    // Before the flake is built into a slot below: the project's `[policy]`
    // table is read from the flake directory the run names.
    crate::commands::vm::run_policy::apply_run_policy(&mut args.run)?;
    if args.entrypoint {
        crate::commands::vm::exec::application_source::apply_entrypoint_secret_defaults(
            &mut args.run,
        )?;
    }
    // The manifest that policy came from, for reviewing the run's refusals.
    // Read now, while the arguments still name the flake directory; the
    // transient lanes carry it on the run arguments.
    let review_source = match &args.run.review_source {
        Some(source) => source.clone(),
        None => ReviewSource::for_launch(&args.run)?,
    };
    args.run.review_source = Some(review_source.clone());
    check_pack_entrypoint(&args)?;
    // A dry run validates the plan without booting, so it builds nothing either.
    let resolved_flake_slot = if args.run.dry_run {
        None
    } else {
        crate::commands::vm::exec::build_flake_slot(&mut args.run)?
    };
    let local_deployment = args
        .run
        .deployment
        .as_deref()
        .map(super::resolve_local_deployment)
        .transpose()?;

    // Parsing the workload IR happens at the compile/admission boundary. A
    // stale raw-network declaration is refused there before this single-path
    // runtime selection can be reached.
    let network_mode = super::preflight_network();
    tracing::debug!(?network_mode, "derived machine networking");

    if args.entrypoint {
        if let Some(policy) = &args.run.applied_policy
            && (!policy.shares.is_empty() || policy.resources.cpu_millicores.is_some())
        {
            anyhow::bail!(
                "machine run --entrypoint cannot yet carry policy shares or a CPU-share \
                 ceiling through entrypoint admission; use machine run with an argv"
            );
        }
        return run_entrypoint_action(args, resolved_flake_slot, review_source);
    }

    // A flake was built into a manifest slot above, and that image carries its
    // own `entrypoint.command` — so an empty argv is the image supplying one.
    let mode = args.resolve_mode(resolved_flake_slot.is_some())?;
    let warm_pool_size = mode.warm_pool_size(None, args.name.is_some());
    // The wasm backend is a claim-free, host-wasmtime runner: it has no
    // standby-pool machinery and should never be blocked by a warm-pool
    // default that it cannot satisfy.
    let warm_pool_size = if args.run.hypervisor.as_deref() == Some("wasm") {
        0
    } else {
        warm_pool_size
    };
    tracing::debug!(?mode, warm_pool_size, "machine run warm-pool eligibility");
    match mode {
        MachineRunMode::Transient => {
            warn_registered_volumes_are_not_attached(args.name.as_deref());
            if let Some(slot) = resolved_flake_slot {
                args.run.manifest = Some(slot);
            }
            let mut run_args = args.into_run_args();
            // The mode settled above, not a re-derivation: one value reaches
            // both the transport decision and the signed plan.
            run_args.network_mode = network_mode;
            run_args.warm_pool_size = warm_pool_size;
            run_args.stdin = invoke::read_auto_stdin()?;
            let source = local_deployment
                .as_ref()
                .map(super::local_deployment_image_source)
                .transpose()?;
            crate::commands::vm::exec::run_secure_started(
                cli,
                run_args,
                cfg,
                source,
                startup_started,
            )
        }
        MachineRunMode::Persistent => {
            if !args.run.redact.is_empty() {
                anyhow::bail!(
                    "--redact applies to a foreground run; a persistent machine (-d, --ttl, \
                     --port, --healthcheck, --up-json) does not take it"
                );
            }
            if !args.run.outputs.is_empty() {
                anyhow::bail!(
                    "--output is collected when a foreground run exits; a persistent machine \
                     (-d, --ttl, --port, --healthcheck, --up-json) has no exit to collect at"
                );
            }
            run_persistent(
                cli,
                args,
                cfg,
                resolved_flake_slot.as_deref(),
                review_source,
            )
        }
        MachineRunMode::InteractiveTransient => {
            use std::io::IsTerminal as _;
            require_tty(std::io::stdin().is_terminal())?;
            if let Some(slot) = resolved_flake_slot {
                args.run.manifest = Some(slot);
            }
            let mut run_args = args.into_run_args();
            // The mode settled above, not a re-derivation: one value reaches
            // both the transport decision and the signed plan.
            run_args.network_mode = network_mode;
            run_args.pty = true;
            run_args.warm_pool_size = warm_pool_size;
            run_args.stdin = invoke::read_auto_stdin()?;
            let source = local_deployment
                .as_ref()
                .map(super::local_deployment_image_source)
                .transpose()?;
            crate::commands::vm::exec::run_secure_started(
                cli,
                run_args,
                cfg,
                source,
                startup_started,
            )
        }
    }
}

pub(in crate::commands) fn boot_persistent_by_name(
    cli: &Cli,
    cfg: &MvmConfig,
    name: String,
    flake: Option<String>,
    kernel_pin: Option<String>,
    hypervisor: Option<String>,
) -> Result<()> {
    run_dispatch(
        cli,
        MachineRunArgs {
            name: Some(name),
            kernel_pin,
            // Booting by name carries no caller stdin, so it requests no input
            // grant and the plan stays ungranted.
            stdin: None,
            detach: true,
            run: RunArgs {
                flake,
                hypervisor,
                ..Default::default()
            },
            ..Default::default()
        },
        cfg,
    )
}

#[cfg(test)]
mod entrypoint_stdin_tests {
    use super::*;

    fn application_args() -> MachineRunArgs {
        MachineRunArgs {
            run: RunArgs {
                resolved_application: Some(
                    mvm_core::registry_pack::application_bundle::ResolvedApplication {
                        reference: "agent/claude@2.0.0".parse().unwrap(),
                        descriptor_sha256: "a".repeat(64),
                        bundle_sha256: "b".repeat(64),
                    },
                ),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn installed_application_defaults_to_entrypoint_with_one_shot_joke_stdin() {
        let mut args = application_args();
        select_application_action(&mut args).unwrap();
        assert!(args.entrypoint);
        assert!(args.run.argv.is_empty());
        let stdin = resolve_entrypoint_stdin_with(args.stdin.as_deref(), || {
            Ok(b"tell me a joke\n".to_vec())
        })
        .unwrap();
        assert!(
            matches!(stdin, invoke::EntrypointStdin::OneShot(bytes) if bytes == b"tell me a joke\n")
        );
    }

    #[test]
    fn explicit_commands_and_ordinary_sources_keep_their_route() {
        let mut args = application_args();
        args.run.argv = vec!["echo".into(), "hello".into()];
        select_application_action(&mut args).unwrap();
        assert!(!args.entrypoint);
        assert_eq!(args.run.argv, ["echo", "hello"]);
        let mut ordinary = MachineRunArgs::default();
        select_application_action(&mut ordinary).unwrap();
        assert!(!ordinary.entrypoint);
    }

    #[test]
    fn application_action_refuses_conflicts_without_dropping_commands() {
        let mut args = application_args();
        args.tty = true;
        assert!(select_application_action(&mut args).is_err());
        args.tty = false;
        args.entrypoint = true;
        args.run.argv = vec!["echo".into()];
        assert!(select_application_action(&mut args).is_err());
        assert_eq!(args.run.argv, ["echo"]);
    }

    #[test]
    fn a_pack_image_refuses_the_separate_entrypoint_boot_path() {
        let pin = mvm_core::registry_pack::PackPin::new(
            "runtime/python@1.1.0".parse().expect("reference"),
            mvm_core::packs::Sha256Hex::from_bytes(b"signed manifest"),
        )
        .expect("pin");
        let mut args = MachineRunArgs {
            run: RunArgs {
                registry_pack_image: Some(pin),
                ..RunArgs::default()
            },
            ..MachineRunArgs::default()
        };
        check_pack_entrypoint(&args).expect("ordinary pack run supported");
        args.entrypoint = true;
        let error = check_pack_entrypoint(&args).expect_err("unbound path refused");
        assert!(
            error.to_string().contains("without --entrypoint"),
            "{error}"
        );
    }

    #[test]
    fn a_persistent_entrypoint_preserves_the_requested_machine_name() {
        let args = MachineRunArgs {
            name: Some("named-agent".to_string()),
            detach: true,
            entrypoint: true,
            ..MachineRunArgs::default()
        };

        assert_eq!(
            resolve_entrypoint_machine_name(&args).expect("valid machine name"),
            Some("named-agent".to_string())
        );
    }

    #[test]
    fn entrypoint_denial_notices_do_not_interrupt_machine_readable_output() {
        assert!(show_entrypoint_denials(&MachineRunArgs::default()));
        let json = MachineRunArgs {
            run: RunArgs {
                json: true,
                ..RunArgs::default()
            },
            ..MachineRunArgs::default()
        };
        assert!(!show_entrypoint_denials(&json));
    }

    /// Name the variant the flag resolved to. A payload and a stream are
    /// different contracts with the guest, and only one of them puts the input
    /// grant on the signed plan — so "it parsed" is not the property.
    fn described(resolved: &invoke::EntrypointStdin) -> String {
        match resolved {
            invoke::EntrypointStdin::Streaming => "streaming".to_string(),
            invoke::EntrypointStdin::OneShot(bytes) => {
                format!("one-shot {:?}", String::from_utf8_lossy(bytes))
            }
        }
    }

    fn nothing_piped() -> Result<Vec<u8>> {
        Ok(Vec::new())
    }

    /// `expect_err` needs `Debug` on the success type, and the success type
    /// here carries the caller's own stdin — which has no business in a panic
    /// message. Name the variant instead.
    fn refusal(resolved: Result<invoke::EntrypointStdin>, why: &str) -> anyhow::Error {
        match resolved {
            Err(error) => error,
            Ok(resolved) => panic!("{why}, got {}", described(&resolved)),
        }
    }

    #[test]
    fn a_dash_asks_for_a_live_stream_rather_than_a_payload() {
        // Resolving this to a payload would disable the feature outright: no
        // grant requested, nothing streamed, and a green suite — the caller's
        // only symptom is a workload that never sees what they typed.
        let resolved =
            resolve_entrypoint_stdin_with(Some("-"), nothing_piped).expect("`-` needs no fd");
        assert!(
            matches!(resolved, invoke::EntrypointStdin::Streaming),
            "`--stdin -` must stream, got {}",
            described(&resolved)
        );
    }

    #[test]
    fn a_path_is_read_once_and_sent_as_a_payload() {
        // A file has an end the host already knows, so there is nothing to
        // stream and nothing to ask a grant for.
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("payload.json");
        std::fs::write(&path, b"[[1], {}]").expect("write");
        let resolved = resolve_entrypoint_stdin_with(Some(&path.to_string_lossy()), nothing_piped)
            .expect("the file exists");
        match resolved {
            invoke::EntrypointStdin::OneShot(bytes) => assert_eq!(bytes, b"[[1], {}]"),
            other => panic!("a path must send a payload, got {}", described(&other)),
        }
    }

    #[test]
    fn an_absent_flag_keeps_the_piped_payload_it_always_had() {
        // Inferring a stream from a piped stdin would move every existing
        // piped call onto the granted path without anybody asking for it.
        let resolved = resolve_entrypoint_stdin_with(None, || Ok(b"piped in".to_vec()))
            .expect("the piped read succeeded");
        match resolved {
            invoke::EntrypointStdin::OneShot(bytes) => assert_eq!(bytes, b"piped in"),
            other => panic!("an absent flag must not stream, got {}", described(&other)),
        }
    }

    #[test]
    fn a_stdin_path_that_does_not_exist_fails_rather_than_sending_nothing() {
        // Silently sending an empty payload would call the entrypoint with the
        // wrong input and report success.
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("absent.json");
        let error = refusal(
            resolve_entrypoint_stdin_with(Some(&missing.to_string_lossy()), nothing_piped),
            "a missing payload file must not resolve",
        );
        assert!(
            format!("{error:#}").contains("absent.json"),
            "the refusal must name the file it could not read: {error:#}"
        );
    }

    #[test]
    fn a_failed_piped_read_fails_the_call() {
        let error = refusal(
            resolve_entrypoint_stdin_with(None, || {
                Err(anyhow::anyhow!("stdin payload exceeds the limit"))
            }),
            "an unreadable stdin must not resolve to an empty payload",
        );
        assert!(
            format!("{error:#}").contains("exceeds the limit"),
            "{error:#}"
        );
    }
}

#[cfg(test)]
mod command_denial_tests {
    use super::*;

    #[test]
    fn command_and_attached_runs_watch_before_boot() {
        let command = MachineRunArgs {
            run: RunArgs {
                argv: vec!["curl".to_string(), "example.com".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(should_watch_denials(&command));
        assert!(should_watch_denials(&MachineRunArgs::default()));
    }

    #[test]
    fn a_detached_command_is_started_not_followed() {
        let mut args = MachineRunArgs {
            run: RunArgs {
                argv: vec!["sleep".to_string(), "300".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(command_is_followed(&args));
        assert!(should_watch_denials(&args));
        args.detach = true;
        assert!(!command_is_followed(&args));
        assert!(!should_watch_denials(&args));
        assert_eq!(post_start_action(&args), PostStart::PrintId);
    }

    #[test]
    fn detached_runs_do_not_watch_and_json_commands_watch_quietly() {
        let detached = MachineRunArgs {
            detach: true,
            ..Default::default()
        };
        assert!(!should_watch_denials(&detached));
        let json_command = MachineRunArgs {
            run: RunArgs {
                argv: vec!["false".to_string()],
                json: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(should_watch_denials(&json_command));
        assert!(matches!(denial_live(&json_command), Live::Quiet));
    }

    /// A machine this invocation booted was admitted under the manifest this
    /// invocation named, so its refusals are reviewed against that file.
    #[test]
    fn a_booted_machine_is_reviewed_against_the_manifest_it_was_admitted_under() {
        let manifest = ReviewSource::Manifest("/project/mvm.toml".into());
        assert_eq!(persistent_review_source(manifest.clone(), true), manifest);
    }

    /// A machine that was already running was admitted by whichever
    /// invocation booted it; this one's manifest may not be that one.
    #[test]
    fn a_machine_already_running_is_reviewed_through_explain() {
        assert_eq!(
            persistent_review_source(ReviewSource::Manifest("/project/mvm.toml".into()), false),
            ReviewSource::admitted_elsewhere()
        );
    }
}

#[cfg(test)]
mod network_surface_tests {

    /// Build the fixture from the real IR types rather than hand-rolled
    /// JSON, so it cannot drift from the schema it is meant to exercise.
    fn write_ir(
        dir: &std::path::Path,
        network: Option<mvm_contract::ir::Network>,
    ) -> std::path::PathBuf {
        use mvm_contract::ir::*;
        let workload = Workload {
            schema_version: "0.1".into(),
            id: "l3-witness".into(),
            apps: vec![App {
                name: "probe".into(),
                source: Source::LocalPath {
                    path: ".".into(),
                    include: vec!["**".into()],
                    exclude: vec![],
                },
                image: Image::NixPackages {
                    packages: vec!["python312".into()],
                },
                entrypoints: vec![],
                env: Default::default(),
                mounts: vec![],
                network,
                resources: Resources {
                    cpu_cores: 1,
                    memory_mb: 256,
                    rootfs_size_mb: 512,
                },
                dependencies: None,
                threat_tier: Default::default(),
                addons: Default::default(),
                hooks: Default::default(),
                files: Default::default(),
                health_check: Default::default(),
            }],
            volumes: vec![],
            extensions: Default::default(),
        };
        let path = dir.join("workload.json");
        std::fs::write(&path, serde_json::to_vec(&workload).expect("serialize")).expect("write");
        path
    }

    fn net() -> mvm_contract::ir::Network {
        mvm_contract::ir::Network {
            mode: mvm_contract::ir::NetworkMode::Bridge,
            ports: vec![],
            preset: None,
            egress: None,
            peers: vec![],
            dns: None,
            ai: None,
        }
    }

    #[test]
    fn a_launch_with_no_workload_ir_keeps_the_socket_aware_default() {
        assert_eq!(
            super::super::preflight_network(),
            mvm_contract::plan::NetworkMode::HostVsockProxy
        );
    }

    #[test]
    fn a_stale_raw_declaration_is_refused_while_loading_the_ir() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ir = dir.path().join("workload.json");
        std::fs::write(
            &ir,
            br#"{"schema_version":"0.1","id":"legacy","apps":[{"name":"probe","source":{"kind":"local_path","path":"."},"image":{"kind":"nix_packages","packages":[]},"entrypoints":[],"resources":{"cpu_cores":1,"memory_mb":256,"rootfs_size_mb":512},"network":{"mode":"bridge","raw_ip_stack":true}}]}"#,
        )
        .expect("write stale IR");
        let err = mvm_client::admission::secrets::load_workload_ir(Some(&ir))
            .expect_err("the retired field must fail at the IR boundary");
        let message = format!("{err:#}");
        assert!(
            message.contains("raw_ip_stack has been retired"),
            "{message}"
        );
    }

    #[test]
    fn a_workload_that_declares_nothing_does_not_get_the_tunnel() {
        let dir = tempfile::tempdir().expect("temp dir");
        for network in [Some(net()), None] {
            let described = format!("{network:?}");
            let ir = write_ir(dir.path(), network);
            let loaded = mvm_client::admission::secrets::load_workload_ir(Some(&ir))
                .expect("IR loads")
                .expect("workload present");
            assert_eq!(loaded.apps.len(), 1, "{described}");
        }
    }

    #[test]
    fn unreadable_workload_ir_fails_closed_rather_than_defaulting() {
        // Guessing here would admit for one transport and boot on another.
        let dir = tempfile::tempdir().expect("temp dir");
        let bad = dir.path().join("workload.json");
        std::fs::write(&bad, b"{ not json").expect("write");
        assert!(mvm_client::admission::secrets::load_workload_ir(Some(&bad)).is_err());
    }
}
