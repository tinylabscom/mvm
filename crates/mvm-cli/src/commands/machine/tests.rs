use super::lifecycle::finish_machine_exec;
use super::receipt::MachineStartInitPolicy;
use super::remove::{
    remove_machine_runtime_state, remove_machine_spec, resolve_remove_targets,
    rm_all_undefined_refusal, rm_running_refusal, undefined_live_vms,
};
use super::runtime::{
    PostStart, effective_hypervisor, needs_built_pack_preflight, post_start_action,
    preflight_registry_pack_image, resolve_persistent_spec, transient_volume_warning,
};
use super::*;
use crate::commands::{Cli, Commands};
use clap::{CommandFactory, Parser};
use mvm_contract::timestamp::UtcTimestamp;
use mvm_core::atomic_io::atomic_write;
use mvm_core::util::test_env::TestEnv;
/// dragging the whole top-level CLI in for unit-level assertions.
#[derive(Parser, Debug)]
struct TestCli {
    #[command(subcommand)]
    action: MachineAction,
}

struct IsolatedMachineState {
    _env: TestEnv,
    _tmp: tempfile::TempDir,
}

impl IsolatedMachineState {
    fn new() -> Self {
        let mut env = TestEnv::new();
        let tmp = tempfile::tempdir().expect("tempdir");
        env.set("MVM_HOME", tmp.path());
        Self {
            _env: env,
            _tmp: tmp,
        }
    }
}

fn parse(argv: &[&str]) -> Result<MachineAction, clap::Error> {
    let mut full = vec!["machine"];
    full.extend_from_slice(argv);
    TestCli::try_parse_from(full).map(|cli| cli.action)
}

fn parse_owned(argv: &[String]) -> Result<MachineAction, clap::Error> {
    let full = std::iter::once("machine".to_string())
        .chain(argv.iter().cloned())
        .collect::<Vec<_>>();
    TestCli::try_parse_from(full).map(|cli| cli.action)
}

fn parse_run(argv: &[&str]) -> Result<MachineRunArgs, clap::Error> {
    parse(argv).map(|action| match action {
        MachineAction::Run(r) => r,
        other => panic!("expected run action, got {other:?}"),
    })
}

fn parse_owned_run(argv: &[String]) -> Result<MachineRunArgs, clap::Error> {
    parse_owned(argv).map(|action| match action {
        MachineAction::Run(r) => r,
        other => panic!("expected run action, got {other:?}"),
    })
}

#[test]
fn exec_refuses_a_torn_journal_before_command_or_shell_dispatch() {
    let _state = IsolatedMachineState::new();
    let dir = config::machine_state_dir("torn-exec");
    std::fs::create_dir_all(&dir).expect("machine directory");
    let path = dir.join("input-journal.jsonl");
    let torn = b"{\"event\":\"started\"";
    std::fs::write(&path, torn).expect("torn journal");
    let cli = Cli::try_parse_from(["mvmctl", "machine", "exec", "torn-exec"]).expect("CLI");

    for argv in [
        vec!["exec", "torn-exec"],
        vec!["exec", "torn-exec", "--", "echo", "hello"],
    ] {
        let args = Args {
            action: parse(&argv).expect("machine exec"),
        };
        let error = run(&cli, args, &MvmConfig::default()).expect_err("torn journal");
        assert!(format!("{error:#}").contains("unterminated"), "{error:#}");
        assert_eq!(std::fs::read(&path).expect("unchanged"), torn);
        assert!(!dir.join("input-artifacts").exists());
    }
}

#[test]
fn nonzero_machine_exec_finishes_its_journal_before_returning_the_guest_status() {
    let _state = IsolatedMachineState::new();
    let dir = config::machine_state_dir("nonzero-exec");
    let _lock = input_journal::lock(&dir).expect("journal lock");
    let first = input_journal::begin_exec(&dir, &["false".into()]).expect("begin first exec");

    assert_eq!(
        finish_machine_exec(&dir, first, Ok(7)).expect("finish nonzero exec"),
        7
    );
    assert_eq!(input_journal::cursor(&dir).expect("finished cursor"), 1);
    assert!(!input_journal::read(&dir).expect("journal")[0].succeeded);

    let second = input_journal::begin_exec(&dir, &["echo".into()]).expect("begin next exec");
    assert_eq!(
        finish_machine_exec(&dir, second, Ok(0)).expect("finish next exec"),
        0
    );
    assert_eq!(input_journal::cursor(&dir).expect("next cursor"), 2);

    let third = input_journal::begin_exec(&dir, &["missing".into()]).expect("begin third exec");
    let error = finish_machine_exec(&dir, third, Err(anyhow::anyhow!("transport failed")))
        .expect_err("transport error is still returned");
    assert_eq!(error.to_string(), "transport failed");
    assert_eq!(input_journal::cursor(&dir).expect("failed cursor"), 3);
    assert!(!input_journal::read(&dir).expect("journal")[2].succeeded);
}

#[test]
fn named_transient_with_registered_volume_explains_the_mount_is_not_attached() {
    let warning = transient_volume_warning("dirvol-test", 1);

    assert!(warning.contains("machine \"dirvol-test\" has 1 registered volume mount(s)"));
    assert!(warning.contains("a transient run does not attach"));
    assert!(warning.contains("mvmctl machine start"));
    assert!(warning.contains("Use `--mount` to attach one here"));
}

#[test]
fn apply_is_accepted_on_a_run_attached_to_a_named_machine() {
    let args = parse_run(&[
        "run",
        "--entrypoint",
        "--attach",
        "--name",
        "coding-agent",
        "--apply",
    ])
    .expect("--apply parses on an attached run");
    assert!(args.apply);
    assert!(args.attach);
    assert!(
        !parse_run(&["run", "--entrypoint", "--attach", "--name", "coding-agent"])
            .expect("parses")
            .apply,
        "nothing is applied unless asked"
    );
}

#[test]
fn apply_needs_a_run_on_a_named_machine() {
    // A fresh boot has no workspace to apply: its image is discarded at exit.
    let error = parse_run(&["run", "--entrypoint", "--manifest", "slot", "--apply"])
        .expect_err("--apply without --attach is refused");
    assert_eq!(
        error.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );
}

#[test]
fn apply_and_json_are_mutually_exclusive() {
    // Machine-readable output never applies: it gets the command to run
    // instead, so the two flags cannot both be meant.
    let error = parse_run(&[
        "run",
        "--entrypoint",
        "--attach",
        "--name",
        "coding-agent",
        "--apply",
        "--json",
    ])
    .expect_err("--apply with --json is refused");
    assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
}

fn parse_fork(argv: &[&str]) -> Result<MachineForkArgs, clap::Error> {
    parse(argv).map(|action| match action {
        MachineAction::Fork(f) => f,
        other => panic!("expected fork action, got {other:?}"),
    })
}

fn parse_restore(argv: &[&str]) -> Result<MachineRestoreArgs, clap::Error> {
    parse(argv).map(|action| match action {
        MachineAction::Restore(r) => r,
        other => panic!("expected restore action, got {other:?}"),
    })
}

const SDK_RUN_EGRESS_BACKEND: &str = "libkrun";
const SDK_RUN_EGRESS_ENFORCEMENT: &str = "libkrun:l4-host-port";

fn sdk_machine_fixture(name: &str) -> Vec<String> {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/machine-fixtures")
            .join(format!("{name}.argv")),
    )
    .expect("read machine argv fixture")
    .lines()
    .map(std::string::ToString::to_string)
    .collect()
}

/// The `machine` subcommand token a parsed action was built from — used to
/// assert a shared SDK fixture parses to the verb its first line names.
fn machine_subcommand(action: &MachineAction) -> &'static str {
    match action {
        MachineAction::Run(_) => "run",
        MachineAction::Build(_) => "build",
        MachineAction::Create(_) => "create",
        MachineAction::Start(_) => "start",
        MachineAction::Restart(_) => "restart",
        MachineAction::Stop(_) => "stop",
        MachineAction::Quarantine(_) => "quarantine",
        MachineAction::Replace(_) => "replace",
        MachineAction::Mailbox(_) => "mailbox",
        MachineAction::Reconfigure(_) => "reconfigure",
        MachineAction::Rm(_) => "rm",
        MachineAction::Ls(_) => "ls",
        MachineAction::Inspect(_) => "inspect",
        MachineAction::Shell(_) => "shell",
        MachineAction::Exec(_) => "exec",
        MachineAction::SetTimeout(_) => "set-timeout",
        MachineAction::Logs(_) => "logs",
        MachineAction::Console(_) => "console",
        MachineAction::Detach(_) => "detach",
        MachineAction::CheckArtifact(_) => "check-artifact",
        MachineAction::Timeline(_) => "timeline",
        MachineAction::Revert(_) => "revert",
        MachineAction::Rewind(_) => "rewind",
        MachineAction::Advance(_) => "advance",
        MachineAction::WarmRestore(_) => "warm-restore",
        MachineAction::Fork(_) => "fork",
        MachineAction::Restore(_) => "restore",
        MachineAction::Vm(_) => "vm",
    }
}

/// Every `tests/machine-fixtures/*.argv` must be argv the CLI parser accepts
/// and must map to the verb its first line names, so the corpus documents
/// real `mvmctl machine` invocations (e.g. `stop` takes a positional name,
/// never `--name`).
#[test]
fn fork_parses_with_as() {
    let args = parse_fork(&["fork", "parent", "--as", "child"]).unwrap();
    assert_eq!(args.parent, "parent");
    assert_eq!(args.child_name, Some("child".to_string()));
    assert!(args.branch.is_none());
}

#[test]
fn fork_parses_with_branch() {
    let args = parse_fork(&["fork", "parent", "--branch", "feature-x"]).unwrap();
    assert_eq!(args.parent, "parent");
    assert!(args.child_name.is_none());
    assert_eq!(args.branch, Some("feature-x".to_string()));
}

#[test]
fn fork_rejects_as_and_branch_together() {
    assert!(parse_fork(&["fork", "parent", "--as", "child", "--branch", "feature-x"]).is_err());
}

#[test]
fn fork_allows_no_name() {
    let args = parse_fork(&["fork", "parent"]).unwrap();
    assert_eq!(args.parent, "parent");
    assert!(args.child_name.is_none());
    assert!(args.branch.is_none());
}

#[test]
fn restore_auto_names_when_as_and_branch_are_omitted() {
    let args = parse_restore(&["restore", "ckpt-abc"]).unwrap();
    assert_eq!(args.checkpoint, "ckpt-abc");
    assert!(args.child_name.is_none());
    assert!(args.branch.is_none());
}

#[test]
fn restore_parses_with_as() {
    let args = parse_restore(&["restore", "ckpt-abc", "--as", "child"]).unwrap();
    assert_eq!(args.checkpoint, "ckpt-abc");
    assert_eq!(args.child_name, Some("child".to_string()));
    assert!(args.branch.is_none());
}

#[test]
fn restore_parses_with_branch() {
    let args = parse_restore(&["restore", "ckpt-abc", "--branch", "feature-x"]).unwrap();
    assert_eq!(args.checkpoint, "ckpt-abc");
    assert!(args.child_name.is_none());
    assert_eq!(args.branch, Some("feature-x".to_string()));
}

#[test]
fn every_shared_machine_fixture_parses_to_its_verb() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/machine-fixtures");
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).expect("read machine-fixtures dir") {
        let path = entry.expect("dir entry").path();
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if file_name.starts_with('.') {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("argv") {
            continue;
        }
        let argv: Vec<String> = std::fs::read_to_string(&path)
            .expect("read fixture")
            .lines()
            .map(std::string::ToString::to_string)
            .collect();
        let action = parse_owned(&argv).unwrap_or_else(|e| {
            panic!(
                "fixture {} must parse as a machine subcommand: {e}",
                path.display()
            )
        });
        let expected = argv.first().expect("non-empty fixture");
        assert_eq!(
            machine_subcommand(&action),
            expected,
            "fixture {} parsed to the wrong subcommand",
            path.display()
        );
        seen += 1;
    }
    assert!(
        seen >= 14,
        "expected the full machine fixture set, found {seen}"
    );
}

fn assert_sdk_run_admission_inputs(summary: super::super::vm::exec::RunSecuritySummary) {
    assert!(summary.dry_run);
    assert!(!summary.will_execute);
    assert_eq!(summary.image_kind, "oci");
    assert_eq!(summary.cpus, 4);
    assert_eq!(summary.memory, "1G");
    assert_eq!(summary.memory_mib, 1024);
    assert_eq!(summary.profile, "dev");
    assert!(summary.receipt_requested);
    assert_eq!(
        summary.preflight_network_posture,
        "allow-list:api.example.com:443"
    );
    assert_eq!(
        summary.receipt_network_posture,
        summary.preflight_network_posture
    );
    assert_eq!(
        summary.receipt_egress_enforcement,
        SDK_RUN_EGRESS_ENFORCEMENT
    );
    assert_eq!(summary.preflight_command, summary.receipt_command);
    assert!(summary.preflight_command.contains("argv_len=3"));
    assert!(!summary.preflight_command.contains("echo ok"));
    assert_eq!(
        sdk_fixture_env_keys(&summary.preflight_env_keys),
        ["MODE", "TOKEN"]
    );
    assert_eq!(
        sdk_fixture_env_keys(&summary.receipt_env_keys),
        ["MODE", "TOKEN"]
    );
    assert_eq!(summary.preflight_mounts, summary.receipt_mounts);
    assert_eq!(summary.preflight_mounts.len(), 1);
    let mount = &summary.preflight_mounts[0];
    assert_eq!(mount.guest_path, "/work");
    assert!(mount.read_only);
    assert!(!mount.host_path_sha256.contains("/tmp/mvm-sdk-src"));
    assert_eq!(summary.preflight_timeout_secs, 30);
    assert_eq!(summary.receipt_timeout_secs, 30);
}

fn sdk_fixture_env_keys(keys: &[String]) -> Vec<&str> {
    keys.iter()
        .map(String::as_str)
        .filter(|key| !is_oci_proxy_env_key(key))
        .collect()
}

fn is_oci_proxy_env_key(key: &str) -> bool {
    matches!(
        key,
        "ALL_PROXY"
            | "all_proxy"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "NO_PROXY"
            | "http_proxy"
            | "https_proxy"
            | "no_proxy"
    )
}

fn assert_manifest_fixture_reaches_unknown_key_gate(mut sdk_args: Vec<String>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest = dir.path().join("mvm.toml");
    std::fs::write(
        &manifest,
        "image = \"alpine:latest\"\nnetwork_typo = true\n",
    )
    .expect("manifest");
    let manifest_slot = sdk_args
        .iter()
        .position(|arg| arg == "mvm.toml")
        .expect("fixture carries manifest path");
    sdk_args[manifest_slot] = manifest.display().to_string();

    let action = parse_owned(&sdk_args).expect("sdk args parse as CLI machine create");
    let MachineAction::Create(args) = action else {
        panic!("expected create action");
    };
    let err = args
        .into_spec()
        .map(|(spec, _)| spec)
        .expect_err("CLI manifest parser must reject unknown SDK-provided keys");
    let chain = err
        .chain()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        chain.contains("unknown field") || chain.contains("unknown key"),
        "unexpected error chain: {chain}"
    );
}

#[test]
fn run_parses_image_and_trailing_argv() {
    let args = parse_run(&["run", "--image", "alpine", "--", "echo", "hello"]).expect("parse");
    assert_eq!(args.run.image.as_deref(), Some("alpine"));
    assert_eq!(args.run.argv, vec!["echo", "hello"]);
}

#[test]
fn run_rejects_an_unknown_flag_before_the_argv_separator() {
    // Swallowing it into argv ships the typo to the guest shell, which answers
    // with something like `exec: illegal option --` instead of naming the flag.
    let err = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--nonexistent",
        "8080:80",
        "--",
        "uname",
        "-a",
    ])
    .expect_err("unknown flag must not be swallowed into argv");
    assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
}

#[test]
fn exec_rejects_an_unknown_flag_before_the_argv_separator() {
    let err = parse(&["exec", "web", "--nonexistent", "--", "uname", "-a"])
        .expect_err("unknown flag must not be swallowed into argv");
    assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
}

#[test]
fn run_keeps_hyphenated_argv_after_the_separator() {
    let args = parse_run(&["run", "--image", "alpine", "--", "uname", "-a", "--all"])
        .expect("hyphenated argv after `--` stays argv");
    assert_eq!(args.run.argv, vec!["uname", "-a", "--all"]);
}

#[test]
fn run_parses_hypervisor_flag_and_forwards_to_run_args() {
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--hypervisor",
        "libkrun",
        "--",
        "echo",
        "hello",
    ])
    .expect("parse");
    assert_eq!(args.run.hypervisor.as_deref(), Some("libkrun"));

    let run = args.into_run_args();
    assert_eq!(run.hypervisor.as_deref(), Some("libkrun"));
}

#[test]
fn run_without_hypervisor_flag_forwards_none() {
    let args = parse_run(&["run", "--image", "alpine", "--", "echo", "hello"]).expect("parse");
    assert!(args.run.hypervisor.is_none());

    let run = args.into_run_args();
    assert!(run.hypervisor.is_none());
}

#[test]
fn run_parses_runtime_pack_flag_and_forwards_to_run_args() {
    let args = parse_run(&["run", "--runtime-pack", "--", "true"]).expect("parse");
    assert!(args.run.runtime_pack);

    let run = args.into_run_args();
    assert!(run.runtime_pack);
    assert!(run.image.is_none());
    assert!(run.manifest.is_none());
}

#[test]
fn run_runtime_pack_conflicts_with_image_manifest_and_flake() {
    let err = parse_run(&["run", "--runtime-pack", "--image", "alpine", "--", "true"])
        .expect_err("--runtime-pack conflicts with --image");
    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);

    let err = parse_run(&["run", "--runtime-pack", "--manifest", "base", "--", "true"])
        .expect_err("--runtime-pack conflicts with --manifest");
    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);

    let err = parse_run(&["run", "--runtime-pack", "--flake", ".", "--", "true"])
        .expect_err("--runtime-pack conflicts with --flake");
    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn run_parses_deployment_source_and_conflicts_with_other_sources() {
    let args = parse_run(&["run", "--deployment", "/tmp/deployment", "--", "true"])
        .expect("deployment source parses");
    assert_eq!(args.run.deployment, Some(PathBuf::from("/tmp/deployment")));

    let err = parse_run(&[
        "run",
        "--deployment",
        "/tmp/deployment",
        "--image",
        "alpine",
        "--",
        "true",
    ])
    .expect_err("deployment and image must be mutually exclusive");
    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn run_parses_and_forwards_net_flags() {
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--net",
        "--allow-host",
        "a.com",
        "--allow-host",
        "b.com:8443",
        "--",
        "true",
    ])
    .expect("parse");
    assert!(args.run.net);
    assert_eq!(args.run.allow_host, vec!["a.com", "b.com:8443"]);
    // The flags ride through into the canonical run args unchanged.
    let run = args.into_run_args();
    assert!(run.net);
    assert_eq!(run.allow_host, vec!["a.com", "b.com:8443"]);
}

#[test]
fn run_net_flags_default_off() {
    let args = parse_run(&["run", "--image", "alpine", "--", "true"]).expect("parse");
    assert!(!args.run.net);
    assert!(args.run.allow_host.is_empty());
}

#[test]
fn run_parses_agent_preset_and_ai_token_budget() {
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--network-preset",
        "agent",
        "--ai-token-budget",
        "12000",
        "--",
        "true",
    ])
    .expect("agent policy flags parse");
    assert_eq!(
        args.run.network_preset,
        Some(mvm_core::network_policy::NetworkPreset::Agent)
    );
    assert_eq!(args.run.ai_token_budget, Some(12_000));
}

#[test]
fn run_rejects_conflicting_or_unsafe_network_presets_and_zero_budget() {
    for argv in [
        vec![
            "run",
            "--image",
            "alpine",
            "--network-preset",
            "agent",
            "--allow-host",
            "example.com",
        ],
        vec![
            "run",
            "--image",
            "alpine",
            "--network-preset",
            "unrestricted",
        ],
        vec!["run", "--image", "alpine", "--ai-token-budget", "0"],
    ] {
        assert!(parse_run(&argv).is_err(), "must reject {argv:?}");
    }
}

#[test]
fn fresh_boot_without_image_is_rejected_at_dispatch() {
    // `--image` is no longer clap-required (a persistent run can reconnect
    // by name), so a fresh transient boot with no image parses and is
    // refused at mode resolution with a clear message.
    let args = parse_run(&["run", "--", "echo", "hi"]).expect("parse");
    let err = args
        .resolve_mode(false)
        .expect_err("fresh boot needs an image");
    assert!(err.to_string().contains("image"), "unexpected error: {err}");
}

#[test]
fn the_run_alias_boots_the_default_image_when_no_source_is_named() {
    // `mvmctl run -- <cmd>` dispatches through `machine run` but has always
    // booted the default image when given no source; the documented-surface
    // e2e and the CLI reference both rely on it.
    let mut args = parse_run(&["run", "--no-detect", "--", "/bin/true"]).expect("parse");
    args.default_image_when_sourceless = true;
    assert_eq!(
        args.resolve_mode(false)
            .expect("the run alias boots the default image"),
        MachineRunMode::Transient
    );

    // It waives only the source: a command is still required.
    let mut args = parse_run(&["run", "--no-detect"]).expect("parse");
    args.default_image_when_sourceless = true;
    let err = args
        .resolve_mode(false)
        .expect_err("a sourceless run still needs a command");
    assert!(
        err.to_string().contains("command"),
        "unexpected error: {err}"
    );
}

#[test]
fn transient_run_without_argv_is_rejected_at_dispatch() {
    // Argv is no longer clap-required (persistent/interactive modes boot
    // without a command), so a bare transient run parses and is refused at
    // mode resolution with a clear message — not a hang, not a silent exit.
    let args = parse_run(&["run", "--image", "alpine"]).expect("parse");
    let err = args
        .resolve_mode(false)
        .expect_err("transient run needs a command");
    assert!(
        err.to_string().contains("command"),
        "unexpected error: {err}"
    );
}

#[test]
fn a_production_oci_image_without_argv_runs_its_baked_entrypoint() {
    let args = parse_run(&[
        "run",
        "--image",
        "registry.example/worker@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "--prod",
    ])
    .expect("parse a digest-pinned production image run");

    assert_eq!(
        args.resolve_mode(false)
            .expect("a production OCI image supplies its own entrypoint"),
        MachineRunMode::Transient
    );
}

#[test]
fn a_flake_run_without_argv_is_accepted() {
    // A flake bakes `entrypoint.command` into the image via mkGuest, so an
    // empty argv is not a missing argument — it is the image supplying one.
    // `examples/exit_code` exists to run its own entrypoint and hand back that
    // code, and the README teaches `machine run --flake examples/<name>` with
    // nothing after it.
    let args = parse_run(&["run", "--flake", "examples/exit_code"]).expect("parse");
    args.resolve_mode(false)
        .expect("a flake carries its own entrypoint");
}

#[test]
fn a_flake_already_built_into_a_slot_still_supplies_its_entrypoint() {
    // The runtime path takes `run.flake` and leaves a manifest slot behind
    // before resolving the mode, so by then `run.flake` is None even though the
    // image does carry an entrypoint. Reading the field alone refused exactly
    // the launches that should have been allowed.
    let mut args = parse_run(&["run", "--flake", "examples/exit_code"]).expect("parse");
    args.run.flake = None;
    args.run.manifest = Some("deadbeef".to_string());
    args.resolve_mode(true)
        .expect("a slot built from a flake carries its own entrypoint");

    // And the same shape without that fact is still refused.
    args.resolve_mode(false)
        .expect_err("a bare manifest run still needs a command");
}

#[test]
fn run_defaults_match_the_lower_level_runner() {
    let args = parse_run(&["run", "--image", "alpine", "--", "true"]).expect("parse");
    assert_eq!(args.run.cpus, crate::commands::shared::default_vcpus());
    assert_eq!(args.run.memory, "512M");
    assert_eq!(
        args.run.profile,
        RunProfile::Dev,
        "`machine run` and `mvmctl run` share one default"
    );
    assert!(!args.run.json);
    assert!(!args.run.dry_run);
    assert!(args.run.mounts.is_empty());
    assert!(args.run.env.is_empty());
    assert!(args.name.is_none());
    assert!(!args.detach);
    assert!(!args.tty);
    assert!(!args.interactive);
}

#[test]
fn run_accepts_passthrough_flags() {
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--cpus",
        "4",
        "--memory",
        "1G",
        "--profile",
        "dev",
        "--volume",
        "/host:/work:rw",
        "-e",
        "FOO=bar",
        "--timeout",
        "30",
        "--json",
        "--dry-run",
        "--",
        "uname",
        "-a",
    ])
    .expect("parse");
    assert_eq!(args.run.cpus, 4);
    assert_eq!(args.run.memory, "1G");
    assert_eq!(args.run.profile, RunProfile::Dev);
    assert_eq!(args.run.mounts, vec!["/host:/work:rw"]);
    assert_eq!(args.run.env, vec!["FOO=bar"]);
    assert_eq!(args.run.timeout, Some(30));
    assert!(args.run.json);
    assert!(args.run.dry_run);
    assert_eq!(args.run.argv, vec!["uname", "-a"]);
}

#[test]
fn volume_flag_carries_live_mount_and_d_is_detach() {
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--volume",
        "/host:/work:rw",
        "--",
        "true",
    ])
    .expect("parse");
    assert_eq!(args.run.mounts, vec!["/host:/work:rw"]);
    let forwarded = args.clone().into_run_args_for_test();
    assert_eq!(forwarded.mounts, vec!["/host:/work:rw"]);
    // `-d` now means --detach, so it must NOT consume the following value as
    // a dir share.
    let detached = parse_run(&["run", "--image", "alpine", "-d"]).expect("parse");
    assert!(detached.detach);
    assert!(detached.run.mounts.is_empty());
}

#[test]
fn run_port_is_repeatable_and_implies_persistence() {
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--port",
        "8080:3000",
        "-p",
        "9090",
    ])
    .expect("parse port forwards");

    assert_eq!(args.port, vec!["8080:3000", "9090"]);
    assert!(args.persistent(), "a forward needs a live machine owner");
    assert_eq!(
        args.resolve_mode(false).expect("port forward resolves"),
        MachineRunMode::Persistent
    );
    assert_eq!(post_start_action(&args), PostStart::Attach);
}

#[test]
fn run_port_rejects_invalid_mappings_and_supports_detached_ownership() {
    let invalid = parse_run(&["run", "--image", "alpine", "--port", "abc:3000"])
        .expect_err("invalid ports must fail during CLI parsing");
    assert_eq!(invalid.kind(), clap::error::ErrorKind::ValueValidation);

    let detached = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--port",
        "8080:3000",
        "--detach",
    ])
    .expect("declared ingress belongs to the persistent machine, not the foreground CLI");
    assert_eq!(detached.port, vec!["8080:3000"]);
    assert!(detached.detach);
    assert_eq!(
        detached
            .resolve_mode(false)
            .expect("detached ingress resolves"),
        MachineRunMode::Persistent
    );
    assert_eq!(post_start_action(&detached), PostStart::PrintId);

    let with_command = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--port",
        "8080:3000",
        "--",
        "python",
        "-m",
        "http.server",
    ])
    .expect("the trailing command is syntactically valid");
    assert_eq!(
        with_command
            .resolve_mode(false)
            .expect("declared FlowMux ingress and a foreground service share one owner"),
        MachineRunMode::Persistent
    );
}

#[test]
fn detach_short_and_long_imply_persistence() {
    for argv in [
        &["run", "--image", "alpine", "-d"][..],
        &["run", "--image", "alpine", "--detach"][..],
    ] {
        let args = parse_run(argv).expect("parse");
        assert!(args.detach, "argv {argv:?}");
        assert!(args.persistent(), "argv {argv:?}");
        assert!(!args.interactive());
    }
}

#[test]
fn persistent_run_refuses_environment_that_its_spec_cannot_carry() {
    for argv in [
        &["run", "--image", "alpine", "-d", "--env", "K=V"][..],
        &["run", "--image", "alpine", "--up-json", "--env", "K=V"][..],
        &["run", "--image", "alpine", "--ttl", "30", "--env", "K=V"][..],
        &[
            "run",
            "--image",
            "alpine",
            "--healthcheck",
            "true",
            "--env",
            "K=V",
        ][..],
        &[
            "run", "--image", "alpine", "--port", "8080:80", "--env", "K=V",
        ][..],
    ] {
        let args = parse_run(argv).expect("persistent run parses");
        let err = args
            .refuse_unsupported_persistent_env()
            .expect_err("persistent environment must be refused");
        assert!(
            err.to_string().contains("declare environment in the image"),
            "argv {argv:?}: {err}"
        );
    }

    let transient = parse_run(&["run", "--image", "alpine", "--env", "K=V", "--", "true"])
        .expect("transient run parses");
    transient
        .refuse_unsupported_persistent_env()
        .expect("transient environment remains supported");
}

#[test]
fn persistent_run_refuses_prod_that_its_spec_cannot_preserve() {
    for argv in [
        &["run", "--image", "alpine", "--prod", "--detach"][..],
        &["run", "--image", "alpine", "--prod", "--up-json"][..],
        &["run", "--image", "alpine", "--prod", "--ttl", "30"][..],
        &[
            "run",
            "--image",
            "alpine",
            "--prod",
            "--healthcheck",
            "true",
        ][..],
        &["run", "--image", "alpine", "--prod", "--port", "8080:80"][..],
    ] {
        let args = parse_run(argv).expect("persistent production run parses");
        let err = args
            .refuse_unsupported_prod()
            .expect_err("persistent production run must be refused");
        assert!(
            err.to_string()
                .contains("supported only for transient runs"),
            "argv {argv:?}: {err}"
        );
    }
}

#[test]
fn non_image_run_refuses_prod_before_source_work() {
    for argv in [
        &["run", "--runtime-pack", "--prod", "--", "/bin/true"][..],
        &[
            "run",
            "--deployment",
            "missing-deployment",
            "--prod",
            "--",
            "/bin/true",
        ][..],
        &[
            "run",
            "--flake",
            "missing-flake",
            "--prod",
            "--",
            "/bin/true",
        ][..],
        &[
            "run",
            "--manifest",
            "missing-manifest",
            "--prod",
            "--",
            "/bin/true",
        ][..],
    ] {
        let args = parse_run(argv).expect("non-image production run parses");
        let err = args
            .refuse_unsupported_prod()
            .expect_err("non-image production run must be refused");
        assert!(
            err.to_string()
                .contains("only with `--image`, `--runtime`, or a signed bundle artifact"),
            "argv {argv:?}: {err}"
        );
    }

    // A signed bundle artifact is the one source the gate admits without
    // `--image`/`--runtime`: its signature is verified when the manifest
    // settles, and a host-local build is refused under --prod at that step.
    let args = parse_run(&[
        "run",
        "--manifest",
        "./app.mvmpkg",
        "--prod",
        "--",
        "/bin/true",
    ])
    .expect("bundle production run parses");
    args.refuse_unsupported_prod()
        .expect("a signed bundle artifact may carry production policy");
}

#[test]
fn transient_image_and_runtime_allow_prod_preflight() {
    for argv in [
        &[
            "run",
            "--image",
            "alpine@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "--prod",
            "--",
            "/bin/true",
        ][..],
        &["run", "--runtime", "python", "--prod", "--", "/bin/true"][..],
    ] {
        let args = parse_run(argv).expect("supported production run parses");
        args.refuse_unsupported_prod()
            .expect("transient image-backed production run remains supported");
        assert!(
            args.into_run_args().prod,
            "argv {argv:?}: production policy must reach the admitted run"
        );
    }
}

#[test]
fn name_is_identity_not_persistence() {
    let args =
        parse_run(&["run", "--image", "alpine", "--name", "web", "--", "true"]).expect("parse");
    assert_eq!(args.name.as_deref(), Some("web"));
    assert!(!args.persistent());
    assert!(!args.detach);
    assert!(!args.interactive());
}

#[test]
fn tty_long_short_alias_and_it_bundle_request_interactivity() {
    for argv in [
        &["run", "--image", "alpine", "--tty"][..],
        &["run", "--image", "alpine", "-t"][..],
        &["run", "--image", "alpine", "-i"][..],
        &["run", "--image", "alpine", "-it"][..],
    ] {
        let args = parse_run(argv).expect("parse");
        assert!(args.interactive(), "argv {argv:?}");
        // Interactivity alone never implies persistence.
        assert!(!args.persistent(), "argv {argv:?}");
    }
}

#[test]
fn resolve_mode_covers_the_behavior_matrix() {
    let cases: &[(&[&str], MachineRunMode)] = &[
        (
            &["run", "--image", "X", "--", "cmd"],
            MachineRunMode::Transient,
        ),
        (
            &["run", "-it", "--image", "X", "--", "/bin/sh"],
            MachineRunMode::InteractiveTransient,
        ),
        (
            &["run", "--name", "web", "--image", "X", "--", "cmd"],
            MachineRunMode::Transient,
        ),
        (&["run", "-d", "--image", "X"], MachineRunMode::Persistent),
        (
            &["run", "-d", "--name", "web", "--image", "X"],
            MachineRunMode::Persistent,
        ),
        // `--up-json` implies Persistent (SDK boot-and-return path).
        (
            &["run", "--up-json", "--manifest", "tmpl"],
            MachineRunMode::Persistent,
        ),
        (
            &[
                "run", "-it", "--name", "web", "--image", "X", "--", "/bin/sh",
            ],
            MachineRunMode::InteractiveTransient,
        ),
    ];
    for (argv, expected) in cases {
        let args = parse_run(argv).expect("parse");
        let mode = args.resolve_mode(false).expect("resolve");
        assert_eq!(mode, *expected, "argv {argv:?}");
    }
}

#[test]
fn resolve_mode_wasm_allows_empty_argv() {
    // The wasm backend runs the module itself; no guest-agent command is
    // required, so a transient run with an empty argv is valid.
    let args = parse_run(&[
        "run",
        "--hypervisor",
        "wasm",
        "--manifest",
        "fixture/mvm.toml",
    ])
    .expect("parse");
    assert_eq!(
        args.resolve_mode(false).expect("resolve"),
        MachineRunMode::Transient
    );
}

#[test]
fn resolve_mode_accepts_materialized_flake_slot_after_build() {
    let mut args = parse_run(&["run", "--flake", ".", "--", "cmd"]).expect("parse");
    let flake = args.run.flake.take().expect("flake source present");
    assert_eq!(flake, ".");
    args.run.manifest = Some("materialized-slot".to_string());

    let mode = args
        .resolve_mode(false)
        .expect("materialized flake is a source");

    assert_eq!(mode, MachineRunMode::Transient);
}

#[test]
fn interactive_run_requires_foreground_argv() {
    let args = parse_run(&["run", "-t", "--image", "X"]).expect("parse");
    let err = args
        .resolve_mode(false)
        .expect_err("interactive run needs argv");
    assert!(err.to_string().contains("command after `--`"));
}

#[test]
fn warm_pool_size_is_claim_eligible_only_for_throwaway_runs() {
    // Unnamed transient + interactive-transient are cattle → eligible:
    // an explicit override is honoured verbatim (the residency-policy default
    // for `None` is env-dependent, so the override path is the deterministic
    // assertion).
    assert_eq!(MachineRunMode::Transient.warm_pool_size(Some(3), false), 3);
    assert_eq!(
        MachineRunMode::InteractiveTransient.warm_pool_size(Some(2), false),
        2
    );
    // A user-named foreground run has an observable identity, so it never
    // reuses pool cattle.
    assert_eq!(MachineRunMode::Transient.warm_pool_size(Some(3), true), 0);
    assert_eq!(
        MachineRunMode::InteractiveTransient.warm_pool_size(Some(2), true),
        0
    );
    // A persistent machine is long-lived, never pooled — size 0 regardless
    // of any override.
    assert_eq!(MachineRunMode::Persistent.warm_pool_size(Some(5), false), 0);
    assert_eq!(MachineRunMode::Persistent.warm_pool_size(None, true), 0);
}

#[test]
fn auto_generated_machine_name_is_a_valid_vm_name() {
    let name = auto_machine_name();
    mvm_core::naming::validate_vm_name(&name)
        .unwrap_or_else(|e| panic!("auto name {name:?} invalid: {e}"));
}

#[test]
fn detach_resolves_to_an_auto_name_and_named_uses_the_given_name() {
    let named = parse_run(&["run", "--image", "x", "--name", "web"]).expect("parse");
    assert_eq!(resolve_machine_run_name(&named).expect("name"), "web");

    let detached = parse_run(&["run", "--image", "x", "-d"]).expect("parse");
    let auto = resolve_machine_run_name(&detached).expect("name");
    mvm_core::naming::validate_vm_name(&auto).expect("auto name valid");
    assert_ne!(auto, "web");
}

pub(super) fn spec_fixture(name: &str) -> MachineSpec {
    MachineSpec {
        schema_version: MACHINE_SPEC_SCHEMA_VERSION,
        name: name.to_string(),
        image: Some("alpine:latest".to_string()),
        manifest: None,
        policy_generation: None,
        deployment: None,
        resolved_digest: None,
        prepared_image: None,
        runtime_pack: false,
        registry_pack_image: None,
        net: false,
        allow_host: vec![],
        peer: Vec::new(),
        routes: Vec::new(),
        ai: None,
        ports: vec![],
        cpus: 2,
        memory: "512M".to_string(),
        mem_initial: None,
        profile: "standard".to_string(),
        volumes: vec![],
        declared_volumes: Vec::new(),
        init: vec![],
        agent_verb: vec![],
        caller_commitment: None,
        workload_dir: None,
        created_at: None,
        last_started_at: None,
        health_check: None,
        grants: None,
        gpu: false,
        gpu_device: None,
    }
}

#[test]
fn run_spec_maps_run_args_into_a_machine_spec() {
    let _state = IsolatedMachineState::new();
    let args = parse_run(&[
        "run",
        "--image",
        "alpine:3.20",
        "--name",
        "web",
        "--cpus",
        "4",
        "--memory",
        "1G",
        "--profile",
        "dev",
        "--net",
        "--allow-host",
        "api.example.com:443",
        "--caller-commitment",
        "abababababababababababababababababababababababababababababababab",
    ])
    .expect("parse");
    let spec = machine_run_spec(&args, "web".to_string(), None).expect("spec");
    assert_eq!(spec.name, "web");
    assert_eq!(spec.image.as_deref(), Some("alpine:3.20"));
    assert_eq!(spec.cpus, 4);
    assert_eq!(spec.memory, "1G");
    assert_eq!(spec.profile, "dev");
    assert!(spec.net);
    assert_eq!(spec.allow_host, vec!["api.example.com:443"]);
    // Disk volumes / init are not part of the `run` surface.
    assert!(spec.volumes.is_empty());
    assert!(spec.init.is_empty());
    // No --agent-verb: spec stores an empty list (computed default applies at start).
    assert!(spec.agent_verb.is_empty());
    assert_eq!(
        spec.caller_commitment.as_ref().map(ToString::to_string),
        Some("ab".repeat(32))
    );
    assert!(spec.workload_dir.is_none());
}

#[test]
fn run_spec_refuses_tool_rules() {
    for text in [
        "[tools]\nallow = [\"git\"]\n[tools.detail.git]\nargv = [\"git status*\"]\n",
        "[tools]\nallow = [\"git\"]\n[tools.detail.git]\nroutes = [\"example.com:443\"]\n",
    ] {
        assert!(
            toml::from_str::<mvm_client::policy_profiles::PolicyBody>(text).is_err(),
            "{text}"
        );
    }
}

#[test]
fn run_spec_persists_endpoint_routes_and_their_concrete_hosts() {
    let _state = IsolatedMachineState::new();
    let args = parse_run(&[
        "run",
        "--image",
        "alpine:3.20",
        "--name",
        "routed",
        "--allow-endpoint",
        "GET https://api.github.com/repos/**",
    ])
    .expect("parse");
    let spec = machine_run_spec(&args, "routed".to_string(), None).expect("spec");
    assert_eq!(spec.allow_host, vec!["api.github.com:443"]);
    assert_eq!(spec.routes.len(), 1);
    assert_eq!(spec.routes[0].host, "api.github.com");
    assert_eq!(spec.routes[0].rules[0].method.as_deref(), Some("GET"));
    assert_eq!(
        super::spec_ops::endpoint_routes_line(&spec.routes).as_deref(),
        Some("endpoint-api.github.com-443=api.github.com:443 (1 rule)")
    );

    let json = serde_json::to_string(&spec).expect("serialize");
    let restored: MachineSpec = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(restored.routes, spec.routes);
}

#[test]
fn run_gpu_device_pin_enables_gpu_and_persists_the_ordinal() {
    let _state = IsolatedMachineState::new();
    let args = parse_run(&[
        "run",
        "--image",
        "alpine:3.20",
        "--name",
        "gpu-worker",
        "--gpu-device",
        "1",
    ])
    .expect("parse GPU ordinal");

    let spec = machine_run_spec(&args, "gpu-worker".to_string(), None).expect("spec");
    assert!(spec.gpu);
    assert_eq!(spec.gpu_device, Some(1));
}

#[test]
fn run_spec_persists_agent_rules_and_ai_budget() {
    let _state = IsolatedMachineState::new();
    let args = parse_run(&[
        "run",
        "--image",
        "alpine:3.20",
        "--name",
        "agent-box",
        "--network-preset",
        "agent",
        "--ai-token-budget",
        "12000",
        "--",
        "true",
    ])
    .expect("parse");
    let spec = machine_run_spec(&args, "agent-box".to_string(), None).expect("spec");
    assert!(!spec.net);
    assert_eq!(
        spec.allow_host,
        mvm_core::network_policy::NetworkPreset::Agent
            .rules()
            .into_iter()
            .map(|rule| rule.to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        spec.ai
            .as_ref()
            .and_then(|ai| ai.budget.as_ref())
            .and_then(|budget| budget.max_total_tokens),
        Some(12_000)
    );
}

#[test]
fn run_spec_retains_the_folded_signed_request_ceiling() {
    use mvm_contract::policy::network_policy::{AiBudgetModel, AiRequestBudget};

    let _state = IsolatedMachineState::new();
    let mut args = parse_run(&[
        "run",
        "--manifest",
        "a".repeat(64).as_str(),
        "--name",
        "signed-agent",
        "--allow-host",
        "api.anthropic.com:443",
        "--ai-token-budget",
        "12000",
    ])
    .expect("parse");
    let ceiling = AiRequestBudget {
        max_requests: 1,
        max_spend_microusd: 500_000,
        model: AiBudgetModel::ClaudeHaiku45,
    };
    let mut folded =
        super::super::shared::resolve_ai_policy(args.run.ai_token_budget).expect("token budget");
    folded.request_budget = Some(ceiling);
    args.run.applied_ai_policy = Some(folded.clone());

    let spec = machine_run_spec(&args, "signed-agent".to_string(), None).expect("spec");
    assert_eq!(spec.ai, Some(folded));
    assert_eq!(spec.ai.unwrap().request_budget, Some(ceiling));
}

#[test]
fn deployment_source_is_verified_and_persisted_as_canonical_directory() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("deployment dir");
    let rootfs = dir.path().join("rootfs.ext4");
    std::fs::write(&rootfs, b"rootfs bytes").expect("rootfs");
    let boot_artifact = mvm_sdk::deploy::digest_boot_artifact(&rootfs).expect("digest");
    let record = mvm_sdk::deploy::DeployRecord {
        schema_version: mvm_sdk::deploy::DEPLOY_RECORD_SCHEMA_VERSION,
        workload_id: "demo".to_string(),
        ir_hash: "ir".to_string(),
        image: mvm_sdk::deploy::ArtifactDigests {
            blake3: "0".repeat(64),
            sha256: "0".repeat(64),
            size_bytes: 0,
        },
        boot_artifact,
        environment: None,
        dependency_volume: None,
    };
    mvm_sdk::deploy::write_deploy_record(&record, &dir.path().join("deploy.json")).expect("record");

    let args = parse_run(&[
        "run",
        "--deployment",
        dir.path().to_str().expect("utf8 path"),
        "--name",
        "web",
        "-d",
    ])
    .expect("parse");
    let spec = machine_run_spec(&args, "web".to_string(), None).expect("spec");
    assert_eq!(
        spec.deployment.as_deref(),
        Some(
            dir.path()
                .canonicalize()
                .expect("canonical")
                .to_str()
                .expect("utf8")
        )
    );
    assert!(spec.image.is_none());
    assert!(spec.manifest.is_none());
    assert!(spec.workload_dir.is_none());

    std::fs::write(&rootfs, b"tampered").expect("tamper");
    let err = resolve_local_deployment(dir.path()).expect_err("tampered rootfs refused");
    assert!(
        err.to_string()
            .contains("verifying deployment boot artifact")
    );
}

#[test]
fn manifest_backed_persistent_runs_persist_the_local_workload_directory() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("project dir");
    std::fs::write(dir.path().join("mvm.toml"), "image = \"alpine:3.20\"\n").expect("manifest");
    let args = parse_run(&[
        "run",
        "--manifest",
        dir.path().join("mvm.toml").to_str().expect("utf8"),
        "--name",
        "web",
        "-d",
        "--",
        "true",
    ])
    .expect("parse");
    let spec = machine_run_spec(&args, "web".to_string(), None).expect("spec");
    assert_eq!(
        spec.workload_dir.as_deref(),
        Some(
            dir.path()
                .canonicalize()
                .expect("canonical")
                .to_str()
                .expect("utf8")
        )
    );
}

#[test]
fn flake_backed_persistent_runs_persist_the_local_workload_directory_after_slot_resolution() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("flake dir");
    std::fs::write(dir.path().join("flake.nix"), "{ }").expect("flake");
    let args = parse_run(&[
        "run",
        "--flake",
        dir.path().to_str().expect("utf8"),
        "--name",
        "web",
        "-d",
        "--",
        "true",
    ])
    .expect("parse");
    let spec = machine_run_spec(&args, "web".to_string(), Some("materialized-slot")).expect("spec");
    assert_eq!(spec.manifest.as_deref(), Some("materialized-slot"));
    assert_eq!(
        spec.workload_dir.as_deref(),
        Some(
            dir.path()
                .canonicalize()
                .expect("canonical")
                .to_str()
                .expect("utf8")
        )
    );
}

#[test]
fn agent_verb_flag_persisted_in_spec_and_survives_roundtrip() {
    let _state = IsolatedMachineState::new();
    let args = parse_run(&[
        "run",
        "--image",
        "alpine:3.20",
        "--name",
        "web",
        "--agent-verb",
        "run-entrypoint",
        "--agent-verb",
        "resolve-secret",
    ])
    .expect("parse");
    let spec = machine_run_spec(&args, "web".to_string(), None).expect("spec");
    assert_eq!(
        spec.agent_verb,
        vec!["run-entrypoint".to_string(), "resolve-secret".to_string()]
    );
    // Round-trip: save → load preserves the verb list.
    save_machine_spec(&spec, false).expect("save");
    let loaded = load_machine_spec("web").expect("load");
    assert_eq!(loaded.agent_verb, spec.agent_verb);
    // When the field is absent from the JSON (old spec), deserializes as empty.
    let path = config::machine_spec_path("other");
    atomic_write(
        &path,
        br#"{
              "schema_version": 1,
              "name": "other",
              "image": "alpine:latest",
              "net": false,
              "allow_host": [],
              "cpus": 2,
              "memory": "512M",
              "profile": "standard"
            }"#,
    )
    .expect("write");
    let old = load_machine_spec("other").expect("load old spec without agent_verb");
    assert!(
        old.agent_verb.is_empty(),
        "missing field must default to empty"
    );
}

#[test]
fn run_volume_is_threaded_into_managed_spec_with_absolute_host() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tmpdir");
    let host = dir.path().join("state.img").to_string_lossy().into_owned();
    let args = parse_run(&[
        "run",
        "--image",
        "x",
        "--name",
        "web",
        "--volume",
        &format!("{host}:/data:1G:ro"),
    ])
    .expect("parse");
    let spec = machine_run_spec(&args, "web".to_string(), None).expect("spec");
    assert_eq!(spec.volumes.len(), 1);
    let stored = &spec.volumes[0];
    // Host pinned to an absolute (canonicalized) path so a reconnect from a
    // different cwd still resolves; the guest+mode tail is preserved verbatim.
    let host_part = stored.split(':').next().unwrap();
    assert!(
        std::path::Path::new(host_part).is_absolute(),
        "host not absolute: {stored}"
    );
    assert!(stored.ends_with(":/data:1G:ro"), "stored: {stored}");
}

/// A persistent machine has no live host-directory share, so `machine run -d`
/// refuses a directory volume at spec time under every profile, read-only and
/// writable alike, rather than saving a spec that is guaranteed to fail at
/// boot. `dev` and `permissive` used to accept a writable one here.
#[test]
fn run_directory_volume_is_refused_under_every_profile() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tmpdir");
    let host = dir.path().to_string_lossy().into_owned();
    for profile in [None, Some("standard"), Some("dev"), Some("permissive")] {
        for mode in ["", ":ro", ":rw"] {
            let volume = format!("{host}:/work{mode}");
            let message = machine_run_spec_with_volume(profile, &volume)
                .expect_err("a persistent machine takes no host directory")
                .to_string();
            assert!(
                message.contains("cannot attach a live host directory"),
                "{profile:?} {volume}: {message}"
            );
        }
    }
}

/// A persistent `machine run` spec for `--volume <volume>` under `profile`.
/// `None` leaves the flag off, selecting the default CLI profile.
fn machine_run_spec_with_volume(profile: Option<&str>, volume: &str) -> Result<MachineSpec> {
    let mut argv = vec!["run", "--image", "x", "--name", "web"];
    if let Some(profile) = profile {
        argv.extend(["--profile", profile]);
    }
    argv.extend(["--volume", volume]);
    let args = parse_run(&argv).expect("parse");
    machine_run_spec(&args, "web".to_string(), None)
}

/// Persisting data must not require unsealing the guest. A writable disk
/// image is the guest's own ext4 file, so the default profile accepts it, as
/// does an explicit `standard`.
#[test]
fn run_rw_disk_image_is_accepted_without_the_dev_profile() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tmpdir");
    let image = dir.path().join("state.img");
    let volume = format!("{}:/data:20G:rw", image.display());
    for profile in [None, Some("standard"), Some("dev"), Some("permissive")] {
        let spec = machine_run_spec_with_volume(profile, &volume)
            .unwrap_or_else(|e| panic!("{profile:?} must accept a writable disk image: {e:#}"));
        assert_eq!(spec.volumes.len(), 1);
        assert!(
            spec.volumes[0].ends_with(":/data:20G:rw"),
            "{profile:?} stored: {}",
            spec.volumes[0]
        );
    }
}

/// The refusal names the directory as the problem and both ways to get the
/// data in: a disk image, or a snapshot registered with `machine volume mount`.
#[test]
fn run_directory_refusal_points_at_a_disk_image_and_a_snapshot() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tmpdir");
    let volume = format!("{}:/work:rw", dir.path().display());
    let message = machine_run_spec_with_volume(Some("dev"), &volume)
        .expect_err("dev must refuse a directory on a persistent machine")
        .to_string();
    assert!(message.contains("live host directory"), "{message}");
    assert!(message.contains("HOST.img:/GUEST:SIZE[:rw]"), "{message}");
    assert!(
        message.contains(&format!(
            "mvmctl machine volume mount <machine> --volume <name> --host {} --guest /work",
            dir.path().display()
        )),
        "{message}"
    );
}

/// Restrictive accepts no volume at all: not a read-only one, and not a
/// writable disk image either.
#[test]
fn run_restrictive_refuses_every_volume() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tmpdir");
    let image = dir.path().join("state.img");
    for volume in [
        format!("{}:/work:ro", dir.path().display()),
        format!("{}:/data:1G:ro", image.display()),
        format!("{}:/data:1G:rw", image.display()),
    ] {
        let message = machine_run_spec_with_volume(Some("restrictive"), &volume)
            .expect_err("restrictive must refuse every volume")
            .to_string();
        assert!(message.contains("does not allow volumes"), "{message}");
    }
}

/// The profile decides whether a disk may be writable; the guest mount
/// allow-list decides where it may mount. Accepting writable disks under
/// `standard` must not let one land on a system path.
#[test]
fn run_rw_disk_image_on_a_system_path_is_refused_by_the_mount_allow_list() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tmpdir");
    let image = dir.path().join("bin.img");
    for profile in [Some("standard"), Some("dev")] {
        let volume = format!("{}:/usr/bin:1G:rw", image.display());
        let message = format!(
            "{:#}",
            machine_run_spec_with_volume(profile, &volume)
                .expect_err("a disk over /usr/bin must be refused")
        );
        assert!(
            !message.contains("--profile"),
            "{profile:?}: the refusal must come from the allow-list, not the profile: {message}"
        );
        assert!(
            message.contains("mount path \"/usr/bin\""),
            "{profile:?}: the guest mount policy must name the path: {message}"
        );
    }
}

/// `machine create` args sourcing everything from the manifest at `manifest`.
fn create_args_from_manifest(manifest: &Path, profile: Option<RunProfile>) -> MachineCreateArgs {
    MachineCreateArgs {
        name: Some("web".to_string()),
        manifest: Some(manifest.display().to_string()),
        image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        gpu: false,
        gpu_device: None,
        cpus: None,
        cpu_limit: None,
        timeout: None,
        grants_file: None,
        memory: None,
        mem_initial: None,
        profile,
        policy: Vec::new(),
        force: false,
        json: false,
    }
}

/// The host volumes and attachments in this test's `MVM_HOME`.
fn declared_volume_state(machine: &str) -> (Vec<mvm_client::volume::VolumeRecord>, Vec<String>) {
    use mvm_client::volume::VolumeService as _;
    let service = crate::commands::vm::volume::service();
    let attachments = service
        .list_attachments(machine)
        .expect("attachments")
        .into_iter()
        .map(|record| format!("{}:{}", record.volume, record.guest_path))
        .collect();
    (service.list_volumes().expect("volumes"), attachments)
}

fn declared_volume_manifest(dir: &Path) -> PathBuf {
    let manifest = dir.join("mvm.toml");
    std::fs::write(
        &manifest,
        "image = \"alpine:latest\"\nvolumes = [\"data:/data:3M\"]\n",
    )
    .expect("manifest");
    manifest
}

/// `machine create` creates and attaches what the manifest declares, and
/// `machine rm` detaches it but keeps the volume, so the same name created
/// again gets the same data back.
#[test]
fn create_attaches_declared_volumes_and_rm_keeps_them() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest = declared_volume_manifest(dir.path());

    create_machine(create_args_from_manifest(&manifest, None)).expect("create");
    assert_eq!(
        load_machine_spec("web").expect("spec").declared_volumes,
        ["web_data"]
    );
    let (volumes, attachments) = declared_volume_state("web");
    assert_eq!(attachments, ["web_data:/data"]);
    let created_at = volumes[0].created_at.clone();

    super::remove::remove_machine_spec("web", true).expect("rm");
    let (volumes, attachments) = declared_volume_state("web");
    assert!(attachments.is_empty(), "{attachments:?}");
    assert_eq!(volumes.len(), 1, "rm keeps the volume");

    create_machine(create_args_from_manifest(&manifest, None)).expect("create again");
    let (volumes, attachments) = declared_volume_state("web");
    assert_eq!(attachments, ["web_data:/data"]);
    assert_eq!(volumes.len(), 1);
    assert_eq!(volumes[0].created_at, created_at);
}

/// A generated name would strand the declared volumes under a name nobody
/// knows, so `machine create` asks for one instead of creating anything.
#[test]
fn create_without_a_name_refuses_declared_volumes() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut args = create_args_from_manifest(&declared_volume_manifest(dir.path()), None);
    args.name = None;

    let error = format!("{:#}", create_machine(args).expect_err("refused"));
    assert!(error.contains("declares volumes"), "{error}");
    assert!(error.contains("machine create <name>"), "{error}");
    let (volumes, _) = declared_volume_state("web");
    assert!(volumes.is_empty(), "nothing created: {volumes:?}");
}

/// A declared volume detached by hand refuses a plain `machine start`
/// instead of booting without it, and `machine start --manifest` reattaches
/// it so the next start leases it.
#[test]
fn a_hand_detached_declared_volume_refuses_start_until_manifest_reattaches() {
    use mvm_client::launch::machine_start::prepare_start_volumes;
    use mvm_client::volume::VolumeService as _;

    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest = declared_volume_manifest(dir.path());
    create_machine(create_args_from_manifest(&manifest, None)).expect("create");
    crate::commands::vm::volume::service()
        .detach("web", "/data")
        .expect("hand detach");

    let plain = start_args_with_create_flags("web", MachineStartCreateFlags::default());
    let (spec, action, declared) = super::lifecycle::resolve_start_spec(&plain).expect("plain");
    super::lifecycle::save_start_spec(&spec, &action, declared.as_deref()).expect("save");
    let host = super::lifecycle::CliStartHost::for_spec(&spec, false);
    let message = match prepare_start_volumes(&spec, &host) {
        Ok(_) => panic!("a detached declared volume must refuse the start"),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        message.contains("machine \"web\" declares volume \"web_data\" but it is not attached"),
        "{message}"
    );
    assert!(
        message.contains("mvmctl machine start web --manifest"),
        "{message}"
    );

    let with_manifest = start_args_with_create_flags(
        "web",
        MachineStartCreateFlags {
            manifest: Some(manifest.display().to_string()),
            ..MachineStartCreateFlags::default()
        },
    );
    let (spec, action, declared) =
        super::lifecycle::resolve_start_spec(&with_manifest).expect("manifest");
    super::lifecycle::save_start_spec(&spec, &action, declared.as_deref()).expect("reattach");
    assert_eq!(declared_volume_state("web").1, ["web_data:/data"]);
    let host = super::lifecycle::CliStartHost::for_spec(&spec, false);
    let prepared = prepare_start_volumes(&spec, &host).expect("reattached volume leases");
    assert_eq!(prepared.volumes.len(), 1);
}

/// A profile that grants no writable disk image refuses declared volumes,
/// and the refusal leaves neither a machine nor a volume behind.
#[test]
fn create_with_declared_volumes_under_restrictive_leaves_nothing() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest = declared_volume_manifest(dir.path());

    let message = format!(
        "{:#}",
        create_machine(create_args_from_manifest(
            &manifest,
            Some(RunProfile::Restrictive)
        ))
        .expect_err("restrictive refuses a writable volume")
    );
    assert!(message.contains("does not permit writable"), "{message}");
    assert!(load_machine_spec("web").is_err(), "no machine is left");
    let (volumes, attachments) = declared_volume_state("web");
    assert!(volumes.is_empty() && attachments.is_empty());
}

#[test]
fn create_persists_manifest_endpoint_routes() {
    let _state = IsolatedMachineState::new();
    let project = tempfile::tempdir().expect("project dir");
    let manifest = project.path().join("mvm.toml");
    std::fs::write(
        &manifest,
        r#"
image = "alpine:latest"

[[network.routes]]
id = "github"
host = "api.github.com"
intercept = true
rules = [{ method = "GET", path = "/repos/org/**", outcome = "allow" }]
"#,
    )
    .expect("manifest");

    let spec = create_args_from_manifest(&manifest, None)
        .into_spec()
        .map(|(spec, _)| spec)
        .expect("persistent route spec");
    assert_eq!(spec.allow_host, vec!["api.github.com:443"]);
    assert_eq!(spec.routes.len(), 1);
    assert_eq!(spec.routes[0].id, "github");
}

/// The boot-time check stays as defense in depth for a spec that reached
/// `machine start` without passing the spec-time gate, and it says exactly
/// what the gate says.
#[test]
fn persistent_directory_volume_refuses_with_the_snapshot_registration_path() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let volume = format!("{}:/work:ro", dir.path().display());
    let at_boot = build_machine_volume_cfg(std::slice::from_ref(&volume))
        .expect_err("a persistent machine cannot carry a live directory share")
        .to_string();
    assert!(
        at_boot.contains("cannot attach a live host directory"),
        "message: {at_boot}"
    );
    assert!(
        at_boot.contains("machine volume mount"),
        "message: {at_boot}"
    );
    let at_spec_time = enforce_volume_profile(RunProfile::Dev, &[volume])
        .expect_err("the spec-time gate refuses it too")
        .to_string();
    assert_eq!(at_boot, at_spec_time);
}

#[test]
fn persistent_spec_reconnects_without_image_and_errors_when_absent() {
    // No `--image`: reconnect to the existing spec verbatim.
    let reconnect = parse_run(&["run", "--name", "web"]).expect("parse");
    let existing = spec_fixture("web");
    let (spec, action) = resolve_persistent_spec(&reconnect, "web", Some(existing.clone()), None)
        .expect("reconnect");
    assert_eq!(action, SpecReconcile::Reuse);
    assert_eq!(spec, existing);

    // No `--image` and no on-disk spec: a clear "does not exist" error.
    let err = resolve_persistent_spec(&reconnect, "web", None, None)
        .expect_err("reconnect to a missing machine errors");
    assert!(err.to_string().contains("does not exist"), "msg: {err}");
}

#[test]
fn persistent_machine_run_persists_a_preselected_pack_pin_as_its_only_source() {
    let _state = IsolatedMachineState::new();
    let mut args = parse_run(&["run", "--name", "python", "--detach"]).expect("parse");
    args.run.registry_pack_image = Some(
        mvm_core::registry_pack::PackPin::new(
            "runtime/python@1.1.0".parse().expect("reference"),
            mvm_core::packs::Sha256Hex::from_bytes(b"signed manifest"),
        )
        .expect("pack pin"),
    );

    let (spec, _) =
        resolve_persistent_spec(&args, "python", None, None).expect("create pack-backed machine");

    assert_eq!(
        spec.registry_pack_image
            .as_ref()
            .map(|pin| pin.reference().to_string())
            .as_deref(),
        Some("runtime/python@1.1.0")
    );
    assert!(spec.image.is_none());
    assert!(spec.manifest.is_none());
    assert!(spec.deployment.is_none());
    assert!(!spec.runtime_pack);
}

#[test]
fn source_pack_preflight_does_not_treat_its_pin_as_a_built_image() {
    let _state = IsolatedMachineState::new();
    let mut spec = spec_fixture("source");
    spec.manifest = Some("verified-source-slot".into());
    spec.registry_pack_image = Some(
        mvm_core::registry_pack::PackPin::new(
            "runtime/python@1.1.0".parse().expect("reference"),
            mvm_core::packs::Sha256Hex::from_bytes(b"signed manifest"),
        )
        .expect("pack pin"),
    );

    preflight_registry_pack_image(&spec, Some("firecracker"))
        .expect("Source pack slot is handled by the Source validator");
}

#[test]
fn persistent_preflight_uses_the_backend_selected_for_the_actual_start() {
    let mut env = TestEnv::new();
    env.set("MVM_HYPERVISOR", "libkrun");
    assert_eq!(effective_hypervisor(None), "libkrun");
    assert_eq!(effective_hypervisor(Some("firecracker")), "firecracker");
}

#[test]
fn persistent_preflight_is_skipped_only_for_an_already_running_reuse() {
    assert!(!needs_built_pack_preflight(&SpecReconcile::Reuse, true));
    assert!(needs_built_pack_preflight(&SpecReconcile::Reuse, false));
    assert!(needs_built_pack_preflight(&SpecReconcile::Create, true));
    assert!(needs_built_pack_preflight(
        &SpecReconcile::Recreate {
            changed: "source".into(),
        },
        true
    ));
}

#[test]
fn fresh_transient_machine_run_accepts_a_preselected_pack_pin_as_its_source() {
    let _state = IsolatedMachineState::new();
    let mut args =
        parse_run(&["run", "--policy", "runtime/python@1.1.0", "--", "/bin/true"]).expect("parse");
    args.run.registry_pack_image = Some(
        mvm_core::registry_pack::PackPin::new(
            "runtime/python@1.1.0".parse().expect("reference"),
            mvm_core::packs::Sha256Hex::from_bytes(b"signed manifest"),
        )
        .expect("pack pin"),
    );

    assert_eq!(
        args.resolve_mode(false)
            .expect("built pack is a boot source"),
        MachineRunMode::Transient
    );
}

#[test]
fn interactive_requires_a_host_tty() {
    require_tty(true).expect("a host TTY is allowed");
    let err = require_tty(false).expect_err("no TTY must be refused, not left to hang");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("tty") || msg.contains("terminal") || msg.contains("interactive"),
        "msg: {msg}"
    );
}

#[test]
fn interactive_refuses_a_sealed_machine_via_the_claim15_gate() {
    let _guard = mvm_runtime::vm::runtime_meta::HOME_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut env = TestEnv::new();
    let tmp = tempfile::tempdir().expect("tempdir");
    env.set("HOME", tmp.path());
    env.set("MVM_HOME", tmp.path());
    let name = "sealed-machine";
    mvm_runtime::vm::runtime_meta::write(
        name,
        &mvm_runtime::vm::runtime_meta::VmRuntimeMeta {
            mode: mvm_runtime::vm::runtime_meta::StartModeKind::Detached,
            accessible: false,
            rootfs_path: None,
            runtime_overlay_version: None,
            runtime_launch_binding: None,
            observability_target: None,
            restored_device_anchors: None,
        },
    )
    .expect("write sealed runtime meta");
    // The interactive path reuses console's claim-15 gate before attaching.
    let err = super::super::vm::console::enforce_accessible_gate(name, false)
        .expect_err("a sealed machine must be refused");
    assert!(err.to_string().contains("sealed image"), "msg: {err}");
}

#[test]
fn resolve_machine_build_mode_is_fail_closed_and_reads_accessible() {
    let _guard = mvm_runtime::vm::runtime_meta::HOME_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut env = TestEnv::new();
    let tmp = tempfile::tempdir().expect("tempdir");
    env.set("HOME", tmp.path());
    env.set("MVM_HOME", tmp.path());

    // No manifest, no runtime meta → fail-closed to prod. This is the value
    // `Sandbox.connect(id)` inherits its dev-only exec guard from, so a machine
    // the CLI cannot positively classify must never resolve to dev.
    assert_eq!(
        super::runtime::resolve_machine_build_mode(None, "ghost"),
        "prod"
    );

    let write_meta = |name: &str, accessible: bool| {
        mvm_runtime::vm::runtime_meta::write(
            name,
            &mvm_runtime::vm::runtime_meta::VmRuntimeMeta {
                mode: mvm_runtime::vm::runtime_meta::StartModeKind::Detached,
                accessible,
                rootfs_path: None,
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                observability_target: None,
                restored_device_anchors: None,
            },
        )
        .expect("write runtime meta");
    };
    write_meta("dev-machine", true);
    write_meta("sealed-machine", false);
    assert_eq!(
        super::runtime::resolve_machine_build_mode(None, "dev-machine"),
        "dev"
    );
    assert_eq!(
        super::runtime::resolve_machine_build_mode(None, "sealed-machine"),
        "prod"
    );
}

#[test]
fn translation_is_an_image_backed_transient_run() {
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--json",
        "--dry-run",
        "--",
        "echo",
        "hi",
    ])
    .expect("parse");
    let run = args.into_run_args();
    // Image-backed: never a manifest, never a launch plan.
    assert_eq!(run.image.as_deref(), Some("alpine"));
    assert!(run.manifest.is_none());
    assert!(run.launch_plan.is_none());
    // No production policy was requested, so it stays off.
    assert!(!run.prod);
    // User-facing flags flow through untouched.
    assert!(run.json);
    assert!(run.dry_run);
    assert_eq!(run.argv, vec!["echo", "hi"]);
}

#[test]
fn agent_verb_forwarded_to_run_args_on_transient_path() {
    // `--agent-verb` on a transient run (no --name/-d) must flow into
    // RunArgs.agent_verb so the transient admit site uses it instead of
    // falling back to the computed default.
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--agent-verb",
        "run-entrypoint",
        "--agent-verb",
        "ping",
        "--",
        "true",
    ])
    .expect("parse");
    let run = args.into_run_args();
    assert_eq!(run.agent_verb, vec!["run-entrypoint", "ping"]);
}

#[test]
fn agent_verb_empty_on_transient_path_when_not_specified() {
    let args = parse_run(&["run", "--image", "alpine", "--", "true"]).expect("parse");
    let run = args.into_run_args();
    assert!(run.agent_verb.is_empty());
}

#[test]
fn fixture_machine_run_default_fixture_uses_cli_default_deny_preflight() {
    let sdk_args = sdk_machine_fixture("run-default");
    let run = parse_owned_run(&sdk_args)
        .expect("the fixture parses as CLI machine run")
        .into_run_args();
    let summary = super::super::vm::exec::test_run_security_summary(&run, None, "firecracker")
        .expect("CLI preflight accepts the fixture");

    assert!(summary.dry_run);
    assert!(!summary.will_execute);
    assert_eq!(summary.image_kind, "oci");
    assert_eq!(summary.preflight_network_posture, "deny-all");
    assert_eq!(summary.preflight_egress_enforcement, "flow-drop");
    assert_eq!(summary.receipt_network_posture, "deny-all");
    assert_eq!(summary.receipt_egress_enforcement, "flow-drop");
}

#[test]
fn fixture_machine_run_allow_host_fixture_matches_cli_receipt_posture() {
    let sdk_args = sdk_machine_fixture("run-allow-host-receipt");
    let run = parse_owned_run(&sdk_args)
        .expect("the fixture parses as CLI machine run")
        .into_run_args();
    let summary = super::super::vm::exec::test_run_security_summary(
        &run,
        Some(SDK_RUN_EGRESS_BACKEND),
        SDK_RUN_EGRESS_BACKEND,
    )
    .expect("CLI receipt input accepts the fixture");

    assert_eq!(
        summary.preflight_network_posture,
        "allow-list:api.example.com:443"
    );
    assert!(summary.receipt_requested);
    assert_eq!(
        summary.receipt_network_posture,
        summary.preflight_network_posture
    );
    assert_eq!(
        summary.receipt_egress_enforcement,
        SDK_RUN_EGRESS_ENFORCEMENT
    );
}

#[test]
fn fixture_machine_run_fixture_matches_cli_admission_and_receipt_inputs() {
    let sdk_args = sdk_machine_fixture("run-admission");
    let run = parse_owned_run(&sdk_args)
        .expect("the fixture parses as CLI machine run")
        .into_run_args();
    let summary = super::super::vm::exec::test_run_security_summary(
        &run,
        Some(SDK_RUN_EGRESS_BACKEND),
        SDK_RUN_EGRESS_BACKEND,
    )
    .expect("CLI receipt input accepts the fixture");

    assert_sdk_run_admission_inputs(summary);
}

#[test]
fn fixture_machine_create_manifest_fixture_reaches_cli_unknown_key_gate() {
    assert_manifest_fixture_reaches_unknown_key_gate(sdk_machine_fixture("create-manifest"));
}

#[test]
fn create_parses_persistent_spec_flags() {
    let action = parse(&[
        "create",
        "web",
        "--image",
        "ghcr.io/acme/web:latest",
        "--net",
        "--allow-host",
        "api.example.com:443",
        "--cpus",
        "4",
        "--memory",
        "1G",
        "--profile",
        "dev",
        "--json",
        "--force",
    ])
    .expect("parse");
    match action {
        MachineAction::Create(args) => {
            assert_eq!(args.name.as_deref(), Some("web"));
            assert_eq!(args.image.as_deref(), Some("ghcr.io/acme/web:latest"));
            assert!(args.net);
            assert_eq!(args.allow_host, vec!["api.example.com:443"]);
            assert_eq!(args.cpus, Some(4));
            assert_eq!(args.memory.as_deref(), Some("1G"));
            assert_eq!(args.profile, Some(RunProfile::Dev));
            assert!(args.json);
            assert!(args.force);
        }
        other => panic!("expected create action, got {other:?}"),
    }
}

#[test]
fn readme_persistent_machine_workflow_parses() {
    let create = parse(&[
        "create", "web", "--image", "nginx", "--cpus", "2", "--memory", "512M",
    ])
    .expect("README machine create command parses");
    let MachineAction::Create(create) = create else {
        panic!("expected create action");
    };
    assert_eq!(create.name.as_deref(), Some("web"));

    assert!(matches!(
        parse(&["start", "web"]).expect("README machine start command parses"),
        MachineAction::Start(_)
    ));
    assert!(matches!(
        parse(&["exec", "web", "--", "nginx", "-v"]).expect("README machine exec command parses"),
        MachineAction::Exec(_)
    ));
    assert!(matches!(
        parse(&["logs", "web"]).expect("README machine logs command parses"),
        MachineAction::Logs(_)
    ));
    assert!(matches!(
        parse(&["reconfigure", "web", "--memory", "1G"])
            .expect("README machine reconfigure command parses"),
        MachineAction::Reconfigure(_)
    ));
    assert!(matches!(
        parse(&["stop", "web"]).expect("README machine stop command parses"),
        MachineAction::Stop(_)
    ));
    assert!(matches!(
        parse(&["quarantine", "web", "--reason", "compromise"]).expect("machine quarantine parses"),
        MachineAction::Quarantine(_)
    ));
    assert!(matches!(
        parse(&["replace", "web"]).expect("machine replace parses"),
        MachineAction::Replace(_)
    ));
    assert!(matches!(
        parse(&["mailbox", "recv", "web"]).expect("machine mailbox recv parses"),
        MachineAction::Mailbox(MachineMailboxAction::Recv { name }) if name == "web"
    ));
    assert!(parse(&["mailbox", "recv"]).is_err());
    assert!(parse(&["mailbox", "send", "web"]).is_err());
    assert!(matches!(
        parse(&["rm", "web"]).expect("README machine rm command parses"),
        MachineAction::Rm(_)
    ));
    assert!(matches!(
        parse(&["ps"]).expect("README machine ps command parses"),
        MachineAction::Ls(_)
    ));
    assert!(matches!(
        parse(&["inspect", "web"]).expect("README machine inspect command parses"),
        MachineAction::Inspect(_)
    ));
}

#[test]
fn list_inspect_and_remove_parse() {
    match parse(&["ls", "--json"]).expect("parse ls compatibility alias") {
        MachineAction::Ls(args) => assert!(args.json),
        other => panic!("expected ls action, got {other:?}"),
    }
    // `ls` remains a visible compatibility alias for canonical `ps`.
    match parse(&["ps", "--json"]).expect("parse canonical ps") {
        MachineAction::Ls(args) => assert!(args.json),
        other => panic!("expected ls action from `ps`, got {other:?}"),
    }
    match parse(&[
        "start",
        "web",
        "--receipt",
        "/tmp/web.receipt.json",
        "--json",
        "--dry-run",
    ])
    .expect("parse")
    {
        MachineAction::Start(args) => {
            assert_eq!(args.names, vec!["web"]);
            assert_eq!(
                args.receipt.as_deref(),
                Some(Path::new("/tmp/web.receipt.json"))
            );
            assert!(args.json);
            assert!(args.dry_run);
        }
        other => panic!("expected start action, got {other:?}"),
    }
    match parse(&["inspect", "web", "--json"]).expect("parse") {
        MachineAction::Inspect(args) => {
            assert_eq!(args.name, "web");
            assert!(args.json);
        }
        other => panic!("expected inspect action, got {other:?}"),
    }
    match parse(&["rm", "web", "--yes", "--json"]).expect("parse") {
        MachineAction::Rm(args) => {
            assert_eq!(args.names, vec!["web"]);
            assert!(!args.all);
            assert!(args.yes);
            assert!(args.json);
        }
        other => panic!("expected rm action, got {other:?}"),
    }
}

#[test]
fn canonical_machine_lifecycle_and_compatibility_spellings_parse() {
    assert!(matches!(parse(&["ps"]).unwrap(), MachineAction::Ls(_)));
    assert!(matches!(parse(&["ls"]).unwrap(), MachineAction::Ls(_)));
    for verb in ["attach", "console"] {
        assert!(matches!(
            parse(&[verb, "web"]).unwrap(),
            MachineAction::Console(_)
        ));
    }
    assert!(matches!(
        parse(&["detach", "web"]).unwrap(),
        MachineAction::Detach(_)
    ));
    let MachineAction::Logs(logs) = parse(&["logs", "-f", "web"]).unwrap() else {
        panic!("expected logs action");
    };
    assert!(logs.follow);
    assert!(matches!(
        parse(&["stop", "web", "--yes"]).unwrap(),
        MachineAction::Stop(_)
    ));
    assert!(matches!(
        parse(&["inspect", "web"]).unwrap(),
        MachineAction::Inspect(_)
    ));
    let help = TestCli::command().render_help().to_string();
    assert!(help.contains("  ps "), "{help}");
    assert!(help.contains("  attach "), "{help}");
}

#[test]
fn rm_parses_multiple_names_and_all() {
    match parse(&["rm", "web", "db", "cache", "--yes"]).expect("parse") {
        MachineAction::Rm(args) => {
            assert_eq!(args.names, vec!["web", "db", "cache"]);
            assert!(!args.all);
            assert!(args.yes);
        }
        other => panic!("expected rm action, got {other:?}"),
    }
    match parse(&["rm", "--all", "--yes"]).expect("parse") {
        MachineAction::Rm(args) => {
            assert!(args.names.is_empty());
            assert!(args.all);
            assert!(args.yes);
            assert!(!args.force, "force defaults off");
        }
        other => panic!("expected rm action, got {other:?}"),
    }
    match parse(&["rm", "web", "--yes", "--force"]).expect("parse") {
        MachineAction::Rm(args) => {
            assert_eq!(args.names, vec!["web"]);
            assert!(args.force);
        }
        other => panic!("expected rm action, got {other:?}"),
    }
}

#[test]
fn rm_requires_a_target_and_rejects_names_with_all() {
    // Bare `rm` names no machine and doesn't pass --all.
    let err = parse(&["rm", "--yes"]).expect_err("a target is required");
    assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    // --all is mutually exclusive with explicit names.
    let err = parse(&["rm", "web", "--all", "--yes"]).expect_err("names conflict with --all");
    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn start_quiet_is_internal_only_and_defaults_off() {
    // `quiet` is an internal `MachineStartArgs` field, never a CLI flag —
    // the standalone `machine start` path keeps printing the boot banner.
    match parse(&["start", "web"]).expect("parse") {
        MachineAction::Start(args) => assert_eq!(args.names, vec!["web"]),
        other => panic!("expected start action, got {other:?}"),
    }
    assert!(
        parse(&["start", "web", "--quiet"]).is_err(),
        "--quiet must not be exposed as a CLI flag"
    );
}

#[test]
fn start_parses_multiple_names_and_refuses_single_machine_flags_in_batch() {
    match parse(&["start", "web", "db", "cache"]).expect("parse batch") {
        MachineAction::Start(cmd) => assert_eq!(cmd.names, vec!["web", "db", "cache"]),
        other => panic!("expected start action, got {other:?}"),
    }
    // `--receipt`/`--json`/`--dry-run` report on one machine; a batch is
    // refused before any boot is attempted.
    let MachineAction::Start(cmd) =
        parse(&["start", "web", "db", "--receipt", "/tmp/r.json"]).expect("parse")
    else {
        panic!("expected start action");
    };
    let err = run_start(cmd).expect_err("receipt + batch is refused");
    assert!(err.to_string().contains("single machine"), "msg: {err}");
}

#[test]
fn start_requires_at_least_one_name() {
    let err = parse(&["start"]).expect_err("a machine name is required");
    assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
}

#[test]
fn restart_parses_names_and_flags() {
    match parse(&["restart", "web", "db"]).expect("parse restart batch") {
        MachineAction::Restart(cmd) => assert_eq!(cmd.names, vec!["web", "db"]),
        other => panic!("expected restart action, got {other:?}"),
    }
    match parse(&["restart", "web", "--hypervisor", "mock"]).expect("parse restart") {
        MachineAction::Restart(cmd) => {
            assert_eq!(cmd.names, vec!["web"]);
            assert_eq!(cmd.hypervisor.as_deref(), Some("mock"));
            assert!(
                cmd.if_hvf_boot_nonce.is_none(),
                "operator restart remains unconditional"
            );
        }
        other => panic!("expected restart action, got {other:?}"),
    }
    let err = parse(&["restart"]).expect_err("a machine name is required");
    assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
}

#[test]
fn health_restart_preconditions_are_not_silently_ignored() {
    let nonce = "01".repeat(32);
    let MachineAction::Start(cmd) =
        parse(&["start", "web", "--if-hvf-boot-nonce", &nonce]).unwrap()
    else {
        panic!("start action");
    };
    assert!(
        run_start(cmd)
            .unwrap_err()
            .to_string()
            .contains("requires machine restart")
    );
    let MachineAction::Restart(cmd) =
        parse(&["restart", "web", "other", "--if-hvf-boot-nonce", &nonce]).unwrap()
    else {
        panic!("restart action");
    };
    assert!(
        run_restart(cmd)
            .unwrap_err()
            .to_string()
            .contains("exactly one")
    );
    let MachineAction::Restart(cmd) =
        parse(&["restart", "web", "--if-hvf-boot-nonce", "01"]).unwrap()
    else {
        panic!("restart action");
    };
    assert!(
        run_restart(cmd)
            .unwrap_err()
            .to_string()
            .contains("32-byte")
    );
}

#[test]
fn already_running_notice_wording() {
    assert_eq!(
        already_running_notice("web", false),
        "machine web is already running"
    );
    let json: serde_json::Value =
        serde_json::from_str(&already_running_notice("web", true)).expect("valid json");
    assert_eq!(json["machine"], "web");
    assert_eq!(json["already_running"], true);
}

#[test]
fn humanize_age_buckets() {
    let now = "2026-01-02T00:00:00Z".parse::<UtcTimestamp>().unwrap();
    let ago = |s: &str| humanize_age(Some(s), now);
    assert_eq!(ago("2026-01-01T23:59:30Z"), "just now");
    assert_eq!(ago("2026-01-01T23:30:00Z"), "30m");
    assert_eq!(ago("2026-01-01T20:00:00Z"), "4h");
    assert_eq!(ago("2025-12-30T00:00:00Z"), "3d");
    assert_eq!(humanize_age(None, now), "-");
    assert_eq!(humanize_age(Some("not-a-date"), now), "-");
    // A future timestamp (clock skew) degrades to "-" rather than a negative.
    assert_eq!(ago("2026-01-02T01:00:00Z"), "-");
}

#[test]
fn health_cell_maps_readiness() {
    use mvm_core::domain::instance::InstanceReadiness::{
        Degraded, ServicesReady, ServicesStarting,
    };

    assert_eq!(health_cell(Some(&ServicesReady)), "healthy");
    assert_eq!(
        health_cell(Some(&Degraded { unhealthy: vec![] })),
        "unhealthy"
    );
    assert_eq!(
        health_cell(Some(&ServicesStarting { pending: vec![] })),
        "starting"
    );
    assert_eq!(health_cell(None), "-");
}

#[test]
fn exec_shell_and_stop_parse() {
    match parse(&["exec", "web", "--", "echo", "hello world"]).expect("parse") {
        MachineAction::Exec(args) => {
            assert_eq!(args.name, "web");
            assert_eq!(args.argv, vec!["echo", "hello world"]);
            assert!(!args.force);
            assert!(!args.tty);
            assert!(!args.interactive);
        }
        other => panic!("expected exec action, got {other:?}"),
    }
    match parse(&["shell", "web", "--force"]).expect("parse") {
        MachineAction::Shell(args) => {
            assert_eq!(args.name, "web");
            assert!(args.force);
        }
        other => panic!("expected shell action, got {other:?}"),
    }
    match parse(&["set-timeout", "web", "60"]).expect("parse") {
        MachineAction::SetTimeout(args) => {
            assert_eq!(args.name, "web");
            assert_eq!(args.seconds, 60);
        }
        other => panic!("expected set-timeout action, got {other:?}"),
    }
    match parse(&["stop", "web"]).expect("parse") {
        MachineAction::Stop(args) => {
            assert_eq!(args.names, vec!["web"]);
            assert!(!args.all);
        }
        other => panic!("expected stop action, got {other:?}"),
    }
}

#[test]
fn exec_argv_is_optional_for_interactive_shell() {
    // `machine exec <name>` with no argv parses and yields an empty argv,
    // which the handler turns into an interactive shell (like `machine shell`).
    match parse(&["exec", "web"]).expect("parse") {
        MachineAction::Exec(args) => {
            assert_eq!(args.name, "web");
            assert!(args.argv.is_empty());
        }
        other => panic!("expected exec action, got {other:?}"),
    }
}

#[test]
fn exec_accepts_it_for_pty_command() {
    match parse(&["exec", "web", "-it", "--", "/bin/sh"]).expect("parse") {
        MachineAction::Exec(args) => {
            assert_eq!(args.name, "web");
            assert!(args.tty);
            assert!(args.interactive);
            assert_eq!(args.argv, vec!["/bin/sh"]);
        }
        other => panic!("expected exec action, got {other:?}"),
    }
}

#[test]
fn machine_exec_command_quotes_argv_for_guest_exec() {
    let argv = vec![
        "printf".to_string(),
        "hello %s\n".to_string(),
        "it's ok".to_string(),
    ];
    assert_eq!(
        machine_exec_command(&argv),
        "exec 'printf' 'hello %s\n' 'it'\\''s ok'"
    );
}

#[test]
fn mark_machine_started_sets_digest_and_timestamp() {
    let mut spec = MachineSpec {
        schema_version: MACHINE_SPEC_SCHEMA_VERSION,
        name: "web".to_string(),
        image: Some("alpine:latest".to_string()),
        manifest: None,
        policy_generation: None,
        deployment: None,
        resolved_digest: None,
        prepared_image: None,
        runtime_pack: false,
        registry_pack_image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        routes: Vec::new(),
        ai: None,
        ports: vec![],
        cpus: 2,
        memory: "512M".to_string(),
        mem_initial: None,
        profile: "standard".to_string(),
        volumes: Vec::new(),
        declared_volumes: Vec::new(),
        init: Vec::new(),
        agent_verb: Vec::new(),
        caller_commitment: None,
        workload_dir: None,
        created_at: Some("2026-06-18T00:00:00Z".to_string()),
        last_started_at: None,
        health_check: None,
        grants: None,
        gpu: false,
        gpu_device: None,
    };
    mark_machine_started(&mut spec, "sha256:abc".to_string());
    assert_eq!(spec.resolved_digest.as_deref(), Some("sha256:abc"));
    assert!(spec.last_started_at.is_some());
}

#[test]
fn create_persists_machine_spec_under_data_dir() {
    let _state = IsolatedMachineState::new();
    let args = MachineCreateArgs {
        name: Some("web".to_string()),
        manifest: None,
        image: Some("alpine:latest".to_string()),
        net: true,
        allow_host: vec!["api.example.com".to_string()],
        peer: Vec::new(),
        gpu: false,
        gpu_device: None,
        cpus: Some(4),
        cpu_limit: None,
        timeout: None,
        grants_file: None,
        memory: Some("1G".to_string()),
        mem_initial: None,
        profile: Some(RunProfile::Dev),
        policy: Vec::new(),
        force: false,
        json: false,
    };
    let spec = args.into_spec().map(|(spec, _)| spec).expect("spec");
    save_machine_spec(&spec, false).expect("save");

    let path = config::machine_spec_path("web");
    assert!(path.exists(), "spec path should exist: {}", path.display());
    let loaded = load_machine_spec("web").expect("load");
    assert_eq!(loaded, spec);
    assert_eq!(loaded.schema_version, MACHINE_SPEC_SCHEMA_VERSION);
    assert!(loaded.created_at.is_some());
    assert!(loaded.last_started_at.is_none());
}

#[test]
fn create_auto_generates_a_name_when_omitted() {
    let _state = IsolatedMachineState::new();
    let spec = MachineCreateArgs {
        name: None,
        manifest: None,
        image: Some("alpine:latest".to_string()),
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        gpu: false,
        gpu_device: None,
        cpus: None,
        cpu_limit: None,
        timeout: None,
        grants_file: None,
        memory: None,
        mem_initial: None,
        profile: None,
        policy: Vec::new(),
        force: false,
        json: false,
    }
    .into_spec()
    .map(|(spec, _)| spec)
    .expect("auto-named spec");
    // A generated name is present and passes the same validation as an
    // explicit one, so a subsequent `start`/`ls`/`rm` can reference it.
    assert!(!spec.name.is_empty());
    validate_machine_name(&spec.name).expect("generated name is valid");
    assert_eq!(spec.profile, "dev");
}

#[test]
fn create_sources_machine_defaults_from_manifest() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("mvm.toml"),
        r#"
image = "python:3.12-alpine"
net = true
gpu_device = 1
cpus = 4
mem = "2G"
mem_initial = "512M"

[network]
allow_hosts = ["api.example.com"]

[dev]
init = ["pip install -r requirements.txt"]
"#,
    )
    .expect("manifest");

    let spec = MachineCreateArgs {
        name: Some("web".to_string()),
        manifest: Some(dir.path().join("mvm.toml").display().to_string()),
        image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        gpu: false,
        gpu_device: None,
        cpus: None,
        cpu_limit: None,
        timeout: None,
        grants_file: None,
        memory: None,
        mem_initial: None,
        profile: Some(RunProfile::Dev),
        policy: Vec::new(),
        force: false,
        json: false,
    }
    .into_spec()
    .map(|(spec, _)| spec)
    .expect("manifest-backed spec");

    assert_eq!(spec.image.as_deref(), Some("python:3.12-alpine"));
    assert!(spec.net);
    assert!(spec.gpu);
    assert_eq!(spec.gpu_device, Some(1));
    // Through the same policy fold `run` uses, so the host is canonical.
    assert_eq!(spec.allow_host, vec!["api.example.com:443"]);
    assert_eq!(spec.cpus, 4);
    assert_eq!(spec.memory, "2G");
    assert_eq!(spec.mem_initial.as_deref(), Some("512M"));
    assert_eq!(spec.profile, "dev");
    assert_eq!(spec.init, vec!["pip install -r requirements.txt"]);
    assert!(spec.volumes.is_empty());
}

#[test]
fn create_uses_composed_launch_defaults_without_widening_policy() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("sizing.toml"), "cpus = 1\nmem = \"512M\"\n").expect("defaults");
    std::fs::write(
        dir.path().join("mvm.toml"),
        "image = \"alpine:3.20\"\ninclude = [\"sizing.toml\"]\n[network]\nallow_hosts = [\"api.example.com:443\"]\n",
    )
    .expect("manifest");

    let spec = MachineCreateArgs {
        name: Some("composed".to_string()),
        manifest: Some(dir.path().join("mvm.toml").display().to_string()),
        image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        gpu: false,
        gpu_device: None,
        cpus: None,
        cpu_limit: None,
        timeout: None,
        grants_file: None,
        memory: None,
        mem_initial: None,
        profile: Some(RunProfile::Dev),
        policy: Vec::new(),
        force: false,
        json: false,
    }
    .into_spec()
    .map(|(spec, _)| spec)
    .expect("manifest-backed spec");

    assert_eq!(spec.cpus, 1);
    assert_eq!(spec.memory, "512M");
    assert_eq!(spec.allow_host, ["api.example.com:443"]);
    assert!(!spec.net);
}

#[test]
fn create_rejects_flake_backed_manifest_for_machine_specs() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("mvm.toml"), "flake = \".\"\n").expect("manifest");
    let err = MachineCreateArgs {
        name: Some("web".to_string()),
        manifest: Some(dir.path().join("mvm.toml").display().to_string()),
        image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        gpu: false,
        gpu_device: None,
        cpus: None,
        cpu_limit: None,
        timeout: None,
        grants_file: None,
        memory: None,
        mem_initial: None,
        profile: None,
        policy: Vec::new(),
        force: false,
        json: false,
    }
    .into_spec()
    .map(|(spec, _)| spec)
    .expect_err("flake manifest rejected");
    assert!(
        err.to_string()
            .contains("requires an image-backed manifest")
    );
}

#[test]
fn create_defaults_to_dev_profile_when_manifest_declares_dev_init() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("mvm.toml"),
        "image = \"alpine:latest\"\n[dev]\ninit = [\"echo hi\"]\n",
    )
    .expect("manifest");
    let spec = MachineCreateArgs {
        name: Some("web".to_string()),
        manifest: Some(dir.path().join("mvm.toml").display().to_string()),
        image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        gpu: false,
        gpu_device: None,
        cpus: None,
        cpu_limit: None,
        timeout: None,
        grants_file: None,
        memory: None,
        mem_initial: None,
        profile: None,
        policy: Vec::new(),
        force: false,
        json: false,
    }
    .into_spec()
    .map(|(spec, _)| spec)
    .expect("CLI-created machines default to dev");
    assert_eq!(spec.profile, "dev");

    let err = MachineCreateArgs {
        name: Some("web".to_string()),
        manifest: Some(dir.path().join("mvm.toml").display().to_string()),
        image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        gpu: false,
        gpu_device: None,
        cpus: None,
        cpu_limit: None,
        timeout: None,
        grants_file: None,
        memory: None,
        mem_initial: None,
        profile: Some(RunProfile::Standard),
        policy: Vec::new(),
        force: false,
        json: false,
    }
    .into_spec()
    .map(|(spec, _)| spec)
    .expect_err("explicit standard profile should refuse dev.init");
    assert!(
        err.to_string()
            .contains("dev.init requires a dev-capable profile")
    );
}

#[test]
fn machine_start_receipt_input_redacts_host_paths_and_surfaces_policy() {
    let spec = MachineSpec {
        schema_version: MACHINE_SPEC_SCHEMA_VERSION,
        name: "web".to_string(),
        image: Some("ghcr.io/acme/web:latest".to_string()),
        manifest: None,
        policy_generation: None,
        deployment: None,
        resolved_digest: Some("sha256:abc".to_string()),
        prepared_image: None,
        runtime_pack: false,
        registry_pack_image: None,
        net: false,
        allow_host: vec!["api.example.com".to_string()],
        peer: Vec::new(),
        routes: Vec::new(),
        ai: None,
        ports: vec![],
        cpus: 4,
        memory: "2G".to_string(),
        mem_initial: Some("512M".to_string()),
        profile: "dev".to_string(),
        volumes: vec!["/Users/example/src:/work:rw".to_string()],
        declared_volumes: Vec::new(),
        init: vec!["pip install -r requirements.txt".to_string()],
        agent_verb: Vec::new(),
        caller_commitment: None,
        workload_dir: None,
        created_at: Some("2026-06-18T00:00:00Z".to_string()),
        last_started_at: None,
        health_check: None,
        grants: None,
        gpu: false,
        gpu_device: None,
    };

    let summary = machine_start_preflight_summary(
        &spec,
        Some("libkrun"),
        Some(Path::new("/tmp/web.receipt.json")),
    )
    .expect("preflight summary");
    assert_eq!(
        summary.invocation.network_posture,
        "allow-list:api.example.com:443"
    );
    assert_eq!(summary.invocation.volumes.len(), 1);
    assert_eq!(summary.invocation.volumes[0].kind, "dir_share");
    assert!(!summary.invocation.volumes[0].host_path_sha256.is_empty());
    assert_eq!(summary.invocation.volumes[0].guest_path, "/work");
    assert!(!summary.invocation.volumes[0].read_only);
    assert_eq!(summary.invocation.init.command_count, 1);
    let json = serde_json::to_string(&summary).expect("summary json");
    assert!(!json.contains("/Users/example/src"));
    assert!(json.contains("allow-list:api.example.com:443"));
}

#[test]
fn machine_start_receipt_is_signed_and_verifiable() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("machine-start.receipt.json");
    let invocation = MachineStartReceiptInput {
        machine_name: "web".to_string(),
        image: Some("ghcr.io/acme/web:latest".to_string()),
        manifest: None,
        deployment: None,
        resolved_digest: Some("sha256:abc".to_string()),
        cpus: 2,
        memory: "512M".to_string(),
        mem_initial: None,
        profile: "standard".to_string(),
        ai_token_budget: None,
        network_posture: "deny-all".to_string(),
        egress_enforcement: "flow-drop".to_string(),
        volumes: Vec::new(),
        init: MachineStartInitPolicy {
            command_count: 0,
            script_sha256: None,
        },
    };
    let outcome = MachineStartReceiptOutcome {
        resolved_digest: "sha256:abc".to_string(),
        started_at: "2026-06-18T00:00:00Z".to_string(),
        init_commands_executed: 0,
    };

    write_machine_start_receipt(&path, invocation.clone(), outcome.clone()).expect("receipt");
    let verified = verify_machine_start_receipt(&path, None).expect("verified receipt");
    assert_eq!(
        verified.payload.invocation.machine_name,
        invocation.machine_name
    );
    assert_eq!(
        verified.payload.outcome.resolved_digest,
        outcome.resolved_digest
    );
    assert_eq!(verified.signature.signer_id, host_signer_id());
}

#[test]
fn machine_start_preflight_reports_uniform_l4_enforcement_for_oci_allow_host() {
    let spec = MachineSpec {
        schema_version: MACHINE_SPEC_SCHEMA_VERSION,
        name: "web".to_string(),
        image: Some("ghcr.io/acme/web:latest".to_string()),
        manifest: None,
        policy_generation: None,
        deployment: None,
        resolved_digest: None,
        prepared_image: None,
        runtime_pack: false,
        registry_pack_image: None,
        net: false,
        allow_host: vec!["api.example.com".to_string()],
        peer: Vec::new(),
        routes: Vec::new(),
        ai: None,
        ports: vec![],
        cpus: 2,
        memory: "512M".to_string(),
        mem_initial: None,
        profile: "dev".to_string(),
        volumes: Vec::new(),
        declared_volumes: Vec::new(),
        init: Vec::new(),
        agent_verb: Vec::new(),
        caller_commitment: None,
        workload_dir: None,
        created_at: Some("2026-06-18T00:00:00Z".to_string()),
        last_started_at: None,
        health_check: None,
        grants: None,
        gpu: false,
        gpu_device: None,
    };

    let summary = machine_start_preflight_summary(&spec, Some("libkrun"), None)
        .expect("libkrun OCI allow-host preflight should summarize the active vsock/L4 contract");
    assert_eq!(
        summary.invocation.network_posture,
        "allow-list:api.example.com:443"
    );
    assert_eq!(
        summary.invocation.egress_enforcement,
        "libkrun:l4-host-port"
    );
}

#[test]
fn create_rejects_unsafe_machine_name() {
    let args = MachineCreateArgs {
        name: Some("../web".to_string()),
        manifest: None,
        image: Some("alpine:latest".to_string()),
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        gpu: false,
        gpu_device: None,
        cpus: Some(2),
        cpu_limit: None,
        timeout: None,
        grants_file: None,
        memory: Some("512M".to_string()),
        mem_initial: None,
        profile: Some(RunProfile::Standard),
        policy: Vec::new(),
        force: false,
        json: false,
    };
    let err = args
        .into_spec()
        .map(|(spec, _)| spec)
        .expect_err("unsafe name rejected");
    assert!(err.to_string().contains("machine name ID"));
}

#[test]
fn create_refuses_overwrite_without_force() {
    let _state = IsolatedMachineState::new();
    let spec = MachineSpec {
        schema_version: MACHINE_SPEC_SCHEMA_VERSION,
        name: "web".to_string(),
        image: Some("alpine:latest".to_string()),
        manifest: None,
        policy_generation: None,
        deployment: None,
        resolved_digest: None,
        prepared_image: None,
        runtime_pack: false,
        registry_pack_image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        routes: Vec::new(),
        ai: None,
        ports: vec![],
        cpus: 2,
        memory: "512M".to_string(),
        mem_initial: None,
        profile: "standard".to_string(),
        volumes: Vec::new(),
        declared_volumes: Vec::new(),
        init: Vec::new(),
        agent_verb: Vec::new(),
        caller_commitment: None,
        workload_dir: None,
        created_at: Some(mvm_core::time::utc_now()),
        last_started_at: None,
        health_check: None,
        grants: None,
        gpu: false,
        gpu_device: None,
    };
    save_machine_spec(&spec, false).expect("first save");
    let err = save_machine_spec(&spec, false).expect_err("overwrite rejected");
    assert!(err.to_string().contains("already exists"));
    save_machine_spec(&spec, true).expect("force overwrites");
}

#[test]
fn remove_machine_spec_requires_confirmation_and_deletes_dir() {
    let _state = IsolatedMachineState::new();
    let spec = MachineSpec {
        schema_version: MACHINE_SPEC_SCHEMA_VERSION,
        name: "web".to_string(),
        image: Some("alpine:latest".to_string()),
        manifest: None,
        policy_generation: None,
        deployment: None,
        resolved_digest: None,
        prepared_image: None,
        runtime_pack: false,
        registry_pack_image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        routes: Vec::new(),
        ai: None,
        ports: vec![],
        cpus: 2,
        memory: "512M".to_string(),
        mem_initial: None,
        profile: "standard".to_string(),
        volumes: Vec::new(),
        declared_volumes: Vec::new(),
        init: Vec::new(),
        agent_verb: Vec::new(),
        caller_commitment: None,
        workload_dir: None,
        created_at: Some(mvm_core::time::utc_now()),
        last_started_at: None,
        health_check: None,
        grants: None,
        gpu: false,
        gpu_device: None,
    };
    save_machine_spec(&spec, false).expect("save");
    let err = remove_machine_spec("web", false).expect_err("confirmation required");
    assert!(err.to_string().contains("without --yes"));

    let summary = remove_machine_spec("web", true).expect("remove");
    assert_eq!(summary.name, "web");
    assert!(summary.removed);
    assert!(!config::machine_state_dir("web").exists());
}

fn seed_machine_spec(name: &str) {
    let spec = MachineSpec {
        schema_version: MACHINE_SPEC_SCHEMA_VERSION,
        name: name.to_string(),
        image: Some(format!("example/{name}:latest")),
        manifest: None,
        policy_generation: None,
        deployment: None,
        resolved_digest: None,
        prepared_image: None,
        runtime_pack: false,
        registry_pack_image: None,
        net: false,
        allow_host: Vec::new(),
        peer: Vec::new(),
        routes: Vec::new(),
        ai: None,
        ports: vec![],
        cpus: 2,
        memory: "512M".to_string(),
        mem_initial: None,
        profile: "standard".to_string(),
        volumes: Vec::new(),
        declared_volumes: Vec::new(),
        init: Vec::new(),
        agent_verb: Vec::new(),
        caller_commitment: None,
        workload_dir: None,
        created_at: Some(mvm_core::time::utc_now()),
        last_started_at: None,
        health_check: None,
        grants: None,
        gpu: false,
        gpu_device: None,
    };
    save_machine_spec(&spec, false).expect("save");
}

fn rm_args(names: &[&str], all: bool, yes: bool) -> MachineRemoveArgs {
    MachineRemoveArgs {
        names: names.iter().map(|n| n.to_string()).collect(),
        all,
        yes,
        force: false,
        json: false,
    }
}

/// Seed the runtime state directory a booted machine leaves under `vms/`,
/// which is a different namespace from the `machines/` spec.
fn seed_runtime_state(name: &str) -> std::path::PathBuf {
    let dir = config::vm_state_dir(name);
    std::fs::create_dir_all(&dir).expect("state dir");
    std::fs::write(dir.join("console.log"), b"boot log").expect("console log");
    dir
}

#[test]
fn removing_a_machine_removes_its_runtime_state_not_only_its_spec() {
    // `machine rm` deletes `machines/<name>/` and must not stop there: a
    // removed machine would keep its console log, sockets and pid file under
    // `vms/<name>/` forever — and `machine ps`, which reads that directory,
    // kept listing it.
    let _state = IsolatedMachineState::new();
    seed_machine_spec("web");
    let runtime = seed_runtime_state("web");
    assert!(runtime.exists());

    remove_machine(rm_args(&["web"], false, true)).expect("remove");

    assert!(
        !config::machine_state_dir("web").exists(),
        "the spec must still be removed",
    );
    assert!(
        !runtime.exists(),
        "the runtime state directory outlived the machine it belonged to",
    );
}

#[test]
fn a_machine_recreated_under_a_removed_name_starts_with_no_volume_mounts() {
    use mvm_runtime::vm::volume_registry::VolumeMountRegistry;
    let _state = IsolatedMachineState::new();
    seed_machine_spec("web");
    let registry = VolumeMountRegistry::path_for("web");
    std::fs::create_dir_all(registry.parent().unwrap()).expect("instance dir");
    std::fs::write(&registry, b"{\"mounts\":{}}").expect("mount registry");

    remove_machine(rm_args(&["web"], false, true)).expect("remove");

    assert!(
        !registry.exists(),
        "the removed machine's mount registry would be inherited by the next machine named web",
    );
    assert!(config::instance_dir("web").join("resume.lock").is_file());
}

#[test]
fn removing_a_machine_with_no_runtime_state_is_not_an_error() {
    // A machine created but never booted has a spec and no `vms/` entry.
    let _state = IsolatedMachineState::new();
    seed_machine_spec("web");
    assert!(!config::vm_state_dir("web").exists());
    remove_machine(rm_args(&["web"], false, true)).expect("remove");
    assert!(!config::machine_state_dir("web").exists());
}

/// The instance-scoped diagnostic surfaces of the diagnostic-data policy, each
/// created through the helper its writer uses, carry a synthetic marker; they
/// are owner-only while the instance exists and gone once it is removed. An
/// operator export holding the same marker outside the state directory is not
/// managed state and is left alone.
#[test]
fn instance_scoped_diagnostics_are_private_and_leave_with_the_instance() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    const MARKER: &[u8] = b"SYNTHETIC_SENSITIVE_MARKER_4184";
    let _state = IsolatedMachineState::new();
    let dir = config::vm_state_dir("web");
    config::create_private_dir(&dir).expect("state dir");
    let fresh = [
        "console.log",
        "firecracker.log",
        "qemu.log",
        "supervisor.stderr.log",
        "network-endpoint.stderr.log",
        "gpu-endpoint.log",
    ];
    for name in fresh {
        mvm_vmm::host::console_capture::open_console_capture(&dir.join(name))
            .expect("fresh private sink")
            .write_all(MARKER)
            .expect("write marker");
    }
    mvm_core::util::atomic_io::open_private_append(&dir.join("supervisor.lifecycle.log"))
        .expect("private append")
        .write_all(MARKER)
        .expect("write marker");
    for name in ["supervisor-config.json", "substitution-env.json"] {
        mvm_core::util::atomic_io::write_private_ephemeral(&dir.join(name), MARKER)
            .expect("private config");
    }
    let export = tempfile::tempdir().expect("export dir");
    let exported = export.path().join("console-export.log");
    std::fs::write(&exported, MARKER).expect("operator export");

    for entry in std::fs::read_dir(&dir).expect("read state dir") {
        let path = entry.expect("entry").path();
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} must be owner-only", path.display());
        assert_eq!(std::fs::read(&path).expect("read"), MARKER);
    }
    let mode = std::fs::metadata(&dir).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);

    assert!(remove_machine_runtime_state("web").expect("remove"));
    assert!(
        !dir.exists(),
        "instance-scoped plaintext leaves with the instance"
    );
    assert_eq!(
        std::fs::read(&exported).expect("export kept"),
        MARKER,
        "an operator export is outside managed cleanup"
    );
}

#[test]
fn runtime_state_owned_by_a_live_process_is_left_alone() {
    // The case that makes this more than a cleanup: `--force` asks the machine
    // to stop but only warns if the stop failed, so "we asked" is not "nothing
    // is using this". Deleting a live supervisor's pid file and sockets would
    // strand it, so a directory the liveness probe still claims is kept.
    let _state = IsolatedMachineState::new();
    let dir = config::vm_state_dir("web");
    std::fs::create_dir_all(&dir).expect("state dir");
    // Our own pid: the probe's definition of a live owner.
    std::fs::write(dir.join("libkrun.pid"), std::process::id().to_string()).expect("pid file");
    assert!(
        mvm_vmm::host::process_liveness::state_dir_has_live_process(&dir),
        "the probe must see this as live, or the test proves nothing",
    );

    assert!(!remove_machine_runtime_state("web").expect("probe"));
    assert!(dir.exists(), "state owned by a live process must survive");
}

#[test]
fn rm_running_refusal_wording() {
    assert!(rm_running_refusal(&[]).is_none());
    let msg = rm_running_refusal(&["web".to_string(), "db".to_string()])
        .expect("running machines refuse");
    assert!(msg.contains("web, db"), "lists the running names: {msg}");
    assert!(msg.contains("machine stop web db"), "hints stop: {msg}");
    assert!(msg.contains("--force"), "mentions --force: {msg}");
}

#[test]
fn rm_all_refuses_while_an_undefined_vm_is_live() {
    let targets = ["web".to_string()];
    assert!(undefined_live_vms(&targets, &["web".to_string()]).is_empty());
    assert!(rm_all_undefined_refusal(&[]).is_none());
    let undefined = undefined_live_vms(&targets, &["web".to_string(), "standby-a1".to_string()]);
    assert_eq!(undefined, vec!["standby-a1".to_string()]);
    let msg = rm_all_undefined_refusal(&undefined).expect("a live standby refuses");
    assert!(msg.contains("standby-a1"), "names the live VM: {msg}");
    assert!(!msg.contains("web"), "a target is not reported: {msg}");
    assert!(msg.contains("machine stop standby-a1"), "hints stop: {msg}");
    assert!(msg.contains("--force"), "names the override: {msg}");
}

#[test]
fn remove_machine_deletes_multiple_named_specs() {
    let _state = IsolatedMachineState::new();
    for name in ["web", "db", "cache"] {
        seed_machine_spec(name);
    }
    remove_machine(rm_args(&["web", "cache"], false, true)).expect("remove batch");
    assert!(!config::machine_state_dir("web").exists());
    assert!(!config::machine_state_dir("cache").exists());
    // Untargeted machine is untouched.
    assert!(config::machine_state_dir("db").exists());
}

#[test]
fn remove_machine_all_deletes_every_spec() {
    let _state = IsolatedMachineState::new();
    for name in ["web", "db", "cache"] {
        seed_machine_spec(name);
    }
    remove_machine(rm_args(&[], true, true)).expect("remove all");
    assert!(list_machine_specs().expect("list").is_empty());
}

#[test]
fn remove_machine_all_on_empty_store_is_a_noop() {
    let _state = IsolatedMachineState::new();
    remove_machine(rm_args(&[], true, true)).expect("remove all on empty store");
}

#[test]
fn remove_machine_batch_declines_without_confirmation_and_keeps_all_specs() {
    if !crate::test_boot_payload::in_fresh_test_process(
        module_path!(),
        "remove_machine_batch_declines_without_confirmation_and_keeps_all_specs",
    ) {
        return;
    }
    let _state = IsolatedMachineState::new();
    for name in ["web", "db"] {
        seed_machine_spec(name);
    }
    // No `--yes` on a non-interactive stdin: the prompt is declined, nothing
    // is removed, and it is not an error (mirrors `machine stop`).
    remove_machine(rm_args(&["web", "db"], false, false)).expect("declined without error");
    assert!(config::machine_state_dir("web").exists());
    assert!(config::machine_state_dir("db").exists());
}

#[test]
fn remove_machine_batch_is_all_or_nothing_on_a_missing_spec() {
    let _state = IsolatedMachineState::new();
    seed_machine_spec("web");
    let err = remove_machine(rm_args(&["web", "ghost"], false, true))
        .expect_err("missing spec aborts the batch");
    assert!(err.to_string().contains("does not exist"));
    // The valid target survives because validation precedes deletion.
    assert!(config::machine_state_dir("web").exists());
}

#[test]
fn resolve_remove_targets_dedupes_named_and_enumerates_all() {
    let _state = IsolatedMachineState::new();
    for name in ["alpha", "zeta"] {
        seed_machine_spec(name);
    }
    let named = resolve_remove_targets(
        false,
        &["web".to_string(), "db".to_string(), "web".to_string()],
    )
    .expect("resolve named");
    assert_eq!(named, vec!["web", "db"]);
    let all = resolve_remove_targets(true, &[]).expect("resolve all");
    assert_eq!(all, vec!["alpha", "zeta"]);
}

/// Named for what it drives: `load_machine_spec` itself. The `shell`/`exec`
/// wrappers no longer go through it — they gate on `require_console_target`,
/// which admits a transient with no spec.
#[test]
fn loading_a_missing_machine_spec_names_the_recovery_verbs() {
    let _state = IsolatedMachineState::new();
    let err = load_machine_spec("web").expect_err("missing spec rejected");
    let msg = format!("{err:#}");
    // Actionable not-found: names the machine and points at the recovery verbs.
    assert!(msg.contains("machine \"web\" does not exist"), "msg: {msg}");
    assert!(msg.contains("machine ps"), "msg: {msg}");
    assert!(msg.contains("machine create"), "msg: {msg}");
}

/// `machine shell`/`exec` used to gate on a persisted spec, which a
/// transient VM from `machine run` never has — so the console was refused for
/// a machine `machine ps` was listing as running. The gate is existence now,
/// and a transient's existence is its runtime state dir.
#[test]
fn console_target_accepts_a_transient_vm_with_no_spec() {
    let _state = IsolatedMachineState::new();
    std::fs::create_dir_all(config::vm_state_dir("adhoc")).expect("seed runtime state");
    lifecycle::require_console_target("adhoc").expect("a live transient is a console target");
}

#[test]
fn console_target_accepts_a_created_machine_that_has_never_booted() {
    let _state = IsolatedMachineState::new();
    seed_machine_spec("web");
    lifecycle::require_console_target("web").expect("a created machine is a console target");
}

#[test]
fn console_target_rejects_a_name_with_neither_spec_nor_state() {
    let _state = IsolatedMachineState::new();
    let msg = format!(
        "{:#}",
        lifecycle::require_console_target("ghost").expect_err("unknown name rejected")
    );
    assert!(
        msg.contains("machine \"ghost\" does not exist"),
        "msg: {msg}"
    );
    assert!(msg.contains("machine ps"), "msg: {msg}");
}

/// Relaxing the gate to "has a runtime state dir" must not open the builder
/// VM, which stages its state in the same directory and is headless: it
/// serves no agent and no PTY, so admitting it would swap a wrong error for a
/// hang.
#[test]
fn console_target_rejects_an_internal_builder_vm_by_name() {
    let _state = IsolatedMachineState::new();
    let job = mvm_core::naming::builder_shell_vm_name("92326-1787337475138993000");
    std::fs::create_dir_all(config::vm_state_dir(&job)).expect("seed builder state");
    let msg = format!(
        "{:#}",
        lifecycle::require_console_target(&job).expect_err("builder VM is not a console target")
    );
    assert!(msg.contains("internal builder VM"), "msg: {msg}");
    assert!(msg.contains("headless"), "msg: {msg}");
}

#[test]
fn top_level_cli_routes_machine_run() {
    let cli = Cli::try_parse_from([
        "mvmctl", "machine", "run", "--image", "alpine", "--", "echo", "hi",
    ])
    .expect("top-level parse");
    match cli.command {
        Commands::Machine(args) => match args.action {
            MachineAction::Run(run) => {
                assert_eq!(run.run.image.as_deref(), Some("alpine"));
                assert_eq!(run.run.argv, vec!["echo", "hi"]);
            }
            other => panic!("expected run action, got {other:?}"),
        },
        other => panic!("expected Commands::Machine, got {other:?}"),
    }
}

#[test]
fn top_level_cli_routes_machine_create() {
    let cli = Cli::try_parse_from(["mvmctl", "machine", "create", "web", "--image", "alpine"])
        .expect("top-level parse");
    match cli.command {
        Commands::Machine(args) => match args.action {
            MachineAction::Create(create) => {
                assert_eq!(create.name.as_deref(), Some("web"));
                assert_eq!(create.image.as_deref(), Some("alpine"));
            }
            other => panic!("expected create action, got {other:?}"),
        },
        other => panic!("expected Commands::Machine, got {other:?}"),
    }
}

#[test]
fn top_level_cli_routes_machine_start() {
    let cli = Cli::try_parse_from([
        "mvmctl",
        "machine",
        "start",
        "web",
        "--receipt",
        "/tmp/web.receipt.json",
        "--json",
        "--dry-run",
    ])
    .expect("top-level parse");
    match cli.command {
        Commands::Machine(args) => match args.action {
            MachineAction::Start(start) => {
                assert_eq!(start.names, vec!["web"]);
                assert_eq!(
                    start.receipt.as_deref(),
                    Some(Path::new("/tmp/web.receipt.json"))
                );
                assert!(start.json);
                assert!(start.dry_run);
            }
            other => panic!("expected start action, got {other:?}"),
        },
        other => panic!("expected Commands::Machine, got {other:?}"),
    }
}

#[test]
fn top_level_cli_routes_machine_exec() {
    let cli = Cli::try_parse_from(["mvmctl", "machine", "exec", "web", "--", "echo", "hi"])
        .expect("top-level parse");
    match cli.command {
        Commands::Machine(args) => match args.action {
            MachineAction::Exec(exec) => {
                assert_eq!(exec.name, "web");
                assert_eq!(exec.argv, vec!["echo", "hi"]);
            }
            other => panic!("expected exec action, got {other:?}"),
        },
        other => panic!("expected Commands::Machine, got {other:?}"),
    }
}

#[test]
fn top_level_cli_refuses_retired_tool_flag() {
    assert!(
        Cli::try_parse_from([
            "mvmctl",
            "machine",
            "exec",
            "web",
            "--tool",
            "read",
            "--",
            "/bin/echo",
            "hi",
        ])
        .is_err()
    );
}

#[test]
fn top_level_cli_routes_machine_set_timeout() {
    let cli = Cli::try_parse_from(["mvmctl", "machine", "set-timeout", "web", "60"])
        .expect("top-level parse");
    match cli.command {
        Commands::Machine(args) => match args.action {
            MachineAction::SetTimeout(timeout) => {
                assert_eq!(timeout.name, "web");
                assert_eq!(timeout.seconds, 60);
            }
            other => panic!("expected set-timeout action, got {other:?}"),
        },
        other => panic!("expected Commands::Machine, got {other:?}"),
    }
}

#[test]
fn machine_stop_named_and_all_parse() {
    match parse(&["stop", "web"]).expect("parse named") {
        MachineAction::Stop(args) => {
            assert_eq!(args.names, vec!["web"]);
            assert!(!args.all);
            assert!(!args.yes, "confirmation is required by default");
        }
        other => panic!("expected stop action, got {other:?}"),
    }
    // Multiple names stop as a batch.
    match parse(&["stop", "web", "db", "cache"]).expect("parse batch") {
        MachineAction::Stop(args) => {
            assert_eq!(args.names, vec!["web", "db", "cache"]);
            assert!(!args.all);
        }
        other => panic!("expected stop action, got {other:?}"),
    }
    match parse(&["stop", "--all"]).expect("parse --all") {
        MachineAction::Stop(args) => {
            assert!(args.names.is_empty());
            assert!(args.all);
            assert!(!args.yes);
        }
        other => panic!("expected stop action, got {other:?}"),
    }
}

#[test]
fn machine_stop_yes_skips_confirmation() {
    match parse(&["stop", "web", "--yes"]).expect("parse named --yes") {
        MachineAction::Stop(args) => {
            assert_eq!(args.names, vec!["web"]);
            assert!(args.yes);
        }
        other => panic!("expected stop action, got {other:?}"),
    }
    match parse(&["stop", "--all", "--yes"]).expect("parse --all --yes") {
        MachineAction::Stop(args) => {
            assert!(args.all);
            assert!(args.yes);
        }
        other => panic!("expected stop action, got {other:?}"),
    }
}

#[test]
fn machine_stop_without_tty_refuses_with_an_error() {
    let err = super::lifecycle::confirm_stop(false, false, || {
        panic!("a non-interactive stop must not try to prompt")
    })
    .expect_err("non-interactive stop without --yes must fail");

    assert!(
        err.to_string().contains("pass --yes"),
        "error must tell automation how to proceed: {err:#}"
    );
}

#[test]
fn machine_stop_yes_bypasses_confirmation_without_a_tty() {
    super::lifecycle::confirm_stop(true, false, || {
        panic!("--yes must bypass the confirmation prompt")
    })
    .expect("--yes must permit a non-interactive stop");
}

#[test]
fn machine_stop_declined_at_tty_refuses_with_an_error() {
    let err = super::lifecycle::confirm_stop(false, true, || false)
        .expect_err("declining a stop must not report success");

    assert!(
        err.to_string().contains("aborted"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn machine_stop_requires_target() {
    let err = parse(&["stop"]).expect_err("no name and no --all must be rejected");
    assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
}

#[test]
fn machine_stop_name_and_all_conflict() {
    let err = parse(&["stop", "web", "--all"]).expect_err("name + --all must be a parse error");
    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn machine_advanced_verbs_parse() {
    use super::super::vm::group::VmCmd;

    // pause
    let r = parse(&["pause", "myvm", "--hypervisor", "mock"]);
    assert!(
        matches!(r, Ok(MachineAction::Vm(VmCmd::Pause(_)))),
        "pause: {r:?}"
    );

    // snapshot (subcommand with sub-subcommand)
    let r = parse(&["snapshot", "ls"]);
    assert!(
        matches!(r, Ok(MachineAction::Vm(VmCmd::Snapshot(_)))),
        "snapshot ls: {r:?}"
    );

    // cp
    let r = parse(&["cp", "myvm", "host.txt:/guest.txt"]);
    assert!(
        matches!(r, Ok(MachineAction::Vm(VmCmd::Cp(_)))),
        "cp: {r:?}"
    );

    // fs
    let r = parse(&["fs", "ls", "myvm", "/"]);
    assert!(
        matches!(r, Ok(MachineAction::Vm(VmCmd::Fs(_)))),
        "fs: {r:?}"
    );

    // proc
    let r = parse(&["proc", "ls", "myvm"]);
    assert!(
        matches!(r, Ok(MachineAction::Vm(VmCmd::Proc(_)))),
        "proc: {r:?}"
    );

    // prompt
    let r = parse(&["prompt", "myvm", "summarize the diff"]);
    assert!(
        matches!(r, Ok(MachineAction::Vm(VmCmd::Prompt(_)))),
        "prompt: {r:?}"
    );

    // session
    let r = parse(&["session", "ls"]);
    assert!(
        matches!(r, Ok(MachineAction::Vm(VmCmd::Session(_)))),
        "session: {r:?}"
    );

    // volume
    let r = parse(&["volume", "ls", "myvm"]);
    assert!(
        matches!(r, Ok(MachineAction::Vm(VmCmd::Volume(_)))),
        "volume: {r:?}"
    );

    // sandbox
    let r = parse(&["sandbox", "gc"]);
    assert!(
        matches!(r, Ok(MachineAction::Vm(VmCmd::Sandbox(_)))),
        "sandbox: {r:?}"
    );
}

#[test]
fn machine_vm_op_uses_per_op_audit_verb() {
    // Folded advanced ops keep their own `cmd.<verb>.*` audit verb (no
    // regression from the vm→machine move); the dash-renamed `set-ttl`
    // is the edge case that proves the clap name, not the enum variant.
    let action = parse(&["pause", "myvm", "--hypervisor", "mock"]).unwrap();
    assert_eq!(action.verb_name(), "pause");
    let action = parse(&["snapshot", "ls"]).unwrap();
    assert_eq!(action.verb_name(), "snapshot");
    let action = parse(&["set-ttl", "myvm", "5m"]).unwrap();
    assert_eq!(action.verb_name(), "set-ttl");
    let action = parse(&["mailbox-expire", "myvm", "--json"]).unwrap();
    assert_eq!(action.verb_name(), "mailbox-expire");
}

#[test]
fn machine_native_verb_audit_stays_machine() {
    // Native lifecycle verbs report `machine`, as they always have.
    assert_eq!(parse(&["stop", "web"]).unwrap().verb_name(), "machine");
    assert_eq!(parse(&["ls"]).unwrap().verb_name(), "machine");
}

#[test]
fn machine_run_json_reserves_stdout() {
    // `machine run --json` streams structured JSON, so the stdout guard
    // must fire (preserved from the retired `run --json`); without it, off.
    let on =
        Cli::try_parse_from(["mvmctl", "machine", "run", "--image", "alpine", "--json"]).unwrap();
    assert!(on.command.emits_machine_readable_stdout());
    let off = Cli::try_parse_from(["mvmctl", "machine", "run", "--image", "alpine"]).unwrap();
    assert!(!off.command.emits_machine_readable_stdout());
}

#[test]
fn vm_noun_removed() {
    use clap::error::ErrorKind;
    // After Task 7, `mvmctl vm <verb>` must not parse.
    let err = Cli::try_parse_from(["mvmctl", "vm", "pause", "myvm"])
        .expect_err("vm noun must be removed");
    assert_eq!(
        err.kind(),
        ErrorKind::InvalidSubcommand,
        "expected InvalidSubcommand, got: {err:?}"
    );
}

#[test]
fn machine_help_hides_snapshot_subcommand() {
    // `machine --help` must NOT list `snapshot`, but `machine snapshot <name>` must parse.
    let help = {
        let mut cmd = Cli::command();
        let machine_sub = cmd.find_subcommand_mut("machine").unwrap();
        format!("{}", machine_sub.render_help())
    };
    assert!(
        !help
            .lines()
            .any(|line| line.split_whitespace().next() == Some("snapshot")),
        "`snapshot` must be hidden from `machine --help` output. Help text:\n{help}"
    );
    // But it still parses.
    let r = parse(&["snapshot", "ls"]);
    assert!(
        r.is_ok(),
        "`machine snapshot ls` must parse even when hidden from help: {r:?}"
    );
}

fn reconfigure_spec_fixture() -> MachineSpec {
    MachineSpec {
        schema_version: MACHINE_SPEC_SCHEMA_VERSION,
        name: "web".into(),
        image: Some("img:1".into()),
        manifest: None,
        policy_generation: None,
        deployment: None,
        resolved_digest: None,
        prepared_image: None,
        runtime_pack: false,
        registry_pack_image: None,
        net: false,
        allow_host: vec![],
        peer: Vec::new(),
        routes: Vec::new(),
        ai: None,
        ports: vec![],
        cpus: 2,
        memory: "512M".into(),
        mem_initial: None,
        profile: "standard".into(),
        volumes: vec!["/data:/data:ro".into()],
        declared_volumes: Vec::new(),
        init: vec![],
        agent_verb: vec![],
        caller_commitment: None,
        workload_dir: None,
        created_at: None,
        last_started_at: None,
        health_check: None,
        grants: None,
        gpu: false,
        gpu_device: None,
    }
}

fn reconfigure_args_fixture(name: &str) -> MachineReconfigureArgs {
    MachineReconfigureArgs {
        name: name.into(),
        net: false,
        no_net: false,
        allow_host: vec![],
        clear_allow_host: false,
        cpus: None,
        memory: None,
        mem_initial: None,
        hypervisor: None,
    }
}

#[test]
fn apply_patch_overrides_only_set_fields_and_preserves_rest() {
    let mut args = reconfigure_args_fixture("web");
    args.cpus = Some(8);
    let patch = patch_from_args(&args).unwrap();
    let out = apply_patch(reconfigure_spec_fixture(), &patch);
    assert_eq!(out.cpus, 8);
    // Everything else preserved.
    assert_eq!(out.memory, "512M");
    assert_eq!(out.volumes, vec!["/data:/data:ro".to_string()]);
    assert!(!out.net);
}

#[test]
fn apply_patch_no_flags_is_noop() {
    let patch = patch_from_args(&reconfigure_args_fixture("web")).unwrap();
    assert_eq!(
        apply_patch(reconfigure_spec_fixture(), &patch),
        reconfigure_spec_fixture()
    );
}

#[test]
fn patch_net_is_tri_state() {
    let mut on = reconfigure_args_fixture("web");
    on.net = true;
    assert_eq!(patch_from_args(&on).unwrap().net, Some(true));
    let mut off = reconfigure_args_fixture("web");
    off.no_net = true;
    assert_eq!(patch_from_args(&off).unwrap().net, Some(false));
    assert_eq!(
        patch_from_args(&reconfigure_args_fixture("web"))
            .unwrap()
            .net,
        None
    );
}

#[test]
fn patch_allow_host_replace_and_clear() {
    let mut replace = reconfigure_args_fixture("web");
    replace.allow_host = vec!["a:443".into()];
    let out = apply_patch(
        reconfigure_spec_fixture(),
        &patch_from_args(&replace).unwrap(),
    );
    assert_eq!(out.allow_host, vec!["a:443".to_string()]);

    let base = MachineSpec {
        allow_host: vec!["old:443".into()],
        peer: Vec::new(),
        gpu: false,
        ai: None,
        ports: vec![],
        ..reconfigure_spec_fixture()
    };
    let mut clear = reconfigure_args_fixture("web");
    clear.clear_allow_host = true;
    let out = apply_patch(base, &patch_from_args(&clear).unwrap());
    assert!(out.allow_host.is_empty());
}

#[test]
fn patch_rejects_invalid_memory() {
    let mut args = reconfigure_args_fixture("web");
    args.memory = Some("notasize".into());
    assert!(patch_from_args(&args).is_err());
}

#[test]
fn reconfigure_unknown_machine_errors_clearly() {
    let _state = IsolatedMachineState::new();
    let mut args = reconfigure_args_fixture("does-not-exist");
    args.cpus = Some(4);
    let err = run_reconfigure(args).unwrap_err();
    assert!(
        err.to_string().contains("does not exist"),
        "unexpected error: {err}"
    );
}

#[test]
fn reconfigure_mem_initial_inconsistency_rejected() {
    // Validate that run_reconfigure rejects an inconsistent mem_initial
    // even when only --mem-initial is passed (no --memory). This tests the
    // post-apply re-validation added in Task 5 (Addition 2).
    let _state = IsolatedMachineState::new();
    // Persist a valid machine spec directly so the machine "exists".
    let spec = reconfigure_spec_fixture();
    save_machine_spec(&spec, false).expect("save fixture spec");
    // Now try to reconfigure with a mem_initial that exceeds the existing
    // memory (512M), which must be caught by the post-apply validator.
    let mut args = reconfigure_args_fixture("web");
    args.mem_initial = Some("1G".into()); // 1G > 512M → invalid
    let err = run_reconfigure(args).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("invalid machine memory after reconfigure")
            || msg.contains("mem_initial")
            || msg.contains("must be strictly less than"),
        "unexpected error: {err}"
    );
}

// ── revert / rewind / advance verb surface ────────────────────────────────

#[test]
fn revert_parses_target_and_kind() {
    let action = parse(&["revert", "sha256:abc", "--kind", "image"]).expect("parse revert");
    match action {
        MachineAction::Revert(a) => {
            assert_eq!(a.target, "sha256:abc");
            // `--kind image` is accepted and captured (the variant internals stay
            // private to the checkpoint module; parse acceptance is the contract).
            assert!(a.kind.is_some());
        }
        other => panic!("expected revert, got {other:?}"),
    }
    // An unknown --kind is rejected by clap's value-enum.
    assert!(parse(&["revert", "sha256:abc", "--kind", "bogus"]).is_err());
}

#[test]
fn rewind_parses_as_its_own_verb() {
    let action = parse(&["rewind", "ckpt-x"]).expect("parse rewind");
    assert!(matches!(action, MachineAction::Rewind(_)));
    assert_eq!(machine_subcommand(&action), "rewind");
}

/// The lineage forward-step is `advance`, deliberately NOT `forward`, which
/// was the dynamic port-forward verb and no longer parses.
#[test]
fn advance_is_the_lineage_step_and_forward_is_not_a_verb() {
    let advance = parse(&["advance", "ckpt-x", "--to", "sha256:child"]).expect("parse advance");
    match advance {
        MachineAction::Advance(a) => {
            assert_eq!(a.target, "ckpt-x");
            assert_eq!(a.to.as_deref(), Some("sha256:child"));
        }
        other => panic!("expected advance, got {other:?}"),
    }
    assert!(parse(&["forward", "myvm", "8080:80"]).is_err());
}

// ── post-start behaviour: attach unless told otherwise ────────────────────

/// `machine run` used to end by printing "attach with `machine shell`" — the
/// dev-only interactive path a sealed production machine bars outright, so the
/// advice was unusable exactly where seeing output matters most. The default is
/// now a real attach to the output stream; the machine-readable and detached
/// forms keep their contracts.
#[test]
fn a_persistent_run_attaches_to_output_by_default() {
    let args = parse_run(&["run", "--name", "m", "--ttl", "1h"]).expect("parse run");
    assert!(!args.detach, "--ttl alone must not imply detach");
    assert_eq!(post_start_action(&args), PostStart::Attach);
}

#[test]
fn detach_prints_the_machine_id_instead_of_attaching() {
    let args = parse_run(&["run", "-d", "--name", "m"]).expect("parse run");
    assert_eq!(post_start_action(&args), PostStart::PrintId);
}

#[test]
fn the_machine_readable_forms_never_attach() {
    // Attaching would interleave workload bytes with the envelope a caller is
    // parsing off stdout.
    let envelope = parse_run(&["run", "--name", "m", "--up-json"]).expect("parse run");
    assert_eq!(post_start_action(&envelope), PostStart::Envelope);

    let json = parse_run(&["run", "--name", "m", "--json", "--ttl", "1h"]).expect("parse run");
    assert_eq!(post_start_action(&json), PostStart::Quiet);
}

/// `--up-json` wins over `--detach`: the SDK boot envelope is the whole point
/// of that flag, and a bare machine id would not parse as one.
#[test]
fn the_boot_envelope_outranks_the_detached_id() {
    let args = parse_run(&["run", "-d", "--name", "m", "--up-json"]).expect("parse run");
    assert_eq!(post_start_action(&args), PostStart::Envelope);
}

// ---- networking -----------------------------------------------------

/// There is one networking configuration and no way to ask for another.
/// A transport selector could only ever let someone choose a weaker posture
/// than the one they would otherwise have had.
#[test]
fn machine_run_exposes_no_network_mode_selector() {
    let command = TestCli::command();
    let run = command
        .find_subcommand("run")
        .expect("machine run must exist");
    for arg in run.get_arguments() {
        let id = arg.get_id().as_str();
        assert!(
            !id.contains("network_mode") && !id.contains("network-mode"),
            "machine run must not expose a networking transport selector, found {id:?}"
        );
    }
    // A stray `--network-mode` configures nothing: it is not an mvm flag, and
    // it is refused rather than smuggled into the workload's argv.
    let err = parse_run(&["run", "--image", "alpine", "--network-mode", "l3-vsock"])
        .expect_err("a transport selector must not parse");
    assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
}

#[test]
fn every_networked_workload_uses_the_flowmux_endpoint() {
    assert_eq!(
        super::preflight_network(),
        mvm_contract::plan::NetworkMode::HostVsockProxy
    );
}

/// An egress rule says *where* traffic may go, not *how* it travels, and
/// there is no longer any way for it to influence the transport at all.
#[test]
fn an_allow_host_rule_does_not_influence_the_transport() {
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--allow-host",
        "api.example.com:443",
    ])
    .unwrap();
    assert_eq!(args.run.allow_host, vec!["api.example.com:443"]);
    assert_eq!(
        super::preflight_network(),
        mvm_contract::plan::NetworkMode::HostVsockProxy
    );
}

// ── the grant flags ───────────────────────────────────────

#[test]
fn cpus_and_cpu_limit_are_independent_controls() {
    // Different questions: how many vCPUs the guest sees, and what share of
    // host CPU time it may consume. Conflating them is the mistake every
    // container runtime made once, so they must be separately settable and
    // neither may move the other.
    let args = parse_run(&[
        "run",
        "--image",
        "alpine",
        "--cpus",
        "4",
        "--cpu-limit",
        "500",
    ])
    .expect("both flags parse together");
    assert_eq!(args.run.cpus, 4);
    assert_eq!(args.run.cpu_limit, Some(500));

    let only_cpus = parse_run(&["run", "--image", "alpine", "--cpus", "4"]).expect("parses");
    assert_eq!(only_cpus.run.cpus, 4);
    assert_eq!(
        only_cpus.run.cpu_limit, None,
        "--cpus must not imply a share"
    );

    let only_limit =
        parse_run(&["run", "--image", "alpine", "--cpu-limit", "500"]).expect("parses");
    assert_eq!(only_limit.run.cpu_limit, Some(500));
    assert_eq!(
        only_limit.run.cpus,
        crate::commands::shared::default_vcpus(),
        "--cpu-limit must not move the vCPU count off its default"
    );
}

#[test]
fn the_cpu_flags_help_text_tells_them_apart() {
    // A user who cannot tell which flag caps what will reach for the wrong
    // one, and the wrong one silently does nothing they wanted.
    let help = {
        let mut cmd = Cli::command();
        cmd.find_subcommand_mut("machine")
            .expect("machine noun")
            .find_subcommand_mut("run")
            .expect("run verb")
            .render_long_help()
            .to_string()
    };
    assert!(help.contains("--cpu-limit"), "help must list --cpu-limit");
    assert!(
        help.contains("millicores"),
        "the share flag must name its unit: {help}"
    );
    assert!(
        help.contains("vCPUs the guest sees"),
        "the vCPU flag must say what it sets: {help}"
    );
}

#[test]
fn mount_help_discloses_snapshot_and_unfiltered_tree_semantics() {
    let help = {
        let mut cmd = Cli::command();
        cmd.find_subcommand_mut("machine")
            .expect("machine noun")
            .find_subcommand_mut("run")
            .expect("run verb")
            .render_long_help()
            .to_string()
    };

    assert!(
        help.contains("host directory snapshot or a sized disk"),
        "{help}"
    );
    assert!(help.contains("without honoring `.gitignore`"), "{help}");
    assert!(help.contains("large build outputs"), "{help}");
}

#[test]
fn a_grants_file_is_accepted_on_run_and_create() {
    let run = parse_run(&["run", "--image", "alpine", "--grants-file", "/tmp/g.json"])
        .expect("run accepts --grants-file");
    assert_eq!(
        run.run.grants_file.as_deref(),
        Some(Path::new("/tmp/g.json"))
    );

    let create = match parse(&[
        "create",
        "--image",
        "alpine",
        "--grants-file",
        "/tmp/g.json",
    ])
    .expect("create accepts --grants-file")
    {
        MachineAction::Create(c) => c,
        other => panic!("expected create action, got {other:?}"),
    };
    assert_eq!(
        create.grants_file.as_deref(),
        Some(Path::new("/tmp/g.json"))
    );
}

#[test]
fn a_manifest_grant_lands_on_the_created_machine_spec() {
    // `machine create` is the verb that reads a project manifest, so it is
    // where a `[grants]` table becomes a persisted permission set — the one a
    // later `machine start` re-admits under.
    let home = tempfile::tempdir().expect("scratch mvm home");
    let mut env = mvm_core::util::test_env::TestEnv::new();
    env.isolate_mvm_home(home.path());

    let project = tempfile::tempdir().expect("project dir");
    std::fs::write(
        project.path().join("mvm.toml"),
        r#"
image = "alpine:3.20"

[grants]
cpu_millicores = 1500
allow_hosts = ["api.example.com:443"]
"#,
    )
    .expect("write manifest");

    let args = match parse_owned(&[
        "create".to_string(),
        "granted".to_string(),
        "--manifest".to_string(),
        project.path().display().to_string(),
    ])
    .expect("create parses")
    {
        MachineAction::Create(c) => c,
        other => panic!("expected create action, got {other:?}"),
    };
    let spec = args.into_spec().map(|(spec, _)| spec).expect("spec");
    let grants = spec.grants.expect("the manifest's grants were persisted");
    assert_eq!(
        grants.cpu,
        Some(mvm_contract::grants::CpuGrant::Share { millicores: 1500 })
    );
    assert_eq!(
        grants.egress.expect("egress granted").allow,
        vec![mvm_core::network_policy::HostPort::new(
            "api.example.com",
            443
        )]
    );
}

#[test]
fn a_cli_cpu_limit_does_not_discard_the_manifests_egress_grant() {
    // Per-dimension precedence, at the surface a user actually types. Whole
    // object precedence would drop the allow-list silently.
    let home = tempfile::tempdir().expect("scratch mvm home");
    let mut env = mvm_core::util::test_env::TestEnv::new();
    env.isolate_mvm_home(home.path());

    let project = tempfile::tempdir().expect("project dir");
    std::fs::write(
        project.path().join("mvm.toml"),
        r#"
image = "alpine:3.20"

[grants]
cpu_millicores = 4000
allow_hosts = ["api.example.com:443"]
"#,
    )
    .expect("write manifest");

    let args = match parse_owned(&[
        "create".to_string(),
        "narrowed".to_string(),
        "--manifest".to_string(),
        project.path().display().to_string(),
        "--cpu-limit".to_string(),
        "500".to_string(),
    ])
    .expect("create parses")
    {
        MachineAction::Create(c) => c,
        other => panic!("expected create action, got {other:?}"),
    };
    let grants = args
        .into_spec()
        .map(|(spec, _)| spec)
        .expect("spec")
        .grants
        .expect("something was granted");
    assert_eq!(
        grants.cpu,
        Some(mvm_contract::grants::CpuGrant::Share { millicores: 500 }),
        "the CLI wins the CPU dimension"
    );
    assert_eq!(
        grants.egress.expect("egress survived").allow,
        vec![mvm_core::network_policy::HostPort::new(
            "api.example.com",
            443
        )],
        "the manifest keeps the egress dimension the CLI said nothing about"
    );
}

#[test]
fn the_argv_the_sdk_facade_emits_parses_back_into_the_grant_it_encoded() {
    // The receiving half of the SDK's encoding contract. `mvm-sdk`'s
    // `grant_argv` emits exactly these flags for a CPU share, a bounded wall
    // clock, and an egress allow-list; this asserts the CLI turns them back
    // into the grant that produced them. A flag that did not exist, or meant
    // something else here, would be a silently dropped grant — the SDK would
    // emit it, the CLI would ignore it, and nothing on either side would
    // notice.
    let args = parse_run(&[
        "run",
        "--image",
        "alpine:latest",
        "--cpu-limit",
        "1500",
        "--timeout",
        "600",
        "--allow-host",
        "api.example.com:443",
        "--allow-host",
        "db.internal:5432",
    ])
    .expect("the facade's argv parses");

    let config = mvm_core::user_config::MvmConfig::default();
    let resolved =
        crate::commands::shared::resolve_run_grants(crate::commands::shared::GrantInputs {
            cpu_limit_millicores: args.run.cpu_limit,
            timeout_secs: args.run.timeout,
            allow_host: &args.run.allow_host,
            peer: &[],
            net: args.run.net,
            network_preset: args.run.network_preset,
            grants_file: args.run.grants_file.as_deref(),
            manifest: None,
            config: &config,
            ai: None,
        })
        .expect("resolves");

    assert_eq!(
        resolved.plan_grants,
        Some(mvm_contract::grants::Grants {
            cpu: Some(mvm_contract::grants::CpuGrant::Share { millicores: 1500 }),
            wall_clock: Some(mvm_contract::grants::WallClockGrant::Secs {
                secs: std::num::NonZeroU32::new(600).expect("nonzero"),
            }),
            egress: Some(mvm_contract::grants::EgressGrant {
                allow: vec![
                    mvm_core::network_policy::HostPort::new("api.example.com", 443),
                    mvm_core::network_policy::HostPort::new("db.internal", 5432),
                ],
            }),
            drive: None,
            display_input: None,
            application_terminal: None,
        })
    );
}

// ── machine inspect: request vs achieved ─────────────────────────
//
// A live measurement found `machine inspect` reporting only the requested
// grant on a boot whose CPU was genuinely bounded. A request and an
// enforcement are indistinguishable in a spec file and only one of them is a
// security property, so showing the request alone is the exact confusion the
// read-back exists to prevent.

#[test]
fn machine_inspect_shows_the_enforced_tier_not_only_the_request() {
    let _state = IsolatedMachineState::new();
    let mut spec = spec_fixture("vm-inspect-tier");
    spec.grants = Some(mvm_contract::grants::Grants {
        cpu: Some(mvm_contract::grants::CpuGrant::Share { millicores: 1500 }),
        ..Default::default()
    });
    mvm_client::record_enforced_grants(
        &spec.name,
        &mvm_contract::protocol::resource_controls::EnforcedGrants {
            cpu: mvm_contract::protocol::resource_controls::EnforcedTier::Cgroup2CpuMax,
            wall_clock: mvm_contract::protocol::resource_controls::EnforcedTier::Declared,
            ..mvm_contract::protocol::resource_controls::EnforcedGrants::all_declared()
        },
    );

    let enforced = mvm_client::enforced_grants_of(&spec.name);
    let json = serde_json::to_string_pretty(&super::spec_ops::MachineInspectView {
        spec: &spec,
        enforced_grants: enforced.clone(),
    })
    .expect("view serializes");
    assert!(
        json.contains("\"enforced_grants\""),
        "inspect --json must carry the achieved tier: {json}"
    );
    assert!(
        json.contains("cgroup2_cpu_max"),
        "the achieved tier must be the one recorded at boot: {json}"
    );
    assert!(
        json.contains("1500"),
        "the request must survive alongside it — an operator needs both: {json}"
    );

    let line = super::spec_ops::enforced_cpu_line(enforced.as_ref()).expect("a recorded tier");
    assert!(line.contains("cgroup2:cpu.max"), "{line}");
    assert!(line.contains("bounded"), "{line}");
}

/// A machine whose boot degraded must read as degraded, not as silent.
#[test]
fn machine_inspect_marks_an_unenforced_tier_as_not_bounded() {
    let enforced = mvm_contract::protocol::resource_controls::EnforcedGrants::all_declared();
    let line = super::spec_ops::enforced_cpu_line(Some(&enforced)).expect("a recorded tier");
    assert!(line.contains("not bounded"), "{line}");
}

/// No boot, no claim. An absent record is "unknown", which is a different
/// answer from "measured and found unenforced"; inventing the latter would
/// assert something about a run that never happened.
#[test]
fn machine_inspect_says_nothing_when_no_boot_recorded_a_tier() {
    assert_eq!(super::spec_ops::enforced_cpu_line(None), None);
}

// ---------------------------------------------------------------------------
// `machine start` auto-create / reconcile tests
// ---------------------------------------------------------------------------

fn start_args_with_create_flags(
    name: &str,
    create_flags: MachineStartCreateFlags,
) -> MachineStartArgs {
    MachineStartArgs {
        name: name.to_string(),
        create_flags,
        receipt: None,
        json: false,
        dry_run: false,
        quiet: false,
        hypervisor: None,
        kernel_pin: None,
        has_ad_hoc_argv: false,
        mailbox: None,
    }
}

#[test]
fn start_parser_accepts_source_and_config_flags() {
    let action = parse(&[
        "start", "web", "--image", "nginx", "--cpus", "2", "--memory", "512M",
    ])
    .expect("parse start with flags");
    let MachineAction::Start(cmd) = action else {
        panic!("expected start action");
    };
    assert_eq!(cmd.names, vec!["web"]);
    assert_eq!(cmd.create_flags.image.as_deref(), Some("nginx"));
    assert_eq!(cmd.create_flags.cpus, Some(2));
    assert_eq!(cmd.create_flags.memory.as_deref(), Some("512M"));
}

#[test]
fn start_parser_rejects_image_and_manifest_together() {
    let err = parse(&["start", "web", "--image", "nginx", "--manifest", "mvm.toml"])
        .expect_err("image and manifest must conflict");
    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
}

/// `machine start --manifest` records the declared host names in the spec it
/// would create and hands the declarations on; with no source it leaves the
/// machine's attachments alone.
#[test]
fn start_resolver_carries_declared_volumes() {
    let _state = IsolatedMachineState::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest = declared_volume_manifest(dir.path());
    let args = start_args_with_create_flags(
        "web",
        MachineStartCreateFlags {
            manifest: Some(manifest.display().to_string()),
            ..MachineStartCreateFlags::default()
        },
    );
    let (spec, _, declared) = super::lifecycle::resolve_start_spec(&args).expect("resolve");
    assert_eq!(spec.declared_volumes, ["web_data"]);
    assert_eq!(declared.expect("a source").len(), 1);

    save_machine_spec(&spec, false).expect("save");
    let plain = start_args_with_create_flags("web", MachineStartCreateFlags::default());
    let (_, _, declared) = super::lifecycle::resolve_start_spec(&plain).expect("reuse");
    assert!(declared.is_none());
}

#[test]
fn start_resolver_creates_missing_machine_when_source_given() {
    let _state = IsolatedMachineState::new();
    let args = start_args_with_create_flags(
        "web",
        MachineStartCreateFlags {
            gpu: false,
            gpu_device: None,
            image: Some("nginx".to_string()),
            cpus: Some(2),
            memory: Some("512M".to_string()),
            ..MachineStartCreateFlags::default()
        },
    );
    let (spec, action, _) = super::lifecycle::resolve_start_spec(&args).expect("create on start");
    assert_eq!(action, super::SpecReconcile::Create);
    assert_eq!(spec.name, "web");
    assert_eq!(spec.image.as_deref(), Some("nginx"));
    assert_eq!(spec.cpus, 2);
    assert_eq!(spec.memory, "512M");
}

#[test]
fn start_resolver_reuses_existing_machine_without_source_flags() {
    let _state = IsolatedMachineState::new();
    let existing = spec_fixture("web");
    save_machine_spec(&existing, false).expect("save existing");
    let args = start_args_with_create_flags("web", MachineStartCreateFlags::default());
    let (spec, action, _) = super::lifecycle::resolve_start_spec(&args).expect("reuse existing");
    assert_eq!(action, super::SpecReconcile::Reuse);
    assert_eq!(spec, existing);
}

#[test]
fn start_resolver_errors_when_missing_and_no_source() {
    let _state = IsolatedMachineState::new();
    let args = start_args_with_create_flags("web", MachineStartCreateFlags::default());
    let err = super::lifecycle::resolve_start_spec(&args).expect_err("missing machine errors");
    let msg = err.to_string();
    assert!(msg.contains("does not exist"), "msg: {msg}");
    assert!(msg.contains("--image"), "msg: {msg}");
}

#[test]
fn start_resolver_errors_on_changed_config_without_force() {
    let _state = IsolatedMachineState::new();
    let existing = spec_fixture("web");
    save_machine_spec(&existing, false).expect("save existing");
    let args = start_args_with_create_flags(
        "web",
        MachineStartCreateFlags {
            gpu: false,
            gpu_device: None,
            image: Some("ubuntu:24.04".to_string()),
            ..MachineStartCreateFlags::default()
        },
    );
    let err = super::lifecycle::resolve_start_spec(&args)
        .expect_err("changed config without force errors");
    assert!(err.to_string().contains("different config"), "msg: {err}");
}

#[test]
fn start_resolver_recreates_with_force() {
    let _state = IsolatedMachineState::new();
    let existing = spec_fixture("web");
    save_machine_spec(&existing, false).expect("save existing");
    let args = start_args_with_create_flags(
        "web",
        MachineStartCreateFlags {
            gpu: false,
            gpu_device: None,
            image: Some("ubuntu:24.04".to_string()),
            force: true,
            ..MachineStartCreateFlags::default()
        },
    );
    let (spec, action, _) = super::lifecycle::resolve_start_spec(&args).expect("force recreate");
    match action {
        super::SpecReconcile::Recreate { changed } => {
            assert!(changed.contains("source"), "changed: {changed}");
        }
        other => panic!("expected Recreate, got {other:?}"),
    }
    assert_eq!(spec.image.as_deref(), Some("ubuntu:24.04"));
}

/// An unlocked managed block volume named `state`, registered read-write
/// against `machine`. Registered before the machine has a spec, so no profile
/// is applied until the machine starts.
/// Registers a 3 MiB managed volume: the smallest the ext4 layout accepts, and
/// every lifecycle step encrypts the whole image with an unoptimised cipher.
fn register_writable_state_volume(machine: &str) {
    use mvm_client::volume::{CreateBlockVolumeRequest, LocalVolumeService, VolumeService as _};
    let volumes =
        LocalVolumeService::with_host_encryption_probe(mvm_client::volume::probe_from_fn(|_| {
            Ok(())
        }));
    volumes
        .create_block_volume(
            &CreateBlockVolumeRequest::builder("state")
                .expect("volume name")
                .capacity_mib(3)
                .build()
                .expect("create request"),
        )
        .expect("create volume");
    volumes.unlock_volume("state").expect("unlock");
    crate::commands::vm::volume::mount(machine, "state", None, "/data/state", true)
        .expect("a machine with no spec yet takes the registration");
}

/// `machine start` leases a writable registered volume under the profile the
/// machine's spec names, exactly where a writable `--mount` disk image is
/// accepted: `standard`, `dev` and `permissive` take it, `restrictive` and a
/// name that is not a profile do not.
#[test]
fn machine_start_leases_a_writable_registered_volume_under_the_spec_profile() {
    use mvm_client::launch::machine_start::StartHost as _;

    let _state = IsolatedMachineState::new();
    register_writable_state_volume("web");
    for profile in ["standard", "dev", "permissive"] {
        let mut spec = spec_fixture("web");
        spec.profile = profile.to_string();
        let prepared = super::lifecycle::CliStartHost::for_spec(&spec, false)
            .prepare_volumes("web", &[])
            .unwrap_or_else(|e| panic!("{profile}: {e:#}"));
        assert_eq!(prepared.volumes.len(), 1, "{profile}");
        assert_eq!(prepared.volumes[0].guest, "/data/state");
        assert!(!prepared.volumes[0].read_only, "{profile}");
        // Dropped uncommitted, so the next profile can take the lease.
    }
    for (profile, named) in [
        ("restrictive", "profile \"restrictive\""),
        ("dev-mode", "no recognised profile"),
    ] {
        let mut spec = spec_fixture("web");
        spec.profile = profile.to_string();
        let message = match super::lifecycle::CliStartHost::for_spec(&spec, false)
            .prepare_volumes("web", &[])
        {
            Ok(_) => panic!("{profile} must refuse a writable registered volume"),
            Err(error) => format!("{error:#}"),
        };
        assert!(message.contains("does not permit writable"), "{message}");
        assert!(message.contains(named), "{message}");
    }
}

/// `machine start` unlocks a locked volume the spec declares, and only that
/// one: the same volume attached by hand keeps refusing while locked. A failed
/// launch (here, the dropped uncommitted lease) seals it again.
#[test]
fn machine_start_unlocks_only_declared_volumes_just_in_time() {
    use mvm_client::launch::machine_start::StartHost as _;
    use mvm_client::volume::{EncryptionState, LocalVolumeService, VolumeService as _};

    let _state = IsolatedMachineState::new();
    register_writable_state_volume("web");
    let volumes =
        LocalVolumeService::with_host_encryption_probe(mvm_client::volume::probe_from_fn(|_| {
            Ok(())
        }));
    volumes.lock_volume("state").expect("seal");
    let encryption = || {
        volumes
            .describe_volume("state")
            .expect("describe")
            .encryption
    };
    assert_eq!(encryption(), EncryptionState::Locked);

    let mut spec = spec_fixture("web");
    spec.profile = "dev".to_string();
    let message =
        match super::lifecycle::CliStartHost::for_spec(&spec, false).prepare_volumes("web", &[]) {
            Ok(_) => panic!("a hand-attached locked volume must refuse"),
            Err(error) => format!("{error:#}"),
        };
    assert!(message.contains("is locked"), "{message}");

    spec.declared_volumes = vec!["state".to_string()];
    let prepared = super::lifecycle::CliStartHost::for_spec(&spec, false)
        .prepare_volumes("web", &[])
        .expect("declared volume unlocks just in time");
    assert_eq!(prepared.volumes.len(), 1);
    assert_eq!(encryption(), EncryptionState::Unlocked);
    drop(prepared);
    assert_eq!(
        encryption(),
        EncryptionState::Locked,
        "an uncommitted launch seals it again"
    );
}

/// A registration against a machine that already has a spec is checked
/// against that spec's profile, so `restrictive` refuses `--rw` at
/// registration rather than at the next start. Read-only stays accepted, and
/// a `standard` machine takes the writable registration.
#[test]
fn a_writable_registration_against_a_restrictive_machine_is_refused_up_front() {
    use mvm_client::volume::{CreateBlockVolumeRequest, LocalVolumeService, VolumeService as _};

    let _state = IsolatedMachineState::new();
    let volumes =
        LocalVolumeService::with_host_encryption_probe(mvm_client::volume::probe_from_fn(|_| {
            Ok(())
        }));
    volumes
        .create_block_volume(
            &CreateBlockVolumeRequest::builder("state")
                .expect("volume name")
                .capacity_mib(3)
                .build()
                .expect("create request"),
        )
        .expect("create volume");
    volumes.unlock_volume("state").expect("unlock");
    let mut restrictive = spec_fixture("locked");
    restrictive.profile = "restrictive".to_string();
    save_machine_spec(&restrictive, false).expect("save restrictive spec");
    save_machine_spec(&spec_fixture("open"), false).expect("save standard spec");

    let message = format!(
        "{:#}",
        crate::commands::vm::volume::mount("locked", "state", None, "/data/state", true)
            .expect_err("restrictive refuses a writable registration")
    );
    assert!(message.contains("does not permit writable"), "{message}");
    assert!(message.contains("profile \"restrictive\""), "{message}");
    assert!(volumes.list_attachments("locked").expect("list").is_empty());

    crate::commands::vm::volume::mount("locked", "state", None, "/data/ro", false)
        .expect("restrictive still takes a read-only registration");
    crate::commands::vm::volume::mount("open", "state", None, "/data/state", true)
        .expect("standard takes a writable registration");
}

/// One project, three verbs, one allow-list: the `[network] allow_hosts` and
/// `[policy]` of an `mvm.toml` reach `run`, `machine run` and `machine create`
/// through the same resolution and fold, alongside the same `--allow-host`.
#[test]
fn a_projects_allow_list_takes_effect_through_every_verb() {
    let home = tempfile::tempdir().expect("scratch mvm home");
    let mut env = mvm_core::util::test_env::TestEnv::new();
    env.isolate_mvm_home(home.path());
    let project = tempfile::tempdir().expect("project dir");
    std::fs::write(
        project.path().join("mvm.toml"),
        "image = \"alpine:3.20\"\n[network]\nallow_hosts = [\"api.example.com\"]\n\
         [policy]\nprofile = \"dev-network\"\n",
    )
    .expect("manifest");
    let manifest = project.path().join("mvm.toml").display().to_string();
    let sorted = |mut hosts: Vec<String>| {
        hosts.sort();
        hosts
    };

    let mut run = crate::commands::vm::exec::RunArgs {
        manifest: Some(manifest.clone()),
        allow_host: vec!["extra.test".into()],
        ..crate::commands::vm::exec::RunArgs::default()
    };
    crate::commands::vm::run_policy::apply_run_policy(&mut run).expect("run resolves");
    let through_run = sorted(run.allow_host);

    let machine_run = match parse_owned(&[
        "run".to_string(),
        "--manifest".to_string(),
        manifest.clone(),
        "--allow-host".to_string(),
        "extra.test".to_string(),
        "--".to_string(),
        "true".to_string(),
    ])
    .expect("machine run parses")
    {
        MachineAction::Run(args) => args,
        other => panic!("expected run action, got {other:?}"),
    };
    let mut machine_run = machine_run.run;
    crate::commands::vm::run_policy::apply_run_policy(&mut machine_run)
        .expect("machine run resolves");
    let through_machine_run = sorted(machine_run.allow_host);

    let create = match parse_owned(&[
        "create".to_string(),
        "uniform".to_string(),
        "--manifest".to_string(),
        manifest,
        "--allow-host".to_string(),
        "extra.test".to_string(),
    ])
    .expect("create parses")
    {
        MachineAction::Create(args) => args,
        other => panic!("expected create action, got {other:?}"),
    };
    let through_create = sorted(
        create
            .into_spec()
            .map(|(spec, _)| spec)
            .expect("spec")
            .allow_host,
    );

    assert!(
        through_run.contains(&"api.example.com:443".to_string()),
        "{through_run:?}"
    );
    assert!(
        through_run.contains(&"pypi.org:443".to_string()),
        "{through_run:?}"
    );
    assert!(
        through_run.contains(&"extra.test:443".to_string()),
        "{through_run:?}"
    );
    assert_eq!(through_run, through_machine_run);
    assert_eq!(through_run, through_create);
}

/// `--attach` dispatches into a machine that is already running, so it boots
/// nothing and has no source to infer. Inferring one anyway turned an attach
/// started from a Rust checkout into an OCI `rust:1-alpine` boot, which
/// `--entrypoint` then refused.
#[test]
fn an_attached_entrypoint_infers_no_boot_source() {
    use crate::commands::vm::exec::Inference;
    let attach = parse_run(&[
        "run",
        "--entrypoint",
        "--attach",
        "--name",
        "web",
        "--stdin",
        "/tmp/script.sh",
    ])
    .expect("attach parses");
    assert_eq!(attach.source_inference(), Inference::ExplicitOnly);

    let detached = parse_run(&["run", "--image", "alpine", "-d"]).expect("detach parses");
    assert_eq!(detached.source_inference(), Inference::ExplicitOnly);

    let transient = parse_run(&["run", "--", "true"]).expect("transient run parses");
    assert_eq!(transient.source_inference(), Inference::Enabled);
}

#[test]
fn a_mailbox_id_is_accepted_on_run_and_absent_by_default() {
    let id = "ab".repeat(32);
    let run =
        parse_run(&["run", "--image", "alpine", "--mailbox", &id]).expect("run accepts --mailbox");
    assert_eq!(run.run.mailbox.as_deref(), Some(id.as_str()));
    let plain = parse_run(&["run", "--image", "alpine"]).expect("plain run parses");
    assert!(plain.run.mailbox.is_none());
}

/// The detached path boots under the grant `--mailbox` names, and under none
/// without it: the grant used to be dropped on the way to the persistent boot.
#[test]
fn a_detached_machine_start_carries_the_mailbox_grant() {
    let home = tempfile::tempdir().unwrap();
    let mut env = mvm_core::util::test_env::TestEnv::new();
    env.isolate_mvm_home(home.path());
    let id = "ab".repeat(32);
    let granted = parse_run(&["run", "--image", "alpine", "-d", "--mailbox", &id]).unwrap();
    let start = runtime::start_args_with_grant(&granted, "vm").unwrap();
    let grant = start.mailbox.expect("the grant reaches the start");
    assert_eq!(grant.mailbox.as_bytes(), &[0xab; 32]);
    let plain = parse_run(&["run", "--image", "alpine", "-d"]).unwrap();
    assert!(
        runtime::start_args_with_grant(&plain, "vm")
            .unwrap()
            .mailbox
            .is_none()
    );
}
