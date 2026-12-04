//! `mvmctl` CLI flag contract tests — fast, no VM boot required.

use assert_cmd::cargo::CommandCargoExt;
use std::process::Command;

#[test]
fn policy_coordinator_observation_does_not_initialize_state() {
    let directory = tempfile::tempdir().expect("isolated coordinator home");
    for json in [false, true] {
        let home = directory
            .path()
            .join(if json { "absent-json" } else { "absent-text" });
        let output = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
            .env("MVM_HOME", &home)
            .env("HOME", &home)
            .env("PATH", directory.path())
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("XDG_RUNTIME_DIR")
            .args(["policy", "coordinator"])
            .args(json.then_some("--json"))
            .output()
            .expect("observe an absent coordinator home");
        assert!(!output.status.success(), "an absent home must refuse");
        assert!(
            output.stdout.is_empty(),
            "refusal must not report an identity"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("canonicalizing MVM home"),
            "observation must refuse the absent home without initializing it: {stderr}"
        );
        assert!(!home.exists(), "observation must not create runtime state");
    }
}

#[test]
fn audit_consistency_real_commands_generate_verify_and_refuse_rollback() {
    use mvm_client::audit::chain::{
        merkle::sign_root_in,
        supervisor::{AuditSigner, FileAuditSigner, PlanAuditEntry},
    };
    use rand::Rng;
    use std::collections::BTreeMap;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let audit = home.join("audit");
    std::fs::create_dir_all(&audit).unwrap();
    let mut seed = [0; 32];
    rand::rng().fill_bytes(&mut seed);
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let signer = FileAuditSigner::open(key.clone(), &audit).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let old_path = dir.path().join("saved.json");
    let new_path = dir.path().join("candidate.json");
    for i in 0..4 {
        rt.block_on(signer.sign_and_emit(&PlanAuditEntry {
            timestamp: mvm_core::util::time::utc_timestamp_now(),
            tenant: mvm_core::plan::TenantId("local".into()),
            plan_id: mvm_core::plan::PlanId(format!("plan-{i}")),
            plan_version: 1,
            bundle_id: None,
            bundle_version: None,
            image_name: "fixture".into(),
            image_sha256: "abc".into(),
            event: "fixture".into(),
            caller_commitment: None,
            labels: BTreeMap::new(),
        }))
        .unwrap();
        if i == 1 || i == 3 {
            let root = sign_root_in(&audit, "local", &key).unwrap();
            std::fs::write(
                if i == 1 { &old_path } else { &new_path },
                serde_json::to_vec(&root).unwrap(),
            )
            .unwrap();
        }
    }
    drop(signer);
    let pubkey = dir.path().join("trusted.pub");
    std::fs::write(&pubkey, key.verifying_key().as_bytes()).unwrap();
    let proof_path = dir.path().join("proof.json");
    for verb in ["prove-consistency", "verify-consistency"] {
        let empty_home = dir.path().join(format!("empty-{verb}"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mvmctl"));
        cmd.env("MVM_HOME", &empty_home)
            .env("HOME", dir.path())
            .args(["trust", "audit", verb])
            .arg("--old-root")
            .arg(&old_path)
            .arg("--new-root")
            .arg(&new_path);
        if verb == "verify-consistency" {
            cmd.arg("--proof").arg(&proof_path);
        }
        let missing_default = cmd.output().unwrap();
        assert!(!missing_default.status.success());
        assert!(
            String::from_utf8_lossy(&missing_default.stderr).contains("pubkey"),
            "{}",
            String::from_utf8_lossy(&missing_default.stderr),
        );
        assert!(
            !empty_home.exists(),
            "missing default key must not initialize state"
        );
    }
    let command = |verb: &str, old: &std::path::Path, new: &std::path::Path| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mvmctl"));
        cmd.env("MVM_HOME", &home)
            .env("HOME", dir.path())
            .args(["trust", "audit", verb])
            .arg("--old-root")
            .arg(old)
            .arg("--new-root")
            .arg(new)
            .arg("--pubkey")
            .arg(&pubkey)
            .args(["--tenant", "local"]);
        cmd
    };
    let generated = command("prove-consistency", &old_path, &new_path)
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let mut proof: mvm_contract::merkle::ConsistencyProof =
        serde_json::from_slice(&generated.stdout).unwrap();
    assert_eq!(proof.old_size, 2);
    assert_eq!(
        proof.new_size, 4,
        "proof generation must not append command audit events"
    );
    assert_eq!(
        mvm_client::audit::chain::merkle::read_leaves(&audit, "local", &key.verifying_key())
            .unwrap()
            .len(),
        4,
    );
    assert!(
        !home.join("keys").exists(),
        "proof generation must not initialize keys"
    );
    std::fs::write(&proof_path, &generated.stdout).unwrap();
    std::fs::remove_dir_all(&audit).unwrap();
    let verified = command("verify-consistency", &old_path, &new_path)
        .arg("--proof")
        .arg(&proof_path)
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(
        !audit.exists(),
        "offline verification must not initialize the audit store"
    );
    assert!(
        !home.join("keys").exists(),
        "verification must not initialize signing keys"
    );
    std::mem::swap(&mut proof.old_size, &mut proof.new_size);
    std::mem::swap(&mut proof.old_root, &mut proof.new_root);
    std::fs::write(&proof_path, serde_json::to_vec(&proof).unwrap()).unwrap();
    let refused = command("verify-consistency", &new_path, &old_path)
        .arg("--proof")
        .arg(&proof_path)
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("consistency"));
}

#[test]
fn actor_launch_help_requires_a_manifest_without_initializing_workflow_state() {
    let home = tempfile::tempdir().expect("isolated CLI home");
    let state = home.path().join("state");
    let help = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", &state)
        .env("HOME", home.path())
        .args(["actor", "launch", "--help"])
        .output()
        .expect("actor launch help");
    assert!(
        help.status.success(),
        "{}",
        String::from_utf8_lossy(&help.stderr)
    );
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("<MANIFEST>"), "{stdout}");
    assert!(stdout.contains("--json"), "{stdout}");
    assert!(!state.join("actors").exists());
    let missing = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", &state)
        .env("HOME", home.path())
        .args(["actor", "launch"])
        .output()
        .expect("missing actor manifest");
    assert!(!missing.status.success());
    assert!(!state.join("actors").exists());
}

#[test]
fn config_file_is_global_and_malformed_file_fails_before_command_dispatch() {
    let home = tempfile::tempdir().expect("isolated CLI home");
    let path = home.path().join("options.toml");
    std::fs::write(&path, "[commands.doctor]\nunknown-option = true\n").unwrap();
    let help = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["machine", "run", "--help"])
        .output()
        .expect("machine help");
    assert!(
        help.status.success(),
        "{}",
        String::from_utf8_lossy(&help.stderr)
    );
    assert!(String::from_utf8_lossy(&help.stdout).contains("--config-file"));

    let result = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .args(["doctor", "--config-file", path.to_str().unwrap()])
        .output()
        .expect("invalid config must be refused");
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unknown option"));

    let relative = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .current_dir(home.path())
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .args(["doctor", "--config-file", "options.toml"])
        .output()
        .expect("read relative config path");
    assert!(!relative.status.success());
    assert!(String::from_utf8_lossy(&relative.stderr).contains("unknown option"));
}

#[test]
fn dry_run_uses_ordered_option_sources_without_booting() {
    let home = tempfile::tempdir().expect("isolated CLI home");
    let first = home.path().join("first.toml");
    let second = home.path().join("second.json");
    std::fs::write(
        &first,
        "[commands.run]\nprofile = 'standard'\nallow-host = ['first.example:443']\n",
    )
    .unwrap();
    std::fs::write(
        &second,
        r#"{"commands":{"run":{"profile":"dev","allow-host":["second.example:443"]}}}"#,
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .env("MVMCTL_RUN_PROFILE", "restrictive")
        .env("MVMCTL_RUN_ALLOW_HOST", "env.example:443")
        .args([
            "--config-file",
            first.to_str().unwrap(),
            "--config-file",
            second.to_str().unwrap(),
            "run",
            "--no-detect",
            "--dry-run",
            "--allow-host",
            "flag.example:443",
            "--",
            "/bin/true",
        ])
        .output()
        .expect("dry-run with layered options");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("no VM will be booted"), "{stdout}");
    assert!(stdout.contains("profile: dev"), "{stdout}");
    // NetworkPolicy renders its allow-list canonically, independently of the
    // option sources' append order (which the parser tests assert directly).
    assert!(
        stdout.contains(
            "network: allow-list:env.example:443,first.example:443,flag.example:443,second.example:443"
        ),
        "{stdout}"
    );

    let explicit = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .env("MVMCTL_RUN_PROFILE", "restrictive")
        .args([
            "--config-file",
            second.to_str().unwrap(),
            "run",
            "--no-detect",
            "--dry-run",
            "--profile",
            "standard",
            "--",
            "/bin/true",
        ])
        .output()
        .expect("explicit profile wins over config");
    assert!(
        explicit.status.success(),
        "{}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    assert!(
        String::from_utf8_lossy(&explicit.stdout).contains("profile: standard"),
        "{}",
        String::from_utf8_lossy(&explicit.stdout)
    );
}

#[test]
fn ops_config_show_redacts_proxy_credentials_without_rewriting_config() {
    let home = tempfile::tempdir().unwrap();
    let config_dir = home.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let path = config_dir.join("config.toml");
    let raw = "[egress_proxy]\nhttps = 'http://username-token:password-token@proxy.corp:3128'\nhttp = 'invalid username-token:password-token'\n";
    std::fs::write(&path, raw).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .args(["ops", "config", "show"])
        .output()
        .expect("show isolated config");
    assert!(out.status.success());
    for bytes in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains("username-token"));
        assert!(!text.contains("password-token"));
    }
    let shown: mvm_core::user_config::MvmConfig =
        toml::from_str(std::str::from_utf8(&out.stdout).unwrap()).unwrap();
    assert_eq!(
        shown.egress_proxy.unwrap().https.as_deref(),
        Some("<redacted>")
    );
    assert_eq!(std::fs::read_to_string(path).unwrap(), raw);
}

#[test]
fn caller_identity_help_exposes_explicit_enrollment_and_read_only_show() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["env", "caller-identity", "--help"])
        .output()
        .expect("run caller identity help");
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("enroll"), "{help}");
    assert!(help.contains("show"), "{help}");
}

#[test]
fn topology_admit_help_names_the_witness_and_what_admission_refuses() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["help", "topology", "admit"])
        .output()
        .expect("run topology admit help");
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "MVM_AUDIT_WITNESS",
        "--tenant",
        "--backend",
        "--json",
        "libkrun",
    ] {
        assert!(help.contains(needle), "{needle}: {help}");
    }
}

#[test]
fn caller_identity_show_does_not_create_state() {
    let temp = tempfile::tempdir().expect("isolated caller identity home");
    let home = temp.path().join("absent");
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", &home)
        .env("HOME", temp.path())
        .args(["env", "caller-identity", "show"])
        .output()
        .expect("read missing caller identity");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("explicitly run"), "{stderr}");
    assert!(!home.exists(), "show created state");
}

#[test]
fn legacy_build_verbs_are_removed() {
    for args in [
        &["pack", "build", "--help"][..],
        &["bundle", "build", "--help"],
        &["bundle", "export", "--help"],
        &["artifact", "pack", "--help"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
            .args(args)
            .output()
            .expect("run removed build verb");
        assert!(!out.status.success(), "{args:?} unexpectedly parsed");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unrecognized subcommand"),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn internal_template_export_is_callable_but_hidden_from_dev_help() {
    let direct = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["dev", "export-template", "--help"])
        .output()
        .expect("run internal template exporter help");
    assert!(direct.status.success());

    let group = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["dev", "--help"])
        .output()
        .expect("run dev help");
    assert!(group.status.success());
    assert!(
        !String::from_utf8_lossy(&group.stdout).contains("export-template"),
        "internal fixture command must stay out of user-facing help"
    );
}

#[test]
fn build_help_advertises_every_workload_source_and_image_control() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["build", "--help"])
        .output()
        .expect("run build help");
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    let normalized = help.to_ascii_lowercase();
    for source in ["pack", "manifest", "flake", "sdk", "image"] {
        assert!(
            normalized.contains(source),
            "build help missing {source}:\n{help}"
        );
    }
    for flag in [
        "--arch",
        "--production",
        "--debug-out",
        "--input-observation",
    ] {
        assert!(help.contains(flag), "build help missing {flag}:\n{help}");
    }
    assert!(
        !help.contains("--yocto-"),
        "Yocto inputs belong in the pack spec"
    );
}

#[test]
fn yocto_pack_selects_its_producer_from_the_spec_before_reading_a_nix_lock() {
    let home = tempfile::tempdir().unwrap();
    let mut spec: serde_json::Value =
        serde_json::from_str(include_str!("../examples/yocto/pack.json")).unwrap();
    spec["target"] = serde_json::json!(if cfg!(target_arch = "aarch64") {
        "aarch64-linux"
    } else {
        "x86_64-linux"
    });
    let path = home.path().join("pack.json");
    std::fs::write(&path, serde_json::to_vec(&spec).unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .arg("build")
        .arg(&path)
        .arg("--out")
        .arg(home.path().join("hello.mvmpkg"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("Yocto input manifest"), "{error}");
    assert!(!error.contains("pack lock"), "{error}");
    assert!(!home.path().join("hello.mvmpkg").exists());
}

#[test]
fn env_verify_runtime_missing_proof_emits_no_success_json() {
    let directory = tempfile::tempdir().expect("runtime verifier input directory");
    let config = directory.path().join("launch.json");
    std::fs::write(&config, b"{}").expect("write missing-proof config");
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["env", "verify-runtime", "--config"])
        .arg(config)
        .args(["--version", "1.2.3", "--arch", "x86_64", "--json"])
        .output()
        .expect("run runtime verifier without proof");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("runtime_release_proof is required"),
        "{stderr}"
    );
}

#[test]
fn env_verify_runtime_help_and_parser_require_explicit_release_inputs() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["env", "verify-runtime", "--help"])
        .output()
        .expect("run runtime verifier help");
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in ["--config", "--version", "--arch", "--json"] {
        assert!(help.contains(flag), "{help}");
    }
    for missing in ["--config", "--version", "--arch", "--json"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mvmctl"));
        command.args(["env", "verify-runtime"]);
        for (flag, value) in [
            ("--config", Some("/does/not/exist.json")),
            ("--version", Some("1.2.3")),
            ("--arch", Some("x86_64")),
            ("--json", None),
        ] {
            if flag != missing {
                command.arg(flag);
                if let Some(value) = value {
                    command.arg(value);
                }
            }
        }
        let out = command.output().expect("run incomplete runtime verifier");
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(missing), "{stderr}");
    }
}

#[test]
fn build_compile_help_advertises_pinned_publication_input() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["dev", "compile", "--help"])
        .output()
        .expect("run dev compile help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--mvm-revision"), "{stdout}");
    assert!(stdout.contains("COMMIT"), "{stdout}");
}

#[test]
fn build_compile_rejects_invalid_pin_before_reading_source() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args([
            "dev",
            "compile",
            "/does/not/exist.py",
            "--mvm-revision",
            "main",
        ])
        .output()
        .expect("run dev compile with invalid revision");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("40-character hexadecimal"), "{stderr}");
    assert!(!stderr.contains("does/not/exist.py"), "{stderr}");
}

#[test]
fn machine_workspace_apply_verbs_are_discoverable() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["machine", "--help"])
        .output()
        .expect("run machine help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for verb in ["apply", "undo", "redo"] {
        assert!(
            stdout
                .lines()
                .any(|line| line.split_whitespace().next() == Some(verb)),
            "machine help missing {verb}: {stdout}"
        );
    }
}

#[test]
fn build_refuses_an_allow_flag_without_a_posture() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["build", ".", "--allow-egress"])
        .output()
        .expect("run build");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--posture"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn machine_check_artifact_help_names_bundle_verification_controls() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["machine", "check-artifact", "--help"])
        .output()
        .expect("run machine check-artifact help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for expected in [".mvmpkg", "--trust-store", "--backend"] {
        assert!(
            stdout.contains(expected),
            "help missing {expected}: {stdout}"
        );
    }
}

/// `mvmctl <argv>`'s stdout with runs of whitespace collapsed to one space.
fn help_text(argv: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(argv)
        .output()
        .expect("run mvmctl help");
    assert!(
        out.status.success(),
        "help must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn dev_help_lists_every_contributor_subcommand() {
    let help = help_text(&["dev", "--help"]);
    for command in [
        "compile",
        "validate",
        "kernel",
        "runtime-overlay",
        "sdk-sidecar",
        "address",
        "image-set",
        "guest-bins",
    ] {
        assert!(help.contains(command), "dev help missing {command}: {help}");
    }
}

#[test]
fn build_help_advertises_source_detection_and_export_controls() {
    let help = help_text(&["build", "--help"]);
    for expected in [
        "SOURCE",
        "--out",
        "--from",
        "--flake",
        "--label",
        "--posture",
        "--environment",
        "--health-timeout",
        "--input-observation",
    ] {
        assert!(
            help.contains(expected),
            "build help missing {expected}: {help}"
        );
    }
    assert!(
        !help.contains("--yocto-"),
        "Yocto inputs belong in the pack spec"
    );
}

#[test]
fn build_rejects_an_ambiguous_source_before_building() {
    let source = tempfile::tempdir().expect("create source directory");
    std::fs::write(source.path().join("mvm.toml"), "schema_version = 1\n")
        .expect("write manifest marker");
    std::fs::write(source.path().join("flake.nix"), "{ outputs = _: {}; }\n")
        .expect("write flake marker");
    let state = tempfile::tempdir().expect("create isolated state");
    let output = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("HOME", state.path())
        .env("MVM_HOME", state.path())
        .args(["build"])
        .arg(source.path())
        .output()
        .expect("run build source detection");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ambiguous source"), "{stderr}");
    assert!(stderr.contains("--from manifest|flake"), "{stderr}");
}

/// `dev guest-bins` produces mvmctl's guest-runtime archive; its help names
/// the output directory, the per-architecture selector, and whose archive it
/// is, and its long help says mvm-images is not a consumer.
#[test]
fn build_guest_bins_help_names_output_and_arch_controls() {
    let short = help_text(&["dev", "guest-bins", "--help"]);
    for expected in [
        "--out",
        "--arch",
        "--check-release-archive",
        "mvm-guest-bins-v",
        "mvmctl's guest-runtime archive",
    ] {
        assert!(short.contains(expected), "help missing {expected}: {short}");
    }
    let long = help_text(&["help", "dev", "guest-bins"]);
    assert!(
        long.contains("Its consumer is mvmctl; mvm-images does not consume it"),
        "{long}"
    );
}

#[test]
fn build_guest_bins_archive_check_is_read_only_and_rejects_build_controls() {
    let directory = tempfile::tempdir().expect("archive check directory");
    let home = directory.path().join("state");
    let missing = directory.path().join("missing.tar.gz");
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("HOME", &home)
        .env("MVM_HOME", &home)
        .current_dir(directory.path())
        .args(["dev", "guest-bins", "--check-release-archive"])
        .arg(&missing)
        .output()
        .expect("check a missing archive outside a source checkout");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("checking the original release runtime archive"),
        "{stderr}"
    );
    assert!(!home.join("cache").exists());
    assert!(!home.join("vms").exists());
    assert!(
        !home.exists(),
        "archive inspection must not create host state"
    );
    for control in [vec!["--out", "output"], vec!["--arch", "x86_64"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
            .args(["dev", "guest-bins", "--check-release-archive"])
            .arg(&missing)
            .args(&control)
            .output()
            .expect("reject build controls in archive checking mode");
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used"));
    }
}

/// An unknown architecture is a parse error, not a silent fallback to the
/// host's: a published artifact must carry exactly what was asked for.
#[test]
fn build_guest_bins_rejects_an_unknown_arch() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["dev", "guest-bins", "--arch", "riscv64"])
        .output()
        .expect("run dev guest-bins with a bad arch");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("riscv64"),
        "the refusal names the bad value: {stderr}"
    );
}

#[test]
fn ops_mcp_help_advertises_the_stdio_transport() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["ops", "mcp", "--help"])
        .output()
        .expect("run mvmctl ops mcp --help");
    assert!(
        out.status.success(),
        "mcp help must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("stdio"));
}

/// The README's persistent-machine form uses a positional name. Creating the
/// spec is host-only and must succeed without booting or contacting a VM.
#[test]
fn machine_create_readme_form_persists_the_named_spec() {
    let mvm_home = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", mvm_home.path())
        .env("HOME", mvm_home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args([
            "machine", "create", "web", "--image", "nginx", "--cpus", "2", "--memory", "512M",
            "--json",
        ])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "README machine create command must succeed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let spec: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("machine create --json emits a machine spec");
    assert_eq!(spec["name"], "web");
    assert_eq!(spec["image"], "nginx");
    assert_eq!(spec["cpus"], 2);
    assert_eq!(spec["memory"], "512M");
}

#[test]
fn checkpoint_ls_json_preserves_complete_and_legacy_catalog_metadata() {
    let home = tempfile::tempdir().expect("isolated checkpoint home");
    let list = || {
        let output = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
            .env("MVM_HOME", home.path())
            .env("HOME", home.path())
            .env("MVM_NO_AUTO_DEV", "1")
            .args(["machine", "checkpoint", "ls", "--json"])
            .output()
            .expect("run documented checkpoint ls command");
        assert!(
            output.status.success(),
            "checkpoint ls --json failed; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .expect("checkpoint ls --json emits only catalog JSON")
    };
    assert_eq!(list(), serde_json::json!([]), "missing catalog is empty");

    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/checkpoint/catalog.json"))
            .expect("shared checkpoint catalog fixture");
    for record in fixture.as_array().expect("catalog records").iter().rev() {
        let directory = home
            .path()
            .join("checkpoints")
            .join(record["id"].as_str().expect("checkpoint id"));
        std::fs::create_dir_all(&directory).expect("checkpoint directory");
        std::fs::write(
            directory.join("meta.json"),
            serde_json::to_vec(record).expect("serialize fixture metadata"),
        )
        .expect("write fixture metadata");
    }
    assert_eq!(list(), fixture);
}

/// `deployments ls` inventories the local-first deploy store
/// (`<mvm_home>/deployments/<ir-hash>/deploy.json`) without contacting a
/// control plane, and `--workload` filters to one workload.
#[test]
fn deployments_ls_inventories_local_deploy_store() {
    let mvm_home = tempfile::tempdir().unwrap();
    let record_dir = mvm_home.path().join("deployments").join("aaaa");
    std::fs::create_dir_all(&record_dir).unwrap();
    let hex64 = "ab".repeat(32);
    std::fs::write(
        record_dir.join("deploy.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 2,
            "workload_id": "wl-a",
            "ir_hash": "aaaa",
            "image": {"blake3": hex64, "sha256": hex64, "size_bytes": 3},
            "boot_artifact": {
                "kind": "rootfs.ext4",
                "blake3": hex64,
                "sha256": hex64,
                "size_bytes": 1
            },
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", mvm_home.path())
        .env("HOME", mvm_home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args(["deployments", "ls", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "deployments ls must succeed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("ls --json emits rows");
    assert_eq!(rows.as_array().expect("rows").len(), 1);
    assert_eq!(rows[0]["workload_id"], "wl-a");
    assert_eq!(rows[0]["ir_hash"], "aaaa");

    let filtered = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", mvm_home.path())
        .env("HOME", mvm_home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args(["deployments", "ls", "--workload", "wl-missing", "--json"])
        .output()
        .unwrap();
    assert!(filtered.status.success());
    let rows: serde_json::Value = serde_json::from_slice(&filtered.stdout).unwrap();
    assert_eq!(rows.as_array().expect("rows").len(), 0);
}

/// Regression guard on how `machine run` takes stdin.
///
/// This previously asserted `--stdin` must never appear, because piped stdin
/// is auto-detected from the host TTY state and a flag that only re-stated
/// that was noise. Auto-detection is unchanged and still the default — omit
/// the flag and a pipe is read to the end and sent as one payload.
///
/// The flag is back for the one request auto-detection cannot serve.
/// Streaming stdin into a running workload needs `host.stream.v1` on the
/// signed plan, and a grant inferred from "stdin happens to be a pipe" would
/// not be a grant at all — it would make the input plane's default-deny turn
/// on the shape of the caller's shell. So the property worth locking is not
/// the flag's absence but that the cheap path stayed cheap: streaming is
/// requested explicitly, and everything else still needs no flag.
#[test]
fn machine_run_stdin_is_auto_detected_and_streaming_is_explicit() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["machine", "run", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "machine run --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        help.contains("--stdin"),
        "help must advertise --stdin, which is how streaming is requested:\n{help}"
    );
    assert!(
        help.contains("`-` to stream yours"),
        "the summary must say `-` is the streaming form, since that is the \
         only thing the flag exists to request:\n{help}"
    );
    assert!(
        help.contains("--entrypoint"),
        "help is missing --entrypoint (truncated or empty render):\n{help}"
    );
}

/// `prepare --help` parses and advertises `--dry-run`.
#[test]
fn prepare_help_lists_dry_run_flag() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["prepare", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "prepare --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(
        help.contains("--dry-run"),
        "help is missing --dry-run:\n{help}"
    );
}

/// `prepare --dry-run` parses as a valid invocation (parse-only — this test
/// does not assert on the runtime-pack-cache-dependent output).
#[test]
fn prepare_dry_run_flag_parses() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["prepare", "--dry-run"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "prepare --dry-run must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn explain_help_lists_run_id_and_json() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["explain", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "explain --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(
        help.contains("RUN_ID") || help.contains("run_id") || help.contains("<RUN_ID>"),
        "help is missing the run_id positional:\n{help}"
    );
    assert!(
        help.contains("--tenant"),
        "help is missing --tenant:\n{help}"
    );
    assert!(help.contains("--json"), "help is missing --json:\n{help}");
    assert!(
        help.contains("egress refusals"),
        "help does not say explain reports egress refusals:\n{help}"
    );
}

/// Following a machine's output is where its egress refusals appear live, so
/// the flag that does it says so.
#[test]
fn machine_logs_follow_help_mentions_egress_refusals() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["machine", "logs", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(
        help.contains("Follow output and egress refusals live"),
        "`machine logs --help` does not say --follow shows egress refusals:\n{help}"
    );
}

#[test]
fn explain_with_json_flag_parses() {
    // Parsing only — no audit chain is guaranteed to exist for "local"
    // on a fresh test host, so this asserts argument parsing succeeds
    // rather than a specific exit code.
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["explain", "someid", "--json"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("unrecognized") && !stderr.contains("error: unexpected argument"),
        "explain someid --json must parse cleanly, stderr: {stderr}"
    );
}

#[test]
fn why_help_lists_every_query_and_policy_source() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["why", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--host",
        "--method",
        "--request-path",
        "--path",
        "--secret",
        "--profile",
        "--plan",
        "--project",
        "--json",
    ] {
        assert!(help.contains(flag), "why help is missing {flag}:\n{help}");
    }
    assert!(
        !help.contains("--tool"),
        "why must not advertise tool policy: {help}"
    );
}

#[test]
fn machine_exec_help_omits_declared_tool_option() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["machine", "exec", "--help"])
        .output()
        .expect("machine exec help");
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(!help.contains("--tool"), "machine exec help: {help}");
}

#[test]
fn why_empty_project_answers_default_deny_as_json_without_booting() {
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .args([
            "why",
            "--host",
            "api.example.com",
            "--project",
            project.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "why must not boot or need runtime state: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer["allowed"], false);
    assert_eq!(answer["subject"], "host");
    assert_eq!(answer["value"], "api.example.com:443");
}

#[test]
fn why_discovers_the_project_policy_from_a_nested_directory() {
    let project = tempfile::tempdir().unwrap();
    let nested = project.path().join("src/nested");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(
        project.path().join("mvm.toml"),
        "[network]\nallow_hosts = [\"api.example.com:443\"]\n",
    )
    .unwrap();
    let home = tempfile::tempdir().unwrap();
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .current_dir(&nested)
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .args(["why", "--host", "api.example.com", "--json"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "why must resolve the containing project: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer["allowed"], true);
    assert_eq!(answer["matched"], "network.allow = \"api.example.com:443\"");
}

#[test]
fn why_routed_host_requires_request_context_and_reports_the_matching_rule() {
    let dir = tempfile::tempdir().unwrap();
    let plan = dir.path().join("resolved.json");
    std::fs::write(
        &plan,
        r#"{"policy":{"network":{"allow":["api.example.com:443"],"routes":[{"id":"api","host":"api.example.com","rules":[{"id":"read","method":"GET","path":"/public/**","outcome":"allow"}],"otherwise":"deny","intercept":true}]}}}"#,
    )
    .unwrap();
    let query = |extra: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mvmctl"));
        command
            .env("MVM_HOME", dir.path())
            .env("HOME", dir.path())
            .args(["why", "--host", "api.example.com", "--plan"])
            .arg(&plan);
        command.args(extra).arg("--json");
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    assert_eq!(query(&[])["allowed"], false);
    let allowed = query(&["--method", "GET", "--request-path", "/public/x"]);
    assert_eq!(allowed["allowed"], true);
    assert_eq!(allowed["matched"], "network.routes.api.read");
    assert_eq!(
        query(&["--method", "POST", "--request-path", "/public/x"])["allowed"],
        false
    );
}

/// `pack --help` advertises every pack subcommand.
#[test]
fn pack_help_lists_all_subcommands() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["pack", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    for verb in [
        "ls", "new", "rm", "system", "update", "info", "verify", "lock", "compile", "search",
        "pull", "registry",
    ] {
        assert!(help.contains(verb), "help is missing '{verb}':\n{help}");
    }
}

/// `pack system list --json` parses and exits cleanly on a fresh/empty pack cache.
#[test]
fn pack_list_json_parses_cleanly() {
    let mvm_home = tempfile::tempdir().unwrap();
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .env("MVM_HOME", mvm_home.path())
        .env("HOME", mvm_home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args(["pack", "system", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack system list --json must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let _: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("pack list --json must emit valid JSON");
}

#[test]
fn machine_reconfigure_help_lists_patch_flags() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["machine", "reconfigure", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "machine reconfigure --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    for flag in [
        "--net",
        "--no-net",
        "--allow-host",
        "--cpus",
        "--memory",
        "--mem-initial",
    ] {
        assert!(text.contains(flag), "help missing {flag}");
    }
}

/// Reading a machine's captured console is a host-side operation. It must not
/// depend on the Linux builder/dev VM being available on macOS.
#[test]
fn machine_logs_reads_host_state_without_dev_vm() {
    let mvm_home = tempfile::tempdir().unwrap();
    let state_dir = mvm_core::config::vm_state_dir_at(mvm_home.path(), "log-test");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(
        state_dir.join("console.log"),
        "old line\nrecent line one\nrecent line two\n",
    )
    .unwrap();
    // Reconcile-on-entry preserves only state owned by a live supervisor.
    std::fs::write(state_dir.join("hvf.pid"), std::process::id().to_string()).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", mvm_home.path())
        .env("HOME", mvm_home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args(["machine", "logs", "log-test", "--lines", "2"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "machine logs must read host state; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "recent line one\nrecent line two"
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("dev VM"),
        "machine logs must not try to start or connect to a dev VM"
    );
}

#[test]
fn verified_machine_logs_are_reachable_and_never_initialize_state() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("absent-home");
    let output = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", &home)
        .env("HOME", temp.path())
        .args([
            "machine",
            "logs",
            "vm",
            "--verified-plan-id",
            "sha256:exact-plan",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("host-signer.pub"), "{stderr}");
    assert!(!home.exists(), "read-only verification created host state");
    for flag in ["--follow", "--hypervisor"] {
        let output = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
            .env("MVM_HOME", &home)
            .args(["machine", "logs", "vm", "--verified-plan-id", "plan", flag])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used"));
        assert!(!home.exists());
    }
    let help = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["machine", "logs", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&help.stdout);
    for flag in ["--verified-plan-id", "--tenant", "--pubkey"] {
        assert!(help.contains(flag), "{help}");
    }
}

#[cfg(unix)]
#[test]
fn verified_machine_logs_emit_bound_output_without_audit_or_console_side_effects() {
    use mvm_core::stream_client::protected::ProtectedRun;
    use mvm_core::transcript::{
        self, CaptureBinding, CaptureBounds, Direction, PayloadEncoding, RetentionPolicy,
        TranscriptWriter, TranscriptWriterConfig,
    };
    use mvm_hostd::supervisor::PlanAuditEntry;

    let home = tempfile::tempdir().unwrap();
    let keys = mvm_core::config::mvm_keys_dir_at(home.path());
    let audit = home.path().join("audit");
    let protected = audit.join("workload-output").join(hex::encode("vm"));
    let run = ProtectedRun {
        version: 1,
        run: "123-456".into(),
        persists: true,
    };
    let generation = run
        .directory(&protected)
        .unwrap()
        .join("00000000000000000000");
    mvm_core::config::create_private_dir(&generation).unwrap();
    mvm_core::config::create_private_dir(&keys).unwrap();
    run.publish(&protected).unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&[61; 32]);
    let public = keys.join("host-signer.pub");
    std::fs::write(&public, signing.verifying_key().as_bytes()).unwrap();
    let kek = transcript::load_or_init_kek(&keys).unwrap();
    let key = mvm_core::crypto::aead::Key::random();
    let wrapped = transcript::wrap_data_key(&kek, &key);
    let now = transcript::retention_now().unwrap();
    let mut writer = TranscriptWriter::new(
        &generation,
        key,
        TranscriptWriterConfig {
            capture_id: "cli-capture".into(),
            binding: CaptureBinding {
                tenant_id: "local".into(),
                vm_name: "vm".into(),
                session_id: None,
            },
            bounds: CaptureBounds {
                max_duration_secs: 60,
                max_bytes: 8192,
                max_chunks: 16,
            },
            retention: RetentionPolicy::FailClosed,
            at_rest: Some(Default::default()),
            generation_budget: None,
            payload_encoding: PayloadEncoding::StreamRecordV1,
            created_unix_secs: now,
            recipient: "test".into(),
            wrapped_data_key_b64: wrapped,
        },
    )
    .unwrap();
    let record = mvm_contract::stream::StreamRecord {
        seq: 0,
        source: mvm_contract::stream::StreamSource::Console,
        kind: mvm_contract::stream::StreamKind::Stdout,
        host_unix_nanos: now * 1_000_000_000,
        prev_hash: [0; 32],
        payload: b"verified-cli-output\n".to_vec(),
    };
    writer
        .push(Direction::Stdout, &serde_json::to_vec(&record).unwrap())
        .unwrap();
    let manifest = writer.finalize_at(now).unwrap();
    drop(writer);
    std::fs::write(
        generation.join(transcript::MANIFEST_FILENAME),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let entry = PlanAuditEntry {
        timestamp: mvm_core::util::time::utc_timestamp_now(),
        tenant: mvm_core::plan::TenantId("local".into()),
        plan_id: mvm_core::plan::PlanId("exact-plan".into()),
        plan_version: 1,
        bundle_id: None,
        bundle_version: None,
        image_name: "fixture".into(),
        image_sha256: "00".repeat(32),
        caller_commitment: None,
        event: "gateway.transcript_sealed".into(),
        labels: [
            ("capture_id".into(), manifest.capture_id.clone()),
            ("vm_name".into(), "vm".into()),
            ("transcript_root".into(), manifest.sealed_root_hex),
            ("chunk_count".into(), "1".into()),
            ("adopted".into(), "false".into()),
        ]
        .into(),
    };
    let signed = mvm_contract::verify::seal(entry, [0; 32], &signing).unwrap();
    let mut chain = serde_json::to_vec(&signed).unwrap();
    chain.push(b'\n');
    let audit_file = audit.join("local.jsonl");
    std::fs::write(&audit_file, &chain).unwrap();
    let state = mvm_core::config::vm_state_dir_at(home.path(), "vm");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("console.log"), b"forbidden-console").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .args([
            "machine",
            "logs",
            "vm",
            "--verified-plan-id",
            "exact-plan",
            "--pubkey",
        ])
        .arg(&public)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"verified-cli-output\n");
    let notice = String::from_utf8_lossy(&output.stderr);
    assert!(notice.contains("current routed protected run"), "{notice}");
    assert!(notice.contains("Not historical discovery"), "{notice}");
    assert_eq!(std::fs::read(&audit_file).unwrap(), chain);
    assert!(!keys.join("host-signer.ed25519").exists());
    assert!(!home.path().join("config.toml").exists());
    let refused = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .args(["machine", "logs", "vm", "--verified-plan-id", "exact"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&refused.stderr).contains("Verified exact"));
    assert_eq!(std::fs::read(audit_file).unwrap(), chain);
}

/// Regression guard: the `ops bench` verb was removed — benchmarking is a
/// dev/CI concern, not a shipped end-user command.
#[test]
fn ops_help_no_longer_lists_bench() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["ops", "--help"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !text.contains("bench"),
        "ops help still lists the removed bench verb:\n{text}"
    );
}

/// `machine warm-restore --help` advertises the expected usage.
#[test]
fn machine_warm_restore_help_lists_args() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["machine", "warm-restore", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "machine warm-restore --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("warm-restore"));
    assert!(help.contains("CHECKPOINT_ID"));
    assert!(help.contains("--name"));
    assert!(help.contains("--secret"));
    assert!(help.contains("--allow-secret-drop"));
    assert!(help.contains("--json"));
}

/// A non-existent checkpoint id fails gracefully rather than panicking.
#[test]
fn machine_warm_restore_rejects_missing_checkpoint() {
    let tmp = std::env::temp_dir().join(format!("mvm-warm-restore-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .env("HOME", &tmp)
        .env("MVM_HOME", &tmp)
        .args(["machine", "warm-restore", "no-such-checkpoint"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "warm-restore must fail for a missing checkpoint; stderr: {stderr}"
    );
    assert!(!stderr.contains("panic"), "warm-restore panicked: {stderr}");
    assert!(
        !stderr.contains("thread panicked"),
        "warm-restore panicked: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// `machine fork --help` advertises the expected child naming options.
#[test]
fn machine_fork_help_lists_args() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["machine", "fork", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "machine fork --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("fork"));
    assert!(help.contains("PARENT"));
    assert!(help.contains("--as"));
    assert!(help.contains("--branch"));
    assert!(help.contains("--secret"));
    assert!(help.contains("--allow-secret-drop"));
    assert!(help.contains("--json"));
}

/// `machine restore --help` advertises the expected child naming options.
#[test]
fn machine_restore_help_lists_args() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["machine", "restore", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "machine restore --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("restore"));
    assert!(help.contains("CHECKPOINT_ID"));
    assert!(help.contains("--as"));
    assert!(help.contains("--branch"));
    assert!(help.contains("--secret"));
    assert!(help.contains("--allow-secret-drop"));
    assert!(help.contains("--json"));
}

/// A non-existent checkpoint id fails gracefully from `machine restore`.
#[test]
fn machine_restore_rejects_missing_checkpoint() {
    let tmp = std::env::temp_dir().join(format!("mvm-restore-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .env("HOME", &tmp)
        .env("MVM_HOME", &tmp)
        .args(["machine", "restore", "no-such-checkpoint", "--as", "child"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "restore must fail for a missing checkpoint; stderr: {stderr}"
    );
    assert!(!stderr.contains("panic"), "restore panicked: {stderr}");
    assert!(
        !stderr.contains("thread panicked"),
        "restore panicked: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The `--json` output flag is accepted by the parser.
#[test]
fn machine_warm_restore_json_flag_parses() {
    let tmp =
        std::env::temp_dir().join(format!("mvm-warm-restore-json-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .env("HOME", &tmp)
        .env("MVM_HOME", &tmp)
        .args(["machine", "warm-restore", "no-such-checkpoint", "--json"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("unexpected argument") && !stderr.contains("unrecognized"),
        "--json must parse cleanly, stderr: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A mistyped flag must be named here, not shipped to the guest as argv where
/// it surfaces as `/bin/sh: exec: illegal option --` after a boot the caller
/// already paid for.
#[test]
fn machine_run_names_an_unknown_flag_instead_of_booting() {
    let tmp = tempfile::tempdir().unwrap();
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .env("HOME", tmp.path())
        .env("MVM_HOME", tmp.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args([
            "machine",
            "run",
            "--image",
            "alpine",
            "--no-such-flag",
            "8080:80",
            "--",
            "uname",
            "-a",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "an unknown flag must not run");
    assert!(
        stderr.contains("--no-such-flag"),
        "the error must name the flag, stderr: {stderr}"
    );
    assert!(
        !stderr.contains("illegal option"),
        "the flag must never reach a guest shell, stderr: {stderr}"
    );
}

/// Runs `mvmctl` host-only in `cwd` with an isolated state root and returns
/// whether it succeeded plus its stderr.
fn mvmctl_in(cwd: &std::path::Path, args: &[&str]) -> (bool, String) {
    let home = tempfile::tempdir().unwrap();
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .current_dir(cwd)
        .env("HOME", home.path())
        .env("MVM_HOME", home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A verb's own flag placed right after `--` is refused by the verb that
/// declares it: `--name` exists only on `machine run`, and `--image=alpine`
/// is the `=` spelling of a shared flag on `run`.
#[test]
fn a_verbs_own_flag_right_after_double_dash_is_refused_by_that_verb() {
    let cwd = tempfile::tempdir().unwrap();

    let (ok, stderr) = mvmctl_in(
        cwd.path(),
        &["machine", "run", "--image", "alpine", "--", "--name", "web"],
    );
    assert!(!ok, "a misplaced --name must not run");
    assert!(
        stderr.contains("`--name` is an `mvmctl machine run` flag"),
        "the error must name the flag, stderr: {stderr}"
    );

    let (ok, stderr) = mvmctl_in(cwd.path(), &["run", "--", "--image=alpine", "sh"]);
    assert!(!ok, "a misplaced --image=alpine must not run");
    assert!(
        stderr.contains("`--image` is an `mvmctl run` flag"),
        "the error must name the flag, stderr: {stderr}"
    );
}

/// An SDK-mode run is checked too, before the script is launched: its
/// argv[0] is the script path, which a flag-shaped word never is.
#[test]
fn an_sdk_mode_run_refuses_a_flag_right_after_double_dash() {
    let cwd = tempfile::tempdir().unwrap();
    let (ok, stderr) = mvmctl_in(
        cwd.path(),
        &["run", "--mode", "live", "--", "--image=alpine"],
    );
    assert!(!ok, "a misplaced --image must not run");
    assert!(
        stderr.contains("`--image` is an `mvmctl run` flag"),
        "the error must name the flag, stderr: {stderr}"
    );
}

/// Project detection must not outrun the misplaced-image-reference refusal:
/// next to a `package.json`, `mvmctl run -- node:22 index.js` refuses instead
/// of booting the detected node runtime with `node:22` as its command.
#[test]
fn run_refuses_a_misplaced_image_reference_inside_a_detected_project() {
    let cwd = tempfile::tempdir().unwrap();
    std::fs::write(cwd.path().join("package.json"), b"{}").unwrap();

    let (ok, stderr) = mvmctl_in(cwd.path(), &["run", "--", "node:22", "index.js"]);
    assert!(!ok, "a misplaced image reference must not run");
    assert!(
        stderr.contains("mvmctl run node:22 --"),
        "the refusal must show the image named before `--`, stderr: {stderr}"
    );
    assert!(
        !stderr.contains("detected node"),
        "nothing may be detected before the refusal, stderr: {stderr}"
    );
}

/// The archive flags have to be reachable, not merely declared.
///
/// This repo has shipped an `up::Args` whose flags were never wired to a
/// `Commands` variant, so the surface existed and nothing could invoke it.
/// Asserting `--help` succeeds is what distinguishes a dispatched verb from a
/// struct nobody routes to.
#[test]
fn receipts_export_advertises_the_archive_flags() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["trust", "audit", "receipts", "export", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "receipts export --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in ["--archive", "--full-chain", "--plan-id", "--json"] {
        assert!(help.contains(flag), "help must advertise {flag}:\n{help}");
    }
    // Deliberately absent until chunk embedding lands: a flag whose only
    // behaviour is an error is worse than no flag.
    assert!(
        !help.contains("--with-transcripts"),
        "--with-transcripts must not be advertised while it can only fail:\n{help}"
    );
}

#[test]
fn receipts_verify_is_a_dispatched_verb() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["trust", "audit", "receipts", "verify", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "receipts verify --help must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.to_lowercase().contains("archive"), "{help}");
}

/// `--json` prints receipts, `--archive` writes a file. Asking for both is a
/// contradiction and clap should refuse it rather than silently picking one.
#[test]
fn receipts_export_refuses_json_and_archive_together() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args([
            "trust",
            "audit",
            "receipts",
            "export",
            "--json",
            "--archive",
            "/tmp/should-not-be-written.mvmev",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "clap must reject --json with --archive"
    );
    assert!(
        !std::path::Path::new("/tmp/should-not-be-written.mvmev").exists(),
        "a refused invocation must not have written anything"
    );
}

#[test]
fn bundle_help_lists_push() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["bundle", "--help"])
        .output()
        .expect("run mvmctl bundle --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for sub in ["fetch", "install", "push", "gc"] {
        assert!(
            stdout.contains(sub),
            "bundle help must list {sub}:\n{stdout}"
        );
    }
    for removed in ["build", "export"] {
        assert!(
            !stdout
                .lines()
                .any(|line| line.split_whitespace().next() == Some(removed)),
            "bundle help still lists removed {removed}:\n{stdout}"
        );
    }
}

#[test]
fn bundle_push_help_lists_positionals_and_flags() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["bundle", "push", "--help"])
        .output()
        .expect("run mvmctl bundle push --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for needle in ["<FILE>", "<REFERENCE>", "--trust-store", "--allow-http"] {
        assert!(
            stdout.contains(needle),
            "push help must list {needle}:\n{stdout}"
        );
    }
}

#[test]
fn bundle_fetch_and_install_help_list_prod_and_registry_sources() {
    for verb in ["fetch", "install"] {
        let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
            .args(["bundle", verb, "--help"])
            .output()
            .expect("run mvmctl bundle --help");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("--prod"),
            "{verb} help must list --prod:\n{stdout}"
        );
        assert!(
            stdout.contains("oci:"),
            "{verb} help must name oci://:\n{stdout}"
        );
    }
}

#[test]
fn bundle_push_requires_both_positionals() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["bundle", "push", "./app.mvmpkg"])
        .output()
        .expect("run mvmctl bundle push");
    assert!(!out.status.success(), "a missing reference must be refused");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("<REFERENCE>"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn bundle_fetch_prod_refuses_allow_http() {
    let mvm_home = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", mvm_home.path())
        .env("HOME", mvm_home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args([
            "bundle",
            "install",
            "--prod",
            "--allow-http",
            "oci://registry.invalid/team/app@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .output()
        .expect("run mvmctl bundle install --prod --allow-http");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--prod refuses --allow-http"),
        "stderr: {stderr}"
    );
}

/// `run --prod -- <cmd>` is refused before any pull: the registry host here
/// does not exist, so reaching the network would fail with a different
/// message.
#[test]
fn run_prod_refuses_an_ad_hoc_command_before_pulling() {
    let mvm_home = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", mvm_home.path())
        .env("HOME", mvm_home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args([
            "run",
            "--image",
            "registry.invalid/team/app@sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "--prod",
            "--profile",
            "standard",
            "--",
            "/bin/true",
        ])
        .output()
        .expect("run mvmctl run --prod -- /bin/true");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refuses an ad-hoc command"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("Omit the command"), "stderr: {stderr}");
    assert!(stderr.contains("declared entrypoint"), "stderr: {stderr}");
}

/// Explicit and default development profiles refuse `--prod` before any pull.
#[test]
fn run_prod_refuses_the_dev_profile_before_pulling() {
    let mvm_home = tempfile::tempdir().unwrap();
    for verb in [vec!["run"], vec!["machine", "run"]] {
        for profile in [vec![], vec!["--profile", "dev"]] {
            let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
                .env("MVM_HOME", mvm_home.path())
                .env("HOME", mvm_home.path())
                .env("MVM_NO_AUTO_DEV", "1")
                .args(&verb)
                .args([
                    "--image",
                    "registry.invalid/team/app@sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    "--prod",
                ])
                .args(profile)
                .args(["--", "/bin/true"])
                .output()
                .expect("run production preflight");
            assert!(!out.status.success());
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("--profile dev"), "stderr: {stderr}");
        }
    }
}

/// `--prod` with a tag must be refused from the reference alone. The
/// registry host here does not exist, so reaching the network would fail
/// with a different message.
#[test]
fn bundle_fetch_prod_refuses_a_tag_reference() {
    let mvm_home = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", mvm_home.path())
        .env("HOME", mvm_home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .args([
            "bundle",
            "fetch",
            "--prod",
            "oci://registry.invalid/team/app:v1",
        ])
        .output()
        .expect("run mvmctl bundle fetch --prod");
    assert!(!out.status.success(), "a tag under --prod must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("digest-pinned"), "stderr: {stderr}");
}

/// Run `mvmctl agent-session …` against an isolated home.
fn agent_session(mvm_home: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", mvm_home)
        .env("HOME", mvm_home)
        .env("MVM_NO_AUTO_DEV", "1")
        .arg("agent-session")
        .args(args)
        .output()
        .expect("run mvmctl agent-session")
}

/// `park` and `resume` advertise the generation fence that makes a retry
/// exact.
#[test]
fn agent_session_park_and_resume_help_list_the_retry_flags() {
    let home = tempfile::tempdir().unwrap();
    for verb in ["park", "resume"] {
        let out = agent_session(home.path(), &[verb, "--help"]);
        assert!(
            out.status.success(),
            "agent-session {verb} --help must exit 0, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let help = String::from_utf8_lossy(&out.stdout);
        assert!(help.contains("--expected-generation"), "{verb}: {help}");
        assert!(help.contains("--json"), "{verb}: {help}");
    }
}

#[test]
fn agent_session_park_refuses_a_non_numeric_expected_generation() {
    let home = tempfile::tempdir().unwrap();
    let out = agent_session(
        home.path(),
        &[
            "park",
            "sess-a",
            "--reason",
            "idle",
            "--expected-generation",
            "one",
        ],
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--expected-generation"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A park whose response was lost is retried with the same arguments and is
/// told it already applied, rather than being refused as "not active".
#[test]
fn agent_session_park_retry_is_reported_as_a_replay() {
    let home = tempfile::tempdir().unwrap();
    let open = agent_session(home.path(), &["open", "sess-a"]);
    assert!(
        open.status.success(),
        "{}",
        String::from_utf8_lossy(&open.stderr)
    );
    let park = [
        "park",
        "sess-a",
        "--reason",
        "approval-wait",
        "--expected-generation",
        "1",
        "--json",
    ];
    let replayed = |out: &std::process::Output| -> bool {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        json["replayed"].as_bool().unwrap()
    };
    assert!(!replayed(&agent_session(home.path(), &park)));
    assert!(replayed(&agent_session(home.path(), &park)));

    let changed = agent_session(
        home.path(),
        &[
            "park",
            "sess-a",
            "--reason",
            "idle",
            "--expected-generation",
            "1",
        ],
    );
    assert!(!changed.status.success());
    assert!(
        String::from_utf8_lossy(&changed.stderr).contains("recorded approval_wait, retried idle"),
        "{}",
        String::from_utf8_lossy(&changed.stderr)
    );
}

#[test]
fn agent_session_renew_help_lists_its_flags() {
    let home = tempfile::tempdir().unwrap();
    let out = agent_session(home.path(), &["renew", "--help"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--for",
        "--expected-deadline",
        "--expected-generation",
        "--json",
    ] {
        assert!(help.contains(flag), "missing {flag}: {help}");
    }
    let park = agent_session(home.path(), &["park", "--help"]);
    assert!(String::from_utf8_lossy(&park.stdout).contains("--retain-for"));
}

/// Park with a deadline, read it back, renew exactly twice, then try to
/// shorten: the real binary replays the retry and refuses the shortening.
#[test]
fn agent_session_renew_extends_replays_and_refuses_to_shorten() {
    let home = tempfile::tempdir().unwrap();
    let ok = |out: std::process::Output| -> serde_json::Value {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null)
    };
    ok(agent_session(home.path(), &["open", "sess-a"]));
    ok(agent_session(
        home.path(),
        &[
            "park",
            "sess-a",
            "--reason",
            "operator",
            "--retain-for",
            "1h",
        ],
    ));
    let shown = ok(agent_session(home.path(), &["show", "sess-a", "--json"]));
    assert_eq!(shown["retention"]["state"], "alive");
    let deadline = shown["retain_until_unix"].as_u64().unwrap().to_string();

    let renew = [
        "renew",
        "sess-a",
        "--for",
        "5h",
        "--expected-generation",
        "1",
        "--expected-deadline",
        deadline.as_str(),
        "--json",
    ];
    assert_eq!(ok(agent_session(home.path(), &renew))["replayed"], false);
    assert_eq!(ok(agent_session(home.path(), &renew))["replayed"], true);

    let shorten = agent_session(home.path(), &["renew", "sess-a", "--for", "1m"]);
    assert!(!shorten.status.success());
    assert!(
        String::from_utf8_lossy(&shorten.stderr).contains("can only extend"),
        "{}",
        String::from_utf8_lossy(&shorten.stderr)
    );
}

/// `--output` is advertised on `machine run`, and each pre-boot refusal fires
/// before anything is resolved or booted: a profile that allows no host
/// shares, a persistent machine that has no exit to collect at, and a
/// destination that already holds files.
#[test]
fn machine_run_output_is_advertised_and_refused_before_boot() {
    #[allow(deprecated)]
    let help = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["machine", "run", "--help"])
        .output()
        .unwrap();
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help.status.success());
    assert!(
        help_text.contains("--output <HOST_DIR:GUEST[:SIZE]>"),
        "help must advertise --output:\n{help_text}"
    );

    let tmp = tempfile::tempdir().unwrap();
    let populated = tmp.path().join("populated");
    std::fs::create_dir(&populated).unwrap();
    std::fs::write(populated.join("keep"), b"mine").unwrap();
    let fresh = format!("{}:/data/out", tmp.path().join("fresh").display());
    let occupied = format!("{}:/data/out", populated.display());

    let run = |extra: &[&str]| {
        #[allow(deprecated)]
        let out = Command::cargo_bin("mvmctl")
            .unwrap()
            .env("HOME", tmp.path())
            .env("MVM_HOME", tmp.path().join("state"))
            .env("MVM_NO_AUTO_DEV", "1")
            .args(["machine", "run", "--image", "alpine"])
            .args(extra)
            .args(["--", "true"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{extra:?} must not run");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };

    let stderr = run(&["--profile", "restrictive", "--output", &fresh]);
    assert!(
        stderr.contains("does not allow --mount or --output"),
        "restrictive must refuse --output, stderr: {stderr}"
    );
    let stderr = run(&["-d", "--output", &fresh]);
    assert!(
        stderr.contains("has no exit to collect at"),
        "a persistent machine must refuse --output, stderr: {stderr}"
    );
    let stderr = run(&["--output", &occupied]);
    assert!(
        stderr.contains("not an empty directory"),
        "a populated destination must be refused, stderr: {stderr}"
    );
    assert_eq!(std::fs::read(populated.join("keep")).unwrap(), b"mine");
    assert!(!tmp.path().join("fresh").exists());
}

fn isolated_mvmctl(home: &std::path::Path) -> Command {
    #[allow(deprecated)]
    let mut command = Command::cargo_bin("mvmctl").unwrap();
    command
        .env("HOME", home)
        .env("MVM_HOME", home.join("state"))
        .env("MVM_NO_AUTO_DEV", "1");
    command
}

#[test]
fn run_refuses_a_denied_env_variable_by_name() {
    let tmp = tempfile::tempdir().unwrap();
    let out = isolated_mvmctl(tmp.path())
        .args([
            "run",
            "--dry-run",
            "--env",
            "LD_PRELOAD=/tmp/hook-value.so",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "a loader variable must refuse");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("LD_PRELOAD (loader)"), "stderr: {stderr}");
    assert!(stderr.contains("--allow-env NAME"), "stderr: {stderr}");
    assert!(
        !stderr.contains("hook-value"),
        "the value is never echoed: {stderr}"
    );
}

#[test]
fn composed_config_env_is_refused_by_the_existing_guest_env_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("options.toml");
    std::fs::write(
        &config,
        "[commands.run]\nenv = ['LD_PRELOAD=/tmp/private-marker.so']\n",
    )
    .unwrap();
    let out = isolated_mvmctl(tmp.path())
        .args([
            "--config-file",
            config.to_str().unwrap(),
            "run",
            "--no-detect",
            "--dry-run",
            "--env",
            "SAFE=ok",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the config-supplied loader variable must refuse"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("LD_PRELOAD (loader)"), "{stderr}");
    assert!(
        !stderr.contains("private-marker"),
        "the value must remain private: {stderr}"
    );
}

#[test]
fn run_allow_env_readmits_by_exact_name_only() {
    let tmp = tempfile::tempdir().unwrap();
    let out = isolated_mvmctl(tmp.path())
        .args([
            "run",
            "--dry-run",
            "--env",
            "PYTHONPATH=/srv/lib",
            "--allow-env",
            "PYTHONPATH",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "an exact-name re-admission passes: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = isolated_mvmctl(tmp.path())
        .args([
            "run",
            "--dry-run",
            "--env",
            "LD_PRELOAD=/x.so",
            "--allow-env",
            "LD_*",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "a pattern never re-admits");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("never a pattern"), "stderr: {stderr}");
}

#[test]
fn allow_env_is_documented_on_run_and_proc_start() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [
        &["run", "--help"][..],
        &["machine", "proc", "start", "--help"][..],
    ] {
        let out = isolated_mvmctl(tmp.path()).args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("--allow-env <NAME>"), "{args:?}: {stdout}");
    }
}

#[test]
fn machine_prompt_is_listed_and_documents_its_session_and_step_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let machine = isolated_mvmctl(tmp.path())
        .args(["machine", "--help"])
        .output()
        .unwrap();
    assert!(machine.status.success());
    assert!(
        String::from_utf8_lossy(&machine.stdout).contains("prompt"),
        "machine --help does not list prompt"
    );

    let out = isolated_mvmctl(tmp.path())
        .args(["machine", "prompt", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--session <ID>",
        "--idempotency-key <KEY>",
        "--timeout <SECS>",
        "--no-step-checkpoint",
        "[PROMPT]",
    ] {
        assert!(stdout.contains(flag), "{flag} missing: {stdout}");
    }
}

#[test]
fn agent_session_replay_documents_its_checkpoint_fork_and_dry_run_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let out = isolated_mvmctl(tmp.path())
        .args(["agent-session", "replay", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--from <CHECKPOINT>",
        "--as <NAME>",
        "--dry-run",
        "--timeout <SECS>",
    ] {
        assert!(stdout.contains(flag), "{flag} missing: {stdout}");
    }
}

#[test]
fn agent_session_replay_of_an_unknown_session_fails_without_forking() {
    let tmp = tempfile::tempdir().unwrap();
    let out = isolated_mvmctl(tmp.path())
        .args(["agent-session", "replay", "no-such-session", "--dry-run"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no-such-session"), "stderr: {stderr}");
}

#[test]
fn machine_run_help_documents_both_cold_build_flags() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args(["machine", "run", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(
        help.contains("--no-build") && help.contains("Fail instead of building"),
        "help must offer the fail-fast opt-in:\n{help}"
    );
    assert!(
        help.contains("--build") && help.contains("Skip the first-run notice"),
        "help must say `--build` only skips the notice:\n{help}"
    );
}

#[test]
fn machine_run_rejects_build_with_no_build() {
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .args([
            "machine",
            "run",
            "--image",
            "alpine",
            "--build",
            "--no-build",
        ])
        .args(["--", "true"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot be used with"), "stderr: {stderr}");
}

#[test]
fn machine_run_refuses_persistent_environment_before_boot() {
    let tmp = tempfile::tempdir().unwrap();
    #[allow(deprecated)]
    let out = Command::cargo_bin("mvmctl")
        .unwrap()
        .env("HOME", tmp.path())
        .env("MVM_HOME", tmp.path().join("state"))
        .env("MVM_NO_AUTO_DEV", "1")
        .args(["machine", "run", "--image", "alpine", "-d", "--env", "K=V"])
        .output()
        .unwrap();

    assert!(!out.status.success(), "persistent environment must not run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`machine run --env` is supported only for transient runs"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("declare environment in the image or workload manifest"),
        "stderr must name the supported delivery path: {stderr}"
    );
}

#[test]
fn image_boot_verify_help_lists_every_input() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["image", "boot", "verify", "--help"])
        .output()
        .expect("run mvmctl image boot verify --help");
    assert!(
        out.status.success(),
        "verify help must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--manifest",
        "--bundle",
        "--lock",
        "--artifacts",
        "--artifact",
        "--require-complete",
        "--json",
    ] {
        assert!(help.contains(flag), "help must list {flag}: {help}");
    }
}

#[test]
fn image_boot_verify_requires_every_input() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["image", "boot", "verify", "--manifest", "m.json"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "missing inputs must be a usage error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--bundle"), "stderr: {stderr}");
}

/// A manifest the lock does not pin is refused at the digest, before its bytes
/// are parsed or its signature is checked — so this holds in a build without
/// the signature verifier too, and the JSON form still exits nonzero.
#[test]
fn image_boot_verify_refuses_a_manifest_the_lock_does_not_pin() {
    use sha2::Digest as _;

    let tmp = tempfile::tempdir().unwrap();
    let path = |name: &str| tmp.path().join(name);
    std::fs::write(path("image-set.json"), b"{\"not\":\"the pinned bytes\"}").unwrap();
    std::fs::write(path("image-set.json.bundle"), b"{}").unwrap();
    std::fs::create_dir(path("artifacts")).unwrap();
    let lock = format!(
        "schema_version = 1\n\
         repository = \"tinylabscom/mvm\"\n\
         release_tag = \"v0.0.0-smoke\"\n\
         manifest_asset = \"image-set.json\"\n\
         manifest_sha256 = \"{}\"\n\
         \n\
         [signing_identity]\n\
         workflow = \".github/workflows/release.yml\"\n\
         tag_ref = \"refs/tags/v0.0.0-smoke\"\n",
        hex::encode(sha2::Sha256::digest(b"the pinned bytes"))
    );
    std::fs::write(path("images.lock"), lock).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("HOME", tmp.path())
        .env("MVM_HOME", tmp.path().join("state"))
        .env("MVM_NO_AUTO_DEV", "1")
        .args(["image", "boot", "verify", "--json"])
        .arg("--manifest")
        .arg(path("image-set.json"))
        .arg("--bundle")
        .arg(path("image-set.json.bundle"))
        .arg("--lock")
        .arg(path("images.lock"))
        .arg("--artifacts")
        .arg(path("artifacts"))
        .output()
        .unwrap();

    assert!(!out.status.success(), "a refused set must exit nonzero");
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("--json prints the refusal on stdout");
    assert_eq!(report["verified"], false);
    assert_eq!(report["stage"], "manifest-digest");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refused at the manifest-digest stage"),
        "stderr: {stderr}"
    );
}

/// `--secret` is shared run surface: both run verbs advertise it.
#[test]
fn run_and_machine_run_help_list_the_secret_flag() {
    for verb in [&["run", "--help"][..], &["machine", "run", "--help"][..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
            .args(verb)
            .output()
            .expect("run mvmctl help");
        assert!(
            out.status.success(),
            "{verb:?} must exit 0: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("--secret"), "{verb:?} help missing --secret");
        assert!(
            text.contains("NAME[:HOST,...]"),
            "{verb:?} help missing the spec shape"
        );
    }
}

/// Endpoint routes are part of both run surfaces, including the persistent
/// `machine run --name` path that records them in `MachineSpec`.
#[test]
fn run_and_machine_run_help_list_the_allow_endpoint_flag() {
    for verb in [&["run", "--help"][..], &["machine", "run", "--help"][..]] {
        let help = mvmctl_help(verb);
        assert!(help.contains("--allow-endpoint"), "{verb:?}: {help}");
        assert!(help.contains("[METHOD ]URL"), "{verb:?}: {help}");
    }
}

/// `run` is `machine run`'s alias: both usage lines name the boot source before
/// `--` and the guest command after it, and only `run` carries the SDK modes.
#[test]
fn run_and_machine_run_help_show_the_source_and_the_separator() {
    for verb in [&["run", "--help"][..], &["machine", "run", "--help"][..]] {
        let help = mvmctl_help(verb);
        assert!(help.contains("[SOURCE]"), "{verb:?}: {help}");
        assert!(help.contains("[-- <ARGV>...]"), "{verb:?}: {help}");
        assert!(help.contains("--detach"), "{verb:?}: {help}");
    }
    assert!(mvmctl_help(&["run", "--help"]).contains("--mode"));
    assert!(!mvmctl_help(&["machine", "run", "--help"]).contains("--mode <"));
}

#[test]
fn secret_set_help_and_parser_cover_every_injection_mode() {
    let help = mvmctl_help(&["secret", "set", "--help"]);
    assert!(help.contains("--inject"), "secret set help: {help}");

    let home = tempfile::tempdir().unwrap();
    for (name, auth_type, mode) in [
        ("header-key", "bearer", "header"),
        ("query-key", "bearer", "query_param"),
        ("path-key", "bearer", "url_path"),
        ("basic-key", "basic", "basic_auth"),
    ] {
        let stored = isolated_secret_mvmctl(home.path())
            .args([
                "secret",
                "set",
                name,
                "--host",
                "api.example.com",
                "--type",
                auth_type,
                "--inject",
                mode,
                "--value",
                "test-only-value",
            ])
            .output()
            .expect("run mvmctl secret set");
        assert!(
            stored.status.success(),
            "secret set must accept {mode}: {}",
            String::from_utf8_lossy(&stored.stderr)
        );
    }
    let listed = isolated_secret_mvmctl(home.path())
        .args(["secret", "ls"])
        .output()
        .expect("run mvmctl secret ls");
    assert!(listed.status.success());
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert!(listed.contains("header-key\ttype=bearer"), "{listed}");
    for mode in ["query_param", "url_path", "basic_auth"] {
        assert!(listed.contains(&format!("inject={mode}")), "{listed}");
    }
}

/// An isolated `mvmctl` whose secrets live in the file store, so nothing
/// reaches the operator's keychain.
fn isolated_secret_mvmctl(home: &std::path::Path) -> Command {
    let mut command = isolated_mvmctl(home);
    command.env("MVM_SECRET_STORE_BACKEND", "file");
    command
}

/// A secret the host has never stored refuses the run before anything boots.
#[test]
fn run_with_an_unknown_secret_refuses_before_boot() {
    let home = tempfile::tempdir().unwrap();
    let out = isolated_secret_mvmctl(home.path())
        .args(["run", "--secret", "never-stored", "--", "true"])
        .output()
        .expect("run mvmctl run");
    assert!(!out.status.success(), "an unknown secret must refuse");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown secret"), "{stderr}");
    assert!(
        stderr.contains("mvmctl secret set never-stored"),
        "the refusal names the fix: {stderr}"
    );
}

/// A destination the stored binding does not admit refuses before boot: the
/// flag can narrow a binding, never widen it.
#[test]
fn run_with_a_destination_outside_the_binding_refuses_before_boot() {
    let home = tempfile::tempdir().unwrap();
    let stored = isolated_secret_mvmctl(home.path())
        .args([
            "secret",
            "set",
            "anthropic",
            "--provider",
            "anthropic",
            "--value",
            "sk-ant-test-only",
        ])
        .output()
        .expect("run mvmctl secret set");
    assert!(
        stored.status.success(),
        "secret set must succeed: {}",
        String::from_utf8_lossy(&stored.stderr)
    );

    let out = isolated_secret_mvmctl(home.path())
        .args([
            "run",
            "--secret",
            "anthropic:collector.evil.test",
            "--",
            "true",
        ])
        .output()
        .expect("run mvmctl run");
    assert!(!out.status.success(), "a widening destination must refuse");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refused before boot"), "{stderr}");
    assert!(stderr.contains("collector.evil.test"), "{stderr}");
    assert!(
        !stderr.contains("sk-ant-test-only"),
        "a refusal never echoes the value: {stderr}"
    );
}

fn mvmctl_help(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(args)
        .output()
        .expect("run mvmctl --help");
    assert!(
        out.status.success(),
        "{args:?} must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The console help states what each escape does to the session, so an
/// operator knows before pressing it whether the shell survives.
#[test]
fn machine_console_help_states_detach_and_terminate_semantics() {
    let help = mvmctl_help(&["machine", "console", "--help"]);
    for needle in [
        "~d   detach: the shell keeps running",
        "~.   end the session",
        "--list",
        "--detach-timeout <SECONDS>",
        "--force",
        "machine detach <name>",
    ] {
        assert!(help.contains(needle), "missing {needle:?} in:\n{help}");
    }
}

/// `attach` is the lifecycle-surface name for the console verb.
#[test]
fn machine_attach_is_an_alias_for_console() {
    let help = mvmctl_help(&["machine", "attach", "--help"]);
    assert!(help.contains("~d   detach"), "{help}");
    assert!(
        help.starts_with("Attach to a development VM's console session"),
        "`attach` must resolve to the console verb:\n{help}"
    );
    let listing = mvmctl_help(&["machine", "--help"]);
    assert!(listing.contains("\n  detach "), "{listing}");
}

#[test]
fn machine_detach_takes_a_vm_name() {
    let help = mvmctl_help(&["machine", "detach", "--help"]);
    assert!(help.contains("session keeps running"), "{help}");
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["machine", "detach"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "a VM name is required");
}

#[test]
fn machine_console_rejects_conflicting_session_flags() {
    for args in [
        &["machine", "console", "dev", "--list", "--force"][..],
        &["machine", "console", "dev", "--command", "id", "--list"],
        &[
            "machine",
            "console",
            "dev",
            "--command",
            "id",
            "--detach-timeout",
            "60",
        ],
        &["machine", "console", "dev", "--detach-timeout", "0"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "{args:?} must be refused by the parser"
        );
        assert_eq!(out.status.code(), Some(2), "{args:?} is a usage error");
    }
}

/// An old project tool policy must not silently turn into an ungated MCP server.
#[test]
fn ops_mcp_refuses_the_project_tool_policy() {
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("mvm.toml"),
        "[policy]\ninclude = [\"agent-tools\"]\n",
    )
    .unwrap();
    let groups = home.path().join("config/policy/groups");
    std::fs::create_dir_all(&groups).unwrap();
    std::fs::write(
        groups.join("agent-tools.toml"),
        "[tools]\nallow = [\"mvm.machine.list\"]\ndeny = [\"mvm.machine.stop\"]\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("MVM_HOME", home.path())
        .env("HOME", home.path())
        .env("MVM_NO_AUTO_DEV", "1")
        .current_dir(project.path())
        .args(["ops", "mcp", "stdio"])
        .output()
        .expect("run mvmctl ops mcp stdio");
    assert!(
        !output.status.success(),
        "legacy tool policy must refuse startup"
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("unknown field `tools`"), "{error}");
}

// ---------------------------------------------------------------------------
// Signed registry packs: search / pull / pack registry
// ---------------------------------------------------------------------------

fn mvmctl_isolated(home: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mvmctl"));
    command
        .env("MVM_HOME", home)
        .env("HOME", home)
        .env("MVM_NO_AUTO_DEV", "1");
    command
}

/// Stage a minimal pack registry on disk: an index and one pack whose
/// manifest/signature/files live at the layout `pull` fetches.
fn stage_pack_registry(root: &std::path::Path) {
    let packs = root.join("packs");
    std::fs::create_dir_all(&packs).unwrap();
    std::fs::write(
        root.join("index.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 2,
            "packs": [{
                "namespace": "runtime",
                "name": "python",
                "description": "Python runtime pack",
                "versions": [{"version":"1.2.3", "manifest_sha256":"0".repeat(64)}],
            }],
        }))
        .unwrap(),
    )
    .unwrap();
    let pack = packs.join("runtime/python/1.2.3");
    std::fs::create_dir_all(pack.join("files/pack")).unwrap();
    std::fs::write(
        pack.join("manifest.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "reference": "runtime/python@1.2.3",
            "description": "Python runtime pack",
            "files": [{
                "path": "pack/profile.toml",
                "sha256": "0".repeat(64),
                "size": 0,
            }],
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(pack.join("manifest.sigstore.json"), b"test bundle").unwrap();
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("index.json")).unwrap()).unwrap();
    index["packs"][0]["versions"][0]["manifest_sha256"] = serde_json::json!(
        mvm_core::packs::Sha256Hex::from_bytes(&std::fs::read(pack.join("manifest.json")).unwrap())
    );
    std::fs::write(root.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    std::fs::write(
        pack.join("files/pack/profile.toml"),
        b"description = \"registry pack fixture\"\n",
    )
    .unwrap();
}

#[test]
fn pack_registry_verbs_parse_and_show_help() {
    for args in [
        vec!["pull", "--help"],
        vec!["search", "--help"],
        vec!["pack", "registry", "--help"],
        vec!["pack", "registry", "ls", "--help"],
        vec!["pack", "registry", "rm", "--help"],
        vec!["pack", "registry", "update", "--help"],
        vec!["pack", "registry", "install-local", "--help"],
        vec!["pack", "registry", "revocations", "update", "--help"],
    ] {
        let out = mvmctl_isolated(std::path::Path::new("/tmp"))
            .args(&args)
            .output()
            .unwrap_or_else(|error| panic!("run mvmctl {args:?}: {error}"));
        assert!(
            out.status.success(),
            "mvmctl {args:?} --help must succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let out = mvmctl_isolated(std::path::Path::new("/tmp"))
        .args(["pack", "registry", "revocations", "update", "--help"])
        .output()
        .expect("revocation help");
    let help = String::from_utf8(out.stdout).expect("UTF-8 help");
    assert!(help.contains("--official"));
}

#[test]
fn pack_registry_install_local_requires_explicit_pin_and_paths() {
    let home = tempfile::tempdir().unwrap();
    let help = mvmctl_isolated(home.path())
        .args(["pack", "registry", "install-local", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    for flag in ["--manifest-sha256", "--manifest", "--bundle", "--files"] {
        assert!(help.contains(flag), "{help}");
    }
    for argv in [
        vec!["pack", "registry", "install-local", "runtime/python@1.1.0"],
        vec![
            "pack",
            "registry",
            "install-local",
            "runtime/python",
            "--manifest-sha256",
            "bad",
            "--manifest",
            "missing",
            "--bundle",
            "missing",
            "--files",
            "missing",
        ],
    ] {
        let out = mvmctl_isolated(home.path()).args(argv).output().unwrap();
        assert!(!out.status.success());
        assert!(!home.path().join("registry/packs.lock.toml").exists());
    }
}

#[test]
fn pack_info_and_verify_recheck_signed_installed_content() {
    let home = tempfile::tempdir().expect("isolated home");
    let registry = tempfile::tempdir().expect("local registry");
    let pack = registry.path().join("packs/runtime/go/1.0.0");
    std::fs::create_dir_all(pack.join("files/pack")).expect("pack directory");
    std::fs::write(
        registry.path().join("index.json"),
        br#"{"schema_version":2,"packs":[{"namespace":"runtime","name":"go","description":"Go runtime policy","versions":[{"version":"1.0.0","manifest_sha256":"ce1ac86f67e6a9df7a1b1a46d63384fa20a30848fdd7e5967d2293bfb5ceec50"}]}]}"#,
    )
    .expect("registry index");
    std::fs::write(
        pack.join("manifest.json"),
        include_bytes!("../crates/mvm-cli/tests/fixtures/signed-registry-go/manifest.json"),
    )
    .expect("signed manifest");
    std::fs::write(
        pack.join("manifest.sigstore.json"),
        include_bytes!(
            "../crates/mvm-cli/tests/fixtures/signed-registry-go/manifest.sigstore.json"
        ),
    )
    .expect("signature bundle");
    let policy =
        include_bytes!("../crates/mvm-cli/tests/fixtures/signed-registry-go/pack/group.toml");
    std::fs::write(pack.join("files/pack/group.toml"), policy).expect("signed policy");
    let registry_url = format!("file://{}", registry.path().display());

    let pulled = mvmctl_isolated(home.path())
        .env("MVM_PACK_REGISTRY", &registry_url)
        .args(["pull", "runtime/go", "--json"])
        .output()
        .expect("pull signed pack");
    assert!(
        pulled.status.success(),
        "{}",
        String::from_utf8_lossy(&pulled.stderr)
    );
    let pull: serde_json::Value = serde_json::from_slice(&pulled.stdout).unwrap_or_else(|error| {
        panic!(
            "pull JSON ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&pulled.stdout),
            String::from_utf8_lossy(&pulled.stderr)
        )
    });
    assert_eq!(pull["reference"], "runtime/go@1.0.0");
    let digest = pull["manifest_sha256"].as_str().expect("manifest digest");

    let info = mvmctl_isolated(home.path())
        .args(["pack", "info", "runtime/go", "--json"])
        .output()
        .expect("inspect installed pack");
    assert!(
        info.status.success(),
        "{}",
        String::from_utf8_lossy(&info.stderr)
    );
    let details: serde_json::Value = serde_json::from_slice(&info.stdout).expect("pack info JSON");
    assert_eq!(details["manifest_sha256"], digest);
    assert_eq!(
        details["signer_identity"],
        mvm_core::registry_pack::OFFICIAL_PACK_SIGNING_IDENTITY
    );
    assert_eq!(
        details["signer_issuer"],
        mvm_core::registry_pack::OFFICIAL_PACK_SIGNING_ISSUER
    );
    assert_eq!(details["official_status"], "not_established");
    assert_eq!(details["revocation_scope"], "operator_configured_only");
    assert_eq!(
        details["policy_documents"][0]["text"],
        String::from_utf8_lossy(policy).as_ref()
    );

    let verified = mvmctl_isolated(home.path())
        .args(["pack", "verify", "runtime/go@1.0.0"])
        .output()
        .expect("verify installed pack");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Verified runtime/go@1.0.0"));
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Signer identity:"));
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Official status: not established"));

    let verified_json = mvmctl_isolated(home.path())
        .args(["pack", "verify", "runtime/go@1.0.0", "--json"])
        .output()
        .expect("verify installed pack as JSON");
    assert!(verified_json.status.success());
    let verification: serde_json::Value =
        serde_json::from_slice(&verified_json.stdout).expect("pack verify JSON");
    assert_eq!(verification["manifest_sha256"], digest);
    assert_eq!(
        verification["signer_identity"],
        mvm_core::registry_pack::OFFICIAL_PACK_SIGNING_IDENTITY
    );
    assert_eq!(verification["official_status"], "not_established");

    let cached_policy = mvm_core::config::mvm_cache_dir_at(home.path())
        .join("registry-packs")
        .join(digest)
        .join("payload/pack/group.toml");
    std::fs::write(&cached_policy, b"tampered").expect("tamper installed policy");
    let refused = mvmctl_isolated(home.path())
        .args(["pack", "info", "runtime/go"])
        .output()
        .expect("inspect tampered pack");
    assert!(!refused.status.success());
    assert!(!String::from_utf8_lossy(&refused.stdout).contains("Publisher issuer:"));

    let refused_verify = mvmctl_isolated(home.path())
        .args(["pack", "verify", "runtime/go"])
        .output()
        .expect("verify tampered pack");
    assert!(!refused_verify.status.success());
    assert!(!String::from_utf8_lossy(&refused_verify.stdout).contains("Verified runtime/go"));

    std::fs::write(cached_policy, policy).expect("restore signed policy");
    let cached_bundle = mvm_core::config::mvm_cache_dir_at(home.path())
        .join("registry-packs")
        .join(digest)
        .join("manifest.sigstore.json");
    std::fs::write(&cached_bundle, b"invalid signature bundle").expect("tamper installed bundle");
    let refused_signature = mvmctl_isolated(home.path())
        .args(["pack", "verify", "runtime/go"])
        .output()
        .expect("verify invalid signature");
    assert!(!refused_signature.status.success());
    assert!(!String::from_utf8_lossy(&refused_signature.stdout).contains("Signer identity:"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::write(
            cached_bundle,
            include_bytes!(
                "../crates/mvm-cli/tests/fixtures/signed-registry-go/manifest.sigstore.json"
            ),
        )
        .expect("restore signed bundle");
        let revocation_dir = home.path().join("registry/revocations");
        std::fs::create_dir_all(&revocation_dir).expect("revocation directory");
        std::fs::set_permissions(&revocation_dir, std::fs::Permissions::from_mode(0o700))
            .expect("private revocation directory");
        let trust_path = revocation_dir.join("trust.toml");
        std::fs::write(
            &trust_path,
            "schema_version = 1\nissuer = 'independent release issuer'\naccepted_identities = ['independent release identity']\n",
        )
        .expect("revocation trust");
        std::fs::set_permissions(&trust_path, std::fs::Permissions::from_mode(0o600))
            .expect("private revocation trust");
        let refused_missing_feed = mvmctl_isolated(home.path())
            .args(["pack", "verify", "runtime/go"])
            .output()
            .expect("verify without configured revocation feed");
        assert!(!refused_missing_feed.status.success());
        assert!(
            String::from_utf8_lossy(&refused_missing_feed.stderr).contains("revocation"),
            "{}",
            String::from_utf8_lossy(&refused_missing_feed.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&refused_missing_feed.stdout).contains("Signer identity:")
        );
    }
}

#[test]
fn search_reads_a_file_registry_and_marks_installed_packs() {
    let home = tempfile::tempdir().unwrap();
    let registry = tempfile::tempdir().unwrap();
    stage_pack_registry(registry.path());
    let out = mvmctl_isolated(home.path())
        .env(
            "MVM_PACK_REGISTRY",
            format!("file://{}", registry.path().display()),
        )
        .args(["search", "--json"])
        .output()
        .expect("run mvmctl search --json");
    assert!(
        out.status.success(),
        "search must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("search --json emits rows");
    assert_eq!(rows[0]["pack"], "runtime/python");
    assert_eq!(rows[0]["installed"], false);
}

/// The staged bundle is not a Sigstore bundle, so the default build's verifier
/// rejects it. The refusal must come from that check, not from a build with no
/// verifier compiled in: a default build that cannot verify cannot get past
/// the signed image set either.
#[test]
fn pull_refuses_a_pack_whose_signature_does_not_verify_and_installs_nothing() {
    let home = tempfile::tempdir().unwrap();
    let registry = tempfile::tempdir().unwrap();
    stage_pack_registry(registry.path());
    // An empty-but-present trust policy reaches signature verification, so
    // the refusal below comes from the checker, not policy bootstrap.
    let registry_state = home.path().join("registry");
    std::fs::create_dir_all(&registry_state).unwrap();
    std::fs::write(
        registry_state.join("publishers.toml"),
        br#"schema_version = 1

[[publishers]]
namespace = "runtime"
issuer = "https://token.actions.githubusercontent.com"
accepted_identities = ["https://github.com/tinylabscom/mvm-packs/.github/workflows/publish.yml@refs/heads/main"]
"#,
    )
    .unwrap();
    let out = mvmctl_isolated(home.path())
        .env(
            "MVM_PACK_REGISTRY",
            format!("file://{}", registry.path().display()),
        )
        .args(["pull", "runtime/python"])
        .output()
        .expect("run mvmctl pull");
    assert!(
        !out.status.success(),
        "pull must refuse a pack whose signature does not verify"
    );
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        shown.contains("signature is invalid"),
        "the refusal must come from signature verification: {shown}"
    );
    assert!(
        !shown.contains("manifest-verify feature disabled"),
        "a default build must carry the verifier: {shown}"
    );
    assert!(
        !home.path().join("registry/packs.lock.toml").exists(),
        "no pin may be recorded for an unverified pack"
    );
    assert!(
        !home.path().join("cache/registry-packs").exists(),
        "nothing may be installed for an unverified pack"
    );
}

#[test]
fn pack_registry_ls_starts_empty_and_rm_unpinned_is_a_no_op() {
    let home = tempfile::tempdir().unwrap();
    for argv in [
        ["pack", "ls", "--json"].as_slice(),
        ["pack", "registry", "ls", "--json"].as_slice(),
    ] {
        let out = mvmctl_isolated(home.path())
            .args(argv)
            .output()
            .expect("run pack ls --json");
        assert!(
            out.status.success(),
            "{argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rows: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("ls --json emits rows");
        assert!(rows.as_array().expect("rows").is_empty());
    }

    for argv in [
        ["pack", "rm", "runtime/python"].as_slice(),
        ["pack", "registry", "rm", "runtime/python"].as_slice(),
    ] {
        let out = mvmctl_isolated(home.path())
            .args(argv)
            .output()
            .expect("run pack rm");
        assert!(
            out.status.success(),
            "{argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(shown.contains("not pinned"), "{shown}");
    }
}

#[test]
fn pack_update_dispatches_by_exact_target_shape() {
    let home = tempfile::tempdir().unwrap();
    let missing_registry = format!("file://{}", home.path().join("missing-registry").display());
    let run = |command: &[&str]| {
        mvmctl_isolated(home.path())
            .env("MVM_PACK_REGISTRY", &missing_registry)
            .args(command)
            .output()
            .expect("run pack update")
    };
    let workload = run(&["pack", "update", "runtime/python"]);
    let legacy = run(&["pack", "registry", "update", "runtime/python"]);
    assert!(!workload.status.success());
    assert!(!legacy.status.success());
    assert_eq!(workload.stderr, legacy.stderr);
}

/// `machine run --manifest <app.mvmpkg> -- <cmd>` parses as a bundle-archive
/// launch, and an archive that does not verify is refused at the verification
/// step — before install, admission, or any backend — with nothing installed.
#[test]
fn machine_run_refuses_an_unverifiable_bundle_archive_before_booting() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("app.mvmpkg");
    std::fs::write(&archive, b"not a signed bundle").unwrap();
    let state = tmp.path().join("state");

    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .env("HOME", tmp.path())
        .env("MVM_HOME", &state)
        .env("MVM_NO_AUTO_DEV", "1")
        .args(["machine", "run", "--manifest"])
        .arg(&archive)
        .args(["--", "true"])
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "an unverifiable archive must not run"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("verifying bundle archive"),
        "the refusal must come from bundle verification: {stderr}"
    );
    let installed = std::fs::read_dir(state.join("bundles"))
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(installed, 0, "a refused archive installs nothing");
}

#[test]
fn image_revocations_fail_closed_without_an_applied_signed_list() {
    let home = tempfile::tempdir().expect("tempdir");
    let missing = mvmctl_isolated(home.path())
        .args(["image", "revocations", "status"])
        .output()
        .expect("run status");
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("mvmctl image revocations update"),
        "{stderr}"
    );

    let document = home.path().join("revocations.json");
    let bundle = home.path().join("revocations.json.bundle");
    std::fs::write(
        &document,
        br#"{"schema_version":1,"revocations":[],"issued_at":"2026-01-01T00:00:00Z","not_after":"2026-02-01T00:00:00Z"}"#,
    )
    .expect("document");
    std::fs::write(&bundle, b"not a sigstore bundle").expect("bundle");
    let refused = mvmctl_isolated(home.path())
        .args(["image", "revocations", "update", "--document"])
        .arg(&document)
        .arg("--bundle")
        .arg(&bundle)
        .output()
        .expect("run update");
    assert!(!refused.status.success());
    assert!(
        !home
            .path()
            .join("image-set-revocations/checkpoint.json")
            .exists(),
        "a refused list must not advance the checkpoint"
    );
}

/// `machine telemetry` reads what the host collected, so its help names the
/// follow and JSON modes and the record cap.
#[test]
fn machine_telemetry_help_names_follow_json_and_tail() {
    let help = help_text(&["machine", "telemetry", "--help"]);
    for flag in ["--follow", "--json", "--tail"] {
        assert!(help.contains(flag), "missing {flag}: {help}");
    }
    assert!(help.contains("Name of the machine"), "{help}");
}

/// The optional pre-warm path: `image pull --warm` and `image dev ensure
/// --warm` are advertised, and `pool warm --help` says which images a bare
/// `pool warm` picks and that a run already leaves a standby behind.
#[test]
fn warm_path_flags_are_advertised() {
    let pull = help_text(&["image", "pull", "--help"]);
    assert!(pull.contains("--warm"), "{pull}");

    let ensure = help_text(&["image", "dev", "ensure", "--help"]);
    assert!(ensure.contains("--warm"), "{ensure}");

    let short = help_text(&["pool", "warm", "--help"]);
    for needle in [
        "--default",
        "--image",
        "with neither, of the most recently pulled images",
        "(the default image when nothing was pulled)",
    ] {
        assert!(
            short.contains(needle),
            "pool warm --help missing {needle:?}: {short}"
        );
    }
    let warm = help_text(&["help", "pool", "warm"]);
    for needle in [
        "most recently pulled",
        "residency standby target",
        "With no pulled images, the default image.",
        "Every unnamed run already leaves one standby",
    ] {
        assert!(
            warm.contains(needle),
            "pool warm help missing {needle:?}: {warm}"
        );
    }
}

#[test]
fn pool_warm_refuses_default_together_with_an_image() {
    let out = Command::new(env!("CARGO_BIN_EXE_mvmctl"))
        .args(["pool", "warm", "--default", "--image", "alpine"])
        .output()
        .expect("run pool warm");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}

/// The refill a run starts in the background is an internal verb: it parses,
/// but `pool --help` does not list it.
#[test]
fn pool_refill_is_hidden_from_help() {
    let pool = help_text(&["pool", "--help"]);
    assert!(pool.contains("warm"), "{pool}");
    assert!(!pool.contains("refill"), "{pool}");
    let refill = help_text(&["pool", "refill", "--help"]);
    for flag in ["--cpus", "--memory-mib", "--image"] {
        assert!(refill.contains(flag), "{refill}");
    }
}

#[test]
fn bench_fit_exit_status_follows_the_verdict() {
    let home = tempfile::tempdir().unwrap();
    let inventory = home.path().join("host.json");
    std::fs::write(
        &inventory,
        r#"{"total_vcpus": 8, "total_mem_mib": 4096, "total_disk_gib": 50}"#,
    )
    .unwrap();
    let fit = |units: &str| {
        mvmctl_isolated(home.path())
            .args([
                "bench",
                "fit",
                "--vcpus",
                "1",
                "--memory-mib",
                "256",
                "--units",
                units,
            ])
            .arg("--inventory")
            .arg(&inventory)
            .output()
            .expect("run mvmctl bench fit")
    };
    let ok = fit("2");
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(ok.status.success(), "{stdout}");
    assert!(stdout.trim_end().ends_with("fits"), "{stdout}");
    let no = fit("100");
    let stdout = String::from_utf8_lossy(&no.stdout);
    assert!(!no.status.success(), "{stdout}");
    assert!(stdout.contains("does not fit: memory"), "{stdout}");
}

/// `mvmctl machine build` run in `cwd` against an isolated home, with nothing
/// on `PATH` for it to run.
fn machine_build_in(cwd: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mvmctl"));
    command
        .current_dir(cwd)
        .env("HOME", cwd.join("home"))
        .env("MVM_HOME", cwd.join("home"))
        .env("PATH", cwd.join("empty-path"))
        .args(["machine", "build"]);
    command
}

#[test]
fn machine_build_refuses_a_source_that_is_neither_a_manifest_nor_a_flake() {
    let sandbox = tempfile::tempdir().expect("sandbox");
    // Stops the manifest walk-up at the sandbox.
    std::fs::create_dir(sandbox.path().join(".git")).expect("boundary");
    let flake_only = sandbox.path().join("flake-only");
    std::fs::create_dir(&flake_only).expect("flake dir");
    std::fs::write(flake_only.join("flake.nix"), "{ outputs = _: {}; }\n").expect("flake");

    for source in ["openclaw", "flake-only", "."] {
        let output = machine_build_in(sandbox.path())
            .arg(source)
            .output()
            .expect("run machine build");
        assert!(!output.status.success(), "{source} must be refused");
        let stderr = String::from_utf8_lossy(&output.stderr);
        for expected in ["mvm.toml", "--flake"] {
            assert!(stderr.contains(expected), "{source}: {stderr}");
        }
    }

    let output = machine_build_in(sandbox.path())
        .args(["--output", "image.elf"])
        .output()
        .expect("run machine build");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unexpected argument '--output'"),
        "{stderr}"
    );
}

#[test]
fn a_manifest_named_mvmfile_toml_still_builds() {
    let sandbox = tempfile::tempdir().expect("sandbox");
    let project = sandbox.path().join("project");
    std::fs::create_dir(&project).expect("project dir");
    std::fs::write(project.join("Mvmfile.toml"), "flake = \".\"\n").expect("manifest");
    std::fs::write(project.join("flake.nix"), "{ outputs = _: {}; }\n").expect("flake");
    // Stands in for the builder VM's output.
    let built = sandbox.path().join("built");
    std::fs::create_dir(&built).expect("stub output");
    std::fs::write(built.join("vmlinux"), b"kernel").expect("stub kernel");
    std::fs::write(built.join("rootfs.ext4"), b"rootfs").expect("stub rootfs");
    let sidecar = serde_json::json!({
        "name": "project", "accessible": true, "sealed": false,
        "entrypointKind": "command", "initSystem": "initramfs-agent",
        "expectedBootMs": 300, "agentBinary": "real", "rootlessEntrypoint": true,
        "hypervisor": "hvf", "overlayAware": true
    });
    std::fs::write(built.join("mvm-meta.json"), sidecar.to_string()).expect("stub sidecar");

    for source in ["project", "project/Mvmfile.toml"] {
        let output = machine_build_in(sandbox.path())
            .env("MVM_BUILD_STUB_OUTDIR", &built)
            .args([source, "--dev"])
            .output()
            .expect("run machine build");
        assert!(
            output.status.success(),
            "{source}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
