//! Tests for `scripts/smoke-fresh-install.sh`, the release gate that installs a
//! tag into a throwaway HOME and runs the README's first command.
//!
//! The real smoke needs a published release and a host that boots guests, so
//! these drive the script with a stand-in installer that puts a fake `mvmctl`
//! on the throwaway PATH. What is under test is the verdict: a smoke that
//! cannot go red is a gate that reports green over a broken release.
//!
//! The smoke boots four times: the README's first command, the same command
//! again from the same HOME, a boot binding an SDK host service, and a boot
//! granted egress to one host. The fake answers all four, and caches a runtime
//! overlay the way a release binary's first boot does, so the second boot has
//! something to reuse.
//!
//! The same boots run against an unpublished release archive when
//! `MVM_SMOKE_ARCHIVE` names one; the release workflow does that before it
//! publishes anything.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/smoke-fresh-install.sh")
}

/// An installer that writes `mvmctl_body` to `$HOME/.local/bin/mvmctl`, and
/// exits with `status`.
fn stand_in_installer(dir: &Path, mvmctl_body: &str, status: i32) -> PathBuf {
    let installer = dir.join("install.sh");
    let script = format!(
        "#!/bin/sh\nset -eu\nmkdir -p \"$HOME/.local/bin\"\ncat > \"$HOME/.local/bin/mvmctl\" <<'MVMCTL'\n{mvmctl_body}\nMVMCTL\nchmod 0755 \"$HOME/.local/bin/mvmctl\"\necho installed\nexit {status}\n"
    );
    std::fs::write(&installer, script).unwrap();
    installer
}

/// A fake `mvmctl` that reports `version` and answers `machine run` with
/// `run_body`, which sees the command's argv as `"$@"` after `machine run`.
/// Every run first caches a runtime overlay unless one is already cached, as
/// a release binary's first boot does.
fn fake_mvmctl(version: &str, run_body: &str) -> String {
    fake_mvmctl_with(version, CACHE_OVERLAY_ONCE, run_body)
}

/// [`fake_mvmctl`] with `prelude` in place of the overlay cache step.
fn fake_mvmctl_with(version: &str, prelude: &str, run_body: &str) -> String {
    // The run body expects `--`; cleanup's `machine stop --all` must not enter it.
    format!(
        "#!/bin/sh\ncase \"$1\" in\n  --version) echo 'mvmctl {version}' ;;\n  machine) [ \"$2\" != ps ] || {{ echo '[]'; exit 0; }}\n    shift 2\n    [ \"$1\" != --all ] || exit 0\n{prelude}\n{run_body}\n    ;;\nesac"
    )
}

/// Install a runtime overlay into the cache when none is there yet.
const CACHE_OVERLAY_ONCE: &str = "    cache=\"$HOME/.mvm/cache/runtime-overlay/1.2.3/aarch64\"; \
     [ -f \"$cache/overlay.ext4\" ] || { mkdir -p \"$cache\"; echo overlay > \"$cache/overlay.ext4\"; }";

/// Install the initramfs on every run, the way a boot that rejects its cached
/// copy fetches it again: a new file renamed over the old one.
const REFETCH_INITRAMFS_EVERY_RUN: &str = "    cache=\"$HOME/.mvm/cache/initramfs/1.2.3/aarch64\"; \
     mkdir -p \"$cache\"; echo initramfs > \"$cache/initramfs.new\"; \
     mv \"$cache/initramfs.new\" \"$cache/initramfs.cpio.gz\"";

/// Cache the overlay once, and rewrite a validation stamp beside it on every
/// run, as the resolver may without fetching anything.
const CACHE_OVERLAY_ONCE_AND_RESTAMP: &str = "    cache=\"$HOME/.mvm/cache/runtime-overlay/1.2.3/aarch64\"; \
     [ -f \"$cache/overlay.ext4\" ] || { mkdir -p \"$cache\"; echo overlay > \"$cache/overlay.ext4\"; }; \
     echo stamp > \"$cache/.validated.new\"; mv \"$cache/.validated.new\" \"$cache/.validated-v1.json\"";

/// Print the token the command after `--` would print, as a guest would: the
/// argument of `echo`, or of the first `echo` in an `sh -c` script.
const ECHO_TOKEN: &str = "    while [ \"$1\" != -- ]; do shift; done; shift\n\
     if [ \"$1\" = sh ]; then set -- $3; while [ \"$1\" != echo ]; do shift; done; fi\n\
     [ \"$1\" = echo ] && shift; echo \"${1%;}\"";

/// Fail the Nth and later `machine run`, counting in the throwaway HOME.
fn fail_from_run(n: u32, message: &str) -> String {
    format!(
        "    runs=$(( $(cat \"$HOME/runs\" 2>/dev/null || echo 0) + 1 )); echo \"$runs\" > \"$HOME/runs\"\n\
         if [ \"$runs\" -ge {n} ]; then echo '{message}' >&2; exit 1; fi\n{ECHO_TOKEN}"
    )
}

struct Smoke {
    dir: tempfile::TempDir,
}

impl Smoke {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn out(&self) -> PathBuf {
        self.dir.path().join("out")
    }

    fn run(&self, installer: &Path, version: Option<&str>, envs: &[(&str, &str)]) -> Output {
        let mut command = self.command(version, envs);
        command.env("MVM_SMOKE_INSTALLER", installer);
        command.output().unwrap()
    }

    fn run_archive(&self, archive: &Path, version: Option<&str>) -> Output {
        self.run_archive_with(archive, version, &[])
    }

    fn run_archive_with(
        &self,
        archive: &Path,
        version: Option<&str>,
        envs: &[(&str, &str)],
    ) -> Output {
        let mut command = self.command(version, envs);
        command
            .env("MVM_SMOKE_ARCHIVE", archive)
            .env_remove("MVM_SMOKE_INSTALLER");
        command.output().unwrap()
    }

    fn command(&self, version: Option<&str>, envs: &[(&str, &str)]) -> Command {
        let mut command = Command::new("sh");
        command
            .arg(script())
            .env("MVM_SMOKE_OUT", self.out())
            .env_remove("MVM_SMOKE_ARCHIVE")
            .env_remove("MVM_SMOKE_GUEST_RUNTIME")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("GITHUB_STEP_SUMMARY");
        if let Some(version) = version {
            command.arg(version);
        }
        for (key, value) in envs {
            command.env(key, value);
        }
        command
    }

    fn transcript(&self) -> String {
        std::fs::read_to_string(self.out().join("transcript.log")).unwrap_or_default()
    }
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A launch reads only the local cache, so a pull that fails leaves the
/// README's first command nothing to run: the smoke stops there and names the
/// step.
#[test]
fn a_failed_preparation_step_fails_before_the_first_command() {
    let smoke = Smoke::new();
    let mvmctl = fake_mvmctl("1.2.3", ECHO_TOKEN).replace(
        "  machine) shift 2",
        "  image) echo 'registry unreachable' >&2; exit 1 ;;\n  machine) shift 2",
    );
    let installer = stand_in_installer(smoke.dir.path(), &mvmctl, 0);

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert!(!output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("FAIL: 'mvmctl image pull alpine' exited 1"),
        "{transcript}"
    );
    assert!(
        transcript.contains("registry unreachable"),
        "the transcript must carry the step's stderr: {transcript}"
    );
    assert!(
        !transcript.contains("=== first command"),
        "the first command must not run after a failed pull: {transcript}"
    );
}

#[test]
fn cold_first_boot_runs_before_any_image_pull() {
    let smoke = Smoke::new();
    let mvmctl = fake_mvmctl("1.2.3", ECHO_TOKEN).replace(
        "  machine)",
        "  image) [ \"$3\" != alpine ] || { echo 'premature alpine pull' >&2; exit 1; } ;;\n  machine)",
    );
    let installer = stand_in_installer(smoke.dir.path(), &mvmctl, 0);

    let output = smoke.run(&installer, Some("v1.2.3"), &[("MVM_SMOKE_COLD_FIRST", "1")]);

    assert!(output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    let first = transcript.find("=== first command").unwrap();
    assert!(
        !transcript[..first].contains("=== prepare:"),
        "{transcript}"
    );
}

#[test]
fn cleanup_retries_a_transient_concurrent_write_without_losing_the_boot_verdict() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", ECHO_TOKEN), 0);
    let bin = smoke.dir.path().join("fake-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let rm = bin.join("rm");
    std::fs::write(
        &rm,
        r#"#!/bin/sh
if [ "$1" = -rf ]; then
  case "$2" in
    /tmp/mvm-fresh.*|/private/tmp/mvm-fresh.*)
      if [ ! -f "$MVM_TEST_RM_ONCE" ]; then
        printf '%s\n' "$2" > "$MVM_TEST_RM_ONCE"
        echo 'simulated concurrent write during removal' >&2
        exit 1
      fi ;;
  esac
fi
exec /bin/rm "$@"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&rm, std::fs::Permissions::from_mode(0o755)).unwrap();
    let marker = smoke.dir.path().join("first-rm");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

    let output = smoke.run(
        &installer,
        Some("v1.2.3"),
        &[
            ("PATH", &path),
            ("MVM_TEST_RM_ONCE", marker.to_str().unwrap()),
        ],
    );

    assert!(output.status.success(), "{}", combined(&output));
    assert!(
        combined(&output).contains("simulated concurrent write"),
        "the retry must be exercised"
    );
    assert!(!std::path::Path::new(std::fs::read_to_string(marker).unwrap().trim()).exists());
    assert!(smoke.transcript().contains("PASS: mvmctl 1.2.3 installed"));
}

#[test]
fn a_first_command_that_prints_the_token_passes() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", ECHO_TOKEN), 0);

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert!(output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("PASS: mvmctl 1.2.3 installed in"),
        "{transcript}"
    );
    assert!(
        transcript.contains("mvmctl machine run --image alpine -- echo mvm-fresh-install-"),
        "the transcript must name the command it ran: {transcript}"
    );
    assert!(
        transcript.contains("second boot from the same HOME (mvmctl machine run --name smoke-second --image alpine -- echo mvm-fresh-install-")
            && transcript.contains("-second </dev/null)"),
        "the transcript must name the second boot's command: {transcript}"
    );
    assert!(
        transcript
            .contains("mvmctl machine run --name smoke-sdk --image alpine --host-service host.time.v1 -- sh -c")
            && transcript.contains("/mvm/sdk/lib/libmvm_host_services.so"),
        "the transcript must name the SDK boot's command: {transcript}"
    );
    assert!(
        transcript.contains("runtime-overlay/1.2.3/aarch64/overlay.ext4"),
        "the transcript must carry the cache the second boot was held to: {transcript}"
    );
    assert!(
        transcript.contains(
            "mvmctl machine run --image curlimages/curl:8.21.0 --allow-host example.com -- sh -c \"curl -fsS -o /dev/null https://example.com/ && echo mvm-fresh-install-"
        ),
        "the transcript must name the egress boot's command: {transcript}"
    );
    let prepared: Vec<usize> = [
        "prepare: mvmctl image pull alpine",
        "prepare: mvmctl image pull curlimages/curl:8.21.0",
        "first command (mvmctl machine run --image alpine -- echo",
    ]
    .iter()
    .map(|step| {
        transcript
            .find(step)
            .unwrap_or_else(|| panic!("the transcript must show `{step}`: {transcript}"))
    })
    .collect();
    assert!(
        prepared.windows(2).all(|pair| pair[0] < pair[1]),
        "the README's pulls must run, in order, before the first command: {transcript}"
    );
    for step in ["first command", "second boot", "SDK boot", "egress boot"] {
        assert!(
            transcript.contains(&format!("--- {step} exited 0 after ")),
            "the transcript must time the {step}: {transcript}"
        );
    }
    assert!(
        transcript.contains("second boot:    ")
            && transcript.contains("SDK boot:       ")
            && transcript.contains("egress boot:    "),
        "the transcript must summarise every boot's time: {transcript}"
    );
    assert!(
        transcript.contains("a second boot from the same HOME in")
            && transcript.contains("a boot binding host.time.v1 saw the SDK sidecar in")
            && transcript.contains("a boot allowed example.com fetched it in"),
        "{transcript}"
    );
    assert_eq!(
        std::fs::read_to_string(smoke.out().join("boot-results.jsonl")).unwrap(),
        concat!(
            "{\"name\":\"cold\",\"result\":\"success\"}\n",
            "{\"name\":\"cache-reuse\",\"result\":\"success\"}\n",
            "{\"name\":\"sdk-sidecar\",\"result\":\"success\"}\n",
            "{\"name\":\"egress\",\"result\":\"success\"}\n"
        ),
        "each completed boot must emit exactly one structured success record"
    );
}

/// A release whose network endpoint dies after the guest authenticates boots
/// every workload that has no grant, so only a boot that grants egress fails.
/// That is how v0.22.0 shipped: its static endpoint made a syscall its seccomp
/// filter did not list, and no lane ran an egress grant on the shipped binary.
#[test]
fn an_egress_boot_that_fails_fails_the_smoke() {
    let smoke = Smoke::new();
    let body = format!(
        "    case \" $* \" in *' --allow-host example.com '*) \
         echo \"Error: VM snug-pika: waiting for the network endpoint's authenticated session: failed to fill whole buffer\" >&2; exit 1 ;; esac\n{ECHO_TOKEN}"
    );
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", &body), 0);

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("--- SDK boot exited 0 after "),
        "every boot without a grant passed: {transcript}"
    );
    assert!(
        transcript.contains("FAIL: the egress boot exited 1"),
        "{transcript}"
    );
    assert!(
        transcript.contains("waiting for the network endpoint's authenticated session"),
        "the transcript must carry the egress boot's stderr: {transcript}"
    );
    assert_eq!(
        std::fs::read_to_string(smoke.out().join("boot-results.jsonl")).unwrap(),
        concat!(
            "{\"name\":\"cold\",\"result\":\"success\"}\n",
            "{\"name\":\"cache-reuse\",\"result\":\"success\"}\n",
            "{\"name\":\"sdk-sidecar\",\"result\":\"success\"}\n"
        ),
        "a failed egress boot must never acquire a success record"
    );
}

#[test]
fn an_egress_boot_over_budget_fails_and_is_stopped() {
    let smoke = Smoke::new();
    let body =
        format!("    case \" $* \" in *' --allow-host '*) exec sleep 600 ;; esac\n{ECHO_TOKEN}");
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", &body), 0);

    let started = std::time::Instant::now();
    let output = smoke.run(
        &installer,
        Some("v1.2.3"),
        &[("MVM_SMOKE_EGRESS_RUN_BUDGET_SECS", "2")],
    );

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("FAIL: the egress boot did not finish within 2s"),
        "{}",
        smoke.transcript()
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(120),
        "the budget must stop the egress boot, not wait for it"
    );
}

/// Pack `files` (name, body) as `mvmctl-x86_64-unknown-linux-gnu/<name>` into
/// a gzipped tarball shaped like the one the release workflow uploads.
fn release_archive(dir: &Path, files: &[(&str, &str)]) -> PathBuf {
    let stage = dir.join("stage");
    let top = stage.join("mvmctl-x86_64-unknown-linux-gnu");
    std::fs::create_dir_all(&top).unwrap();
    for (name, body) in files {
        let path = top.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let archive = dir.join("mvmctl-x86_64-unknown-linux-gnu.tar.gz");
    let status = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&stage)
        .arg("mvmctl-x86_64-unknown-linux-gnu")
        .status()
        .unwrap();
    assert!(status.success());
    archive
}

/// A fake `mvmctl` whose bootstrap reports the guest runtime it finds in
/// `guest-runtime/` beside its real path, and the pieces it assembles from it,
/// the way a release binary does; its doctor names that archive.
fn runtime_adopting_mvmctl() -> String {
    runtime_adopting_mvmctl_with(
        "[mvm] Runtime overlay, initramfs and SDK sidecars assembled from release guest runtime $name (0123456789ab).",
        "  guest runtime: OK (release archive $name 0123456789ab — assembled from the release guest runtime — \
         runtime overlay: archive 0123456789ab (this release); initramfs: archive 0123456789ab (this release))",
    )
}

/// [`runtime_adopting_mvmctl`] printing `assembled` after adopting each
/// staged runtime, and `doctor_line` from `mvmctl doctor`. Both see the
/// runtime's file name as `$name`.
fn runtime_adopting_mvmctl_with(assembled: &str, doctor_line: &str) -> String {
    format!(
        "#!/bin/sh\nruntimes=\"$(dirname \"$(readlink -f \"$0\")\")/guest-runtime\"\n\
         case \"$1\" in\n  --version) echo 'mvmctl 1.2.3' ;;\n  \
         bootstrap) for f in \"$runtimes\"/*; do [ -f \"$f\" ] || continue; name=\"$(basename \"$f\")\"; \
         echo \"[mvm] Guest runtime $name ready (installed beside mvmctl).\" >&2; \
         echo \"{assembled}\" >&2; done ;;\n  \
         doctor) for f in \"$runtimes\"/*; do [ -f \"$f\" ] || continue; name=\"$(basename \"$f\")\"; \
         echo \"{doctor_line}\"; done ;;\n  \
         machine) shift 2\n{CACHE_OVERLAY_ONCE}\n{ECHO_TOKEN}\n    ;;\nesac"
    )
}

/// Run the archive smoke with `mvmctl` and an unpublished guest runtime staged
/// beside it.
fn run_with_guest_runtime(smoke: &Smoke, mvmctl: &str) -> Output {
    let archive = release_archive(smoke.dir.path(), &[("mvmctl", mvmctl)]);
    let runtime = smoke.dir.path().join("mvm-guest-bins-v1.2.3.tar.gz");
    std::fs::write(&runtime, b"runtime").unwrap();
    smoke.run_archive_with(
        &archive,
        Some("v1.2.3"),
        &[("MVM_SMOKE_GUEST_RUNTIME", runtime.to_str().unwrap())],
    )
}

/// The release workflow stages the guest runtime it is about to publish beside
/// the unpublished mvmctl, and the smoke passes only when bootstrap adopts it
/// from there.
#[test]
fn an_unpublished_guest_runtime_is_adopted_from_beside_mvmctl() {
    let smoke = Smoke::new();
    let archive = release_archive(smoke.dir.path(), &[("mvmctl", &runtime_adopting_mvmctl())]);
    let runtime = smoke.dir.path().join("mvm-guest-bins-v1.2.3.tar.gz");
    std::fs::write(&runtime, b"runtime").unwrap();

    let output = smoke.run_archive_with(
        &archive,
        Some("v1.2.3"),
        &[("MVM_SMOKE_GUEST_RUNTIME", runtime.to_str().unwrap())],
    );

    assert!(output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    for expected in [
        "guest runtime: mvm-guest-bins-v1.2.3.tar.gz adopted from beside mvmctl",
        "guest runtime: launch pieces assembled from mvm-guest-bins-v1.2.3.tar.gz",
        "release archive mvm-guest-bins-v1.2.3.tar.gz 0123456789ab",
    ] {
        assert!(transcript.contains(expected), "{expected}\n{transcript}");
    }
}

/// A launch refuses a runtime with no release signature, which is all a dry run
/// can stage. The smoke must not report that refusal as a failure of the
/// archive, and must not claim a boot it never made.
#[test]
fn an_unsigned_guest_runtime_is_checked_but_not_booted() {
    let smoke = Smoke::new();
    let output = run_with_guest_runtime(&smoke, &runtime_adopting_mvmctl());

    assert!(output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(transcript.contains("PASS (boots skipped)"), "{transcript}");
    assert!(!transcript.contains("its first microVM"), "{transcript}");
}

/// The signed candidate a tag run stages is booted as before.
#[test]
fn a_signed_guest_runtime_is_booted() {
    let smoke = Smoke::new();
    let archive = release_archive(smoke.dir.path(), &[("mvmctl", &runtime_adopting_mvmctl())]);
    let runtime = smoke.dir.path().join("mvm-guest-bins-v1.2.3.tar.gz");
    for suffix in ["", ".sha256", ".bundle", ".sha256.bundle"] {
        std::fs::write(format!("{}{suffix}", runtime.display()), b"x").unwrap();
    }

    let output = smoke.run_archive_with(
        &archive,
        Some("v1.2.3"),
        &[("MVM_SMOKE_GUEST_RUNTIME", runtime.to_str().unwrap())],
    );

    assert!(output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(!transcript.contains("boots skipped"), "{transcript}");
    assert!(transcript.contains("PASS: mvmctl 1.2.3"), "{transcript}");
}

/// A launch authenticates the runtime its pieces came from, so the checksum and
/// both signature bundles must be staged with the archive; the bare archive is
/// refused at the first boot.
#[test]
fn a_signed_guest_runtime_is_staged_with_its_checksum_and_bundles() {
    let smoke = Smoke::new();
    let lister = "#!/bin/sh\ncase \"$1\" in\n  --version) echo 'mvmctl 1.2.3' ;;\n  \
                  bootstrap) ls \"$(dirname \"$(readlink -f \"$0\")\")/guest-runtime\" >&2 ;;\nesac";
    let archive = release_archive(smoke.dir.path(), &[("mvmctl", lister)]);
    let runtime = smoke.dir.path().join("mvm-guest-bins-v1.2.3.tar.gz");
    for suffix in ["", ".sha256", ".bundle", ".sha256.bundle"] {
        std::fs::write(format!("{}{suffix}", runtime.display()), b"x").unwrap();
    }

    smoke.run_archive_with(
        &archive,
        Some("v1.2.3"),
        &[("MVM_SMOKE_GUEST_RUNTIME", runtime.to_str().unwrap())],
    );

    let transcript = smoke.transcript();
    for staged in [
        "mvm-guest-bins-v1.2.3.tar.gz\n",
        "mvm-guest-bins-v1.2.3.tar.gz.sha256\n",
        "mvm-guest-bins-v1.2.3.tar.gz.bundle\n",
        "mvm-guest-bins-v1.2.3.tar.gz.sha256.bundle\n",
    ] {
        assert!(transcript.contains(staged), "{staged}\n{transcript}");
    }
}

/// Adopting the runtime is not enough: bootstrap must assemble the launch
/// pieces from it, or the boots that follow ran on something else.
#[test]
fn a_guest_runtime_bootstrap_did_not_assemble_from_fails_the_smoke() {
    let smoke = Smoke::new();
    let output = run_with_guest_runtime(
        &smoke,
        &runtime_adopting_mvmctl_with(
            "[mvm] Runtime overlay installed from image set image-set/v0.2.4.",
            "  guest runtime: OK (release archive $name 0123456789ab)",
        ),
    );

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke.transcript().contains(
            "bootstrap did not assemble the runtime overlay, initramfs and SDK sidecars from the guest runtime mvm-guest-bins-v1.2.3.tar.gz"
        ),
        "{}",
        smoke.transcript()
    );
}

/// After the boots, doctor must name the staged archive as the pieces' origin.
#[test]
fn a_doctor_that_does_not_name_the_release_archive_fails_the_smoke() {
    let smoke = Smoke::new();
    let output = run_with_guest_runtime(
        &smoke,
        &runtime_adopting_mvmctl_with(
            "[mvm] Runtime overlay, initramfs and SDK sidecars assembled from release guest runtime $name (0123456789ab).",
            "  guest runtime: OK (no source or release archive — installed from image set image-set/v0.2.4)",
        ),
    );

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("mvmctl doctor does not name the release guest runtime"),
        "{}",
        smoke.transcript()
    );
}

/// A doctor line that names the archive and still reports a piece from the
/// image set means a boot could have attached it.
#[test]
fn a_doctor_that_reports_an_image_set_piece_fails_the_smoke() {
    let smoke = Smoke::new();
    let output = run_with_guest_runtime(
        &smoke,
        &runtime_adopting_mvmctl_with(
            "[mvm] Runtime overlay, initramfs and SDK sidecars assembled from release guest runtime $name (0123456789ab).",
            "  guest runtime: OK (release archive $name 0123456789ab — assembled from the release guest runtime — \
             runtime overlay: image set image-set/v0.2.4 (member 0.2.4))",
        ),
    );

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("reports a launch piece from the image set"),
        "{}",
        smoke.transcript()
    );
}

/// A bootstrap that never reports the staged runtime fails the smoke: the
/// pairing it exists to witness did not happen.
#[test]
fn a_guest_runtime_bootstrap_did_not_adopt_fails_the_smoke() {
    let smoke = Smoke::new();
    let archive = release_archive(
        smoke.dir.path(),
        &[("mvmctl", &fake_mvmctl("1.2.3", ECHO_TOKEN))],
    );
    let runtime = smoke.dir.path().join("mvm-guest-bins-v1.2.3.tar.gz");
    std::fs::write(&runtime, b"runtime").unwrap();

    let output = smoke.run_archive_with(
        &archive,
        Some("v1.2.3"),
        &[("MVM_SMOKE_GUEST_RUNTIME", runtime.to_str().unwrap())],
    );

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("bootstrap did not adopt the unpublished guest runtime"),
        "{}",
        smoke.transcript()
    );
}

/// The guest runtime is staged beside an unpacked archive; on its own it names
/// nothing to install.
#[test]
fn a_guest_runtime_without_an_archive_is_exit_two() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", ECHO_TOKEN), 0);

    let output = smoke.run(
        &installer,
        Some("v1.2.3"),
        &[("MVM_SMOKE_GUEST_RUNTIME", "/nonexistent.tar.gz")],
    );

    assert_eq!(output.status.code(), Some(2), "{}", combined(&output));
}

/// The release workflow runs the smoke on the archive it is about to publish.
/// mvmctl must run from the unpacked directory, where the host binaries it
/// spawns sit beside it, and the installer's bootstrap must run first.
#[test]
fn an_unpublished_archive_runs_beside_the_binaries_it_ships() {
    let smoke = Smoke::new();
    let record = smoke.dir.path().join("seen");
    let mvmctl = format!(
        "#!/bin/sh\ncase \"$1\" in\n  --version) echo 'mvmctl 1.2.3' ;;\n  \
         bootstrap) echo bootstrapped >> '{record}' ;;\n  \
         machine) shift 2\n    \
         [ -f '{record}.beside' ] || ls \"$(dirname \"$(readlink -f \"$0\")\")\" > '{record}.beside'\n\
         {CACHE_OVERLAY_ONCE}\n{ECHO_TOKEN}\n    ;;\nesac",
        record = record.display()
    );
    let archive = release_archive(
        smoke.dir.path(),
        &[
            ("mvmctl", &mvmctl),
            ("mvm-network-endpoint", "#!/bin/sh\nexit 0\n"),
        ],
    );

    let output = smoke.run_archive(&archive, Some("v1.2.3"));

    assert!(output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("PASS: mvmctl 1.2.3 installed in"),
        "{transcript}"
    );
    let unpacked = transcript
        .lines()
        .find_map(|line| line.strip_prefix("unpacked:"))
        .unwrap_or_else(|| {
            panic!("the transcript must list what the archive shipped: {transcript}")
        });
    assert!(
        unpacked
            .split_whitespace()
            .any(|name| name == "mvm-network-endpoint")
            && unpacked.split_whitespace().any(|name| name == "mvmctl"),
        "the transcript must list what the archive shipped: {transcript}"
    );
    assert_eq!(
        std::fs::read_to_string(&record).unwrap(),
        "bootstrapped\n",
        "the installer's bootstrap must run once, before the first boot"
    );
    let beside = std::fs::read_to_string(record.with_extension("beside")).unwrap();
    assert!(
        beside.lines().any(|name| name == "mvm-network-endpoint"),
        "mvmctl must resolve to the unpacked directory, beside its host binaries: {beside}"
    );
}

/// A failed bootstrap is the installer's warning, not its failure: the first
/// command retries it, and the smoke holds that command to its budget.
#[test]
fn an_archive_whose_bootstrap_fails_still_runs_the_first_command() {
    let smoke = Smoke::new();
    let mvmctl = fake_mvmctl("1.2.3", ECHO_TOKEN).replace(
        "  machine)",
        "  bootstrap) echo 'no builder image' >&2; exit 4 ;;\n  machine)",
    );
    let archive = release_archive(smoke.dir.path(), &[("mvmctl", &mvmctl)]);

    let output = smoke.run_archive(&archive, None);

    assert!(output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("bootstrap failed (mvmctl bootstrap exited 4)")
            && transcript.contains("note: the installer's bootstrap failed"),
        "{transcript}"
    );
}

#[test]
fn an_archive_that_carries_no_mvmctl_fails() {
    let smoke = Smoke::new();
    let archive = release_archive(
        smoke.dir.path(),
        &[("mvm-network-endpoint", "#!/bin/sh\nexit 0\n")],
    );

    let output = smoke.run_archive(&archive, Some("v1.2.3"));

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("holds no mvmctl-<target>/mvmctl"),
        "{}",
        smoke.transcript()
    );
}

#[test]
fn an_archive_reporting_another_version_fails() {
    let smoke = Smoke::new();
    let archive = release_archive(
        smoke.dir.path(),
        &[("mvmctl", &fake_mvmctl("0.22.0", ECHO_TOKEN))],
    );

    let output = smoke.run_archive(&archive, Some("v0.23.0"));

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("the install pinned to v0.23.0 left 'mvmctl 0.22.0' on PATH"),
        "{}",
        smoke.transcript()
    );
}

/// An archive and an installer are two answers to what to install.
#[test]
fn an_archive_and_an_installer_together_is_exit_two() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", ECHO_TOKEN), 0);
    let archive = release_archive(
        smoke.dir.path(),
        &[("mvmctl", &fake_mvmctl("1.2.3", ECHO_TOKEN))],
    );

    let output = smoke.run(
        &installer,
        Some("v1.2.3"),
        &[("MVM_SMOKE_ARCHIVE", archive.to_str().unwrap())],
    );

    assert_eq!(output.status.code(), Some(2), "{}", combined(&output));
}

/// A download-mode artifact whose VERSION is not the binary's own boots once,
/// because the first boot runs what it has just fetched, and fails from the
/// second boot on.
#[test]
fn a_second_boot_that_fails_fails_the_smoke() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(
        smoke.dir.path(),
        &fake_mvmctl(
            "1.2.3",
            &fail_from_run(2, "initramfs version mismatch: expected 1.2.3, got 1.2.2"),
        ),
        0,
    );

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("--- first command exited 0 after "),
        "{transcript}"
    );
    assert!(
        transcript.contains("FAIL: the second boot exited 1"),
        "{transcript}"
    );
    assert!(
        transcript.contains("initramfs version mismatch"),
        "the transcript must carry the second boot's stderr: {transcript}"
    );
    assert!(
        !transcript.contains("SDK boot ("),
        "no SDK boot may run after a failed second boot: {transcript}"
    );
}

#[test]
fn a_second_boot_over_budget_fails_and_is_stopped() {
    let smoke = Smoke::new();
    let body = format!(
        "    [ -f \"$HOME/booted\" ] && exec sleep 600; touch \"$HOME/booted\"\n{ECHO_TOKEN}"
    );
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", &body), 0);

    let started = std::time::Instant::now();
    let output = smoke.run(
        &installer,
        Some("v1.2.3"),
        &[("MVM_SMOKE_SECOND_RUN_BUDGET_SECS", "2")],
    );

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("FAIL: the second boot did not finish within 2s"),
        "{}",
        smoke.transcript()
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(120),
        "the budget must stop the second boot, not wait for it"
    );
}

/// A second boot that prints its token but fetched an artifact again has
/// rejected what the first cached: the overlay re-download on every boot.
#[test]
fn a_second_boot_that_fetches_again_fails() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(
        smoke.dir.path(),
        &fake_mvmctl_with("1.2.3", REFETCH_INITRAMFS_EVERY_RUN, ECHO_TOKEN),
        0,
    );

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("--- second boot exited 0 after "),
        "the second boot itself succeeded: {transcript}"
    );
    assert!(
        transcript.contains(
            "FAIL: the second boot replaced or removed what the first cached, so it fetched it \
             again: initramfs/1.2.3/aarch64/initramfs.cpio.gz"
        ),
        "{transcript}"
    );
}

/// A validation stamp rewritten beside the cached overlay is the resolver's
/// bookkeeping, not a fetch: the artifacts themselves are the ones it cached.
#[test]
fn a_second_boot_that_only_restamps_the_cache_passes() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(
        smoke.dir.path(),
        &fake_mvmctl_with("1.2.3", CACHE_OVERLAY_ONCE_AND_RESTAMP, ECHO_TOKEN),
        0,
    );

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert!(output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("PASS: mvmctl 1.2.3 installed in"),
        "{transcript}"
    );
    assert!(
        !transcript.contains(".validated-v1.json"),
        "the snapshot must leave the resolver's stamps out: {transcript}"
    );
}

/// Nothing cached means nothing for the second boot to be held to, and a
/// check that has nothing to compare cannot go red.
#[test]
fn a_first_boot_that_caches_nothing_fails() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(
        smoke.dir.path(),
        &fake_mvmctl_with("1.2.3", "", ECHO_TOKEN),
        0,
    );

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("cached no runtime overlay or initramfs under"),
        "{transcript}"
    );
    assert!(
        !transcript.contains("second boot from the same HOME ("),
        "{transcript}"
    );
}

/// The SDK sidecar is downloaded only for a workload that binds an SDK host
/// service, so neither plain boot can see it refused.
#[test]
fn an_sdk_boot_that_fails_fails_the_smoke() {
    let smoke = Smoke::new();
    let body = format!(
        "    case \" $* \" in *' --host-service host.time.v1 '*) \
         echo 'SDK sidecar version mismatch: expected \"1.2.3\", cache holds \"1.2.2\"' >&2; exit 1 ;; esac\n{ECHO_TOKEN}"
    );
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", &body), 0);

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("--- second boot exited 0 after "),
        "{transcript}"
    );
    assert!(
        transcript.contains("FAIL: the SDK boot exited 1"),
        "{transcript}"
    );
    assert!(
        transcript.contains("SDK sidecar version mismatch"),
        "the transcript must carry the SDK boot's stderr: {transcript}"
    );
}

#[test]
fn an_sdk_boot_over_budget_fails_and_is_stopped() {
    let smoke = Smoke::new();
    let body =
        format!("    case \" $* \" in *' --host-service '*) exec sleep 600 ;; esac\n{ECHO_TOKEN}");
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", &body), 0);

    let started = std::time::Instant::now();
    let output = smoke.run(
        &installer,
        Some("v1.2.3"),
        &[("MVM_SMOKE_SDK_RUN_BUDGET_SECS", "2")],
    );

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("FAIL: the SDK boot did not finish within 2s"),
        "{}",
        smoke.transcript()
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(120),
        "the budget must stop the SDK boot, not wait for it"
    );
}

#[test]
fn a_first_command_that_exits_zero_without_the_token_fails() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(
        smoke.dir.path(),
        &fake_mvmctl("1.2.3", "    echo 'booted, but said nothing'"),
        0,
    );

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("exited 0 without printing mvm-fresh-install-"),
        "{}",
        smoke.transcript()
    );
}

#[test]
fn a_first_command_that_fails_fails_the_smoke() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(
        smoke.dir.path(),
        &fake_mvmctl(
            "0.18.0-rc.1",
            "    echo 'initramfs version mismatch: expected 0.18.0-rc.1, got Some(\"0.18.0\")' >&2; exit 1",
        ),
        0,
    );

    let output = smoke.run(&installer, Some("v0.18.0-rc.1"), &[]);

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("FAIL: the first command exited 1"),
        "{transcript}"
    );
    assert!(
        transcript.contains("initramfs version mismatch"),
        "the transcript must carry the command's stderr: {transcript}"
    );
}

#[test]
fn a_first_command_over_budget_fails_and_is_stopped() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(
        smoke.dir.path(),
        &fake_mvmctl("1.2.3", "    exec sleep 600"),
        0,
    );

    let started = std::time::Instant::now();
    let output = smoke.run(
        &installer,
        Some("v1.2.3"),
        &[("MVM_SMOKE_RUN_BUDGET_SECS", "2")],
    );

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("FAIL: the first command did not finish within 2s"),
        "{}",
        smoke.transcript()
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(120),
        "the budget must stop the command, not wait for it"
    );
}

#[test]
fn a_failed_install_fails_before_any_first_command() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", ECHO_TOKEN), 3);

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(
        transcript.contains("FAIL: the install exited 3"),
        "{transcript}"
    );
    assert!(
        !transcript.contains("first command ("),
        "no first command may run after a failed install: {transcript}"
    );
}

#[test]
fn a_pinned_install_that_leaves_another_version_fails() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("0.17.0", ECHO_TOKEN), 0);

    let output = smoke.run(&installer, Some("v0.18.0"), &[]);

    assert_eq!(output.status.code(), Some(1), "{}", combined(&output));
    assert!(
        smoke
            .transcript()
            .contains("the install pinned to v0.18.0 left 'mvmctl 0.17.0' on PATH"),
        "{}",
        smoke.transcript()
    );
}

/// The first command runs as a new user's would: from the throwaway HOME, with
/// none of the caller's `MVM_*` settings, the pin handed to the installer only,
/// and stdin at end-of-file rather than an inherited terminal or pipe.
#[test]
fn the_smoke_runs_in_a_rebuilt_environment_with_stdin_at_eof() {
    let smoke = Smoke::new();
    let record = smoke.dir.path().join("seen");
    let body = format!(
        "    {{ echo \"HOME=$HOME\"; echo \"MVM_HOME=${{MVM_HOME:-unset}}\"; echo \"MVM_VERSION=${{MVM_VERSION:-unset}}\"; \
         if [ -t 0 ]; then echo stdin=tty; elif [ -z \"$(cat)\" ]; then echo stdin=eof; else echo stdin=data; fi; }} > '{}'\n{ECHO_TOKEN}",
        record.display()
    );
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", &body), 0);

    let output = smoke.run(
        &installer,
        Some("v1.2.3"),
        &[("MVM_HOME", "/nonexistent/caller-state")],
    );

    assert!(output.status.success(), "{}", combined(&output));
    let seen = std::fs::read_to_string(&record).unwrap();
    assert!(seen.contains("MVM_HOME=unset"), "{seen}");
    assert!(
        seen.contains("MVM_VERSION=unset"),
        "the pin is the installer's, not the first command's: {seen}"
    );
    assert!(seen.contains("stdin=eof"), "{seen}");
    let home = seen
        .lines()
        .find_map(|line| line.strip_prefix("HOME="))
        .unwrap();
    assert!(
        home.contains("/mvm-fresh.") && home.ends_with("/home"),
        "the first command must run from the throwaway HOME, got {home}"
    );
    assert!(
        !Path::new(home).exists(),
        "the throwaway HOME must be removed afterwards"
    );
}

#[test]
fn a_usage_error_is_exit_two() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", ECHO_TOKEN), 0);

    for args in [&["--help"][..], &["v1", "v2"][..], &["v1;rm"][..]] {
        let output = Command::new("sh")
            .arg(script())
            .args(args)
            .env("MVM_SMOKE_INSTALLER", &installer)
            .env("MVM_SMOKE_OUT", smoke.out())
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            combined(&output)
        );
    }
}

#[test]
fn a_budget_that_is_not_a_positive_whole_number_is_exit_two() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", ECHO_TOKEN), 0);

    for budget in [
        "MVM_SMOKE_RUN_BUDGET_SECS",
        "MVM_SMOKE_SECOND_RUN_BUDGET_SECS",
        "MVM_SMOKE_SDK_RUN_BUDGET_SECS",
        "MVM_SMOKE_EGRESS_RUN_BUDGET_SECS",
    ] {
        for value in ["0", "1.5", "soon"] {
            let output = smoke.run(&installer, Some("v1.2.3"), &[(budget, value)]);
            assert_eq!(
                output.status.code(),
                Some(2),
                "{budget}={value}: {}",
                combined(&output)
            );
        }
    }
}

/// Each step's budget is what reports a slow step, with a transcript saying
/// which one. A job timeout below their sum would cancel the smoke first, and
/// say only that the job ran long. Both workflows that run the smoke are held
/// to it: the published-tag lanes and the unpublished-archive gate.
#[test]
fn the_job_timeout_covers_every_default_budget() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = std::fs::read_to_string(script()).unwrap();
    let budgets: u64 = [
        "MVM_SMOKE_INSTALL_BUDGET_SECS",
        "MVM_SMOKE_RUN_BUDGET_SECS",
        "MVM_SMOKE_SECOND_RUN_BUDGET_SECS",
        "MVM_SMOKE_SDK_RUN_BUDGET_SECS",
        "MVM_SMOKE_EGRESS_RUN_BUDGET_SECS",
    ]
    .iter()
    .map(|var| {
        let marker = format!("${{{var}:-");
        let start = script
            .find(&marker)
            .unwrap_or_else(|| panic!("the script must default {var}"))
            + marker.len();
        let digits: String = script[start..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse::<u64>().unwrap()
    })
    .sum();

    let workflow =
        std::fs::read_to_string(root.join(".github/workflows/release-smoke.yml")).unwrap();
    for name in ["first-run-smoke", "release-archive-smoke"] {
        let start = workflow.find(&format!("\n  {name}:\n")).unwrap() + 1;
        let rest = &workflow[start..];
        // The job ends where the next two-space-indented key begins.
        let end = rest[1..]
            .lines()
            .scan(0, |at, l| {
                let here = *at;
                *at += l.len() + 1;
                Some((here, l))
            })
            .find(|(_, l)| l.starts_with("  ") && !l.starts_with("   ") && !l.starts_with("  #"))
            .map_or(rest.len(), |(at, _)| at + 1);
        let job = &rest[..end];
        let minutes: u64 = job
            .lines()
            .find_map(|line| line.trim().strip_prefix("timeout-minutes:"))
            .unwrap_or_else(|| panic!("the {name} job must set a timeout"))
            .trim()
            .parse()
            .unwrap();

        assert!(
            minutes * 60 > budgets,
            "{name}: the job timeout ({minutes} min) must exceed the smoke's summed default \
             budgets ({budgets} s)"
        );
    }
}

/// The README's quick start sets nothing and warms nothing before its first
/// run, so neither does the smoke that runs it.
#[test]
fn the_quick_start_runs_with_no_residency_and_no_warm_up() {
    let smoke = Smoke::new();
    let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", ECHO_TOKEN), 0);

    let output = smoke.run(&installer, Some("v1.2.3"), &[]);

    assert!(output.status.success(), "{}", combined(&output));
    let transcript = smoke.transcript();
    assert!(!transcript.contains("MVM_RESIDENCY"), "{transcript}");
    assert!(!transcript.contains("pool warm"), "{transcript}");
}

/// Start `command` detached in its own session, once, recording its pid in
/// `pidfile`. The fake `mvmctl` uses it the way a run leaves a standby behind.
/// A `cleared` child keeps nothing of the smoke's environment, not even its
/// HOME, and only learns the directory to write into as `$D`.
fn detached_once(dir: &Path, pidfile: &Path, command: &str, cleared: bool) -> String {
    let spawn = dir.join("spawn.py");
    std::fs::write(
        &spawn,
        "import os, subprocess, sys\n\
         pidfile, cleared, command = sys.argv[1:4]\n\
         env = {'D': os.environ['HOME'] + '/.mvm'} if cleared == '1' else None\n\
         child = subprocess.Popen(['sh', '-c', command], start_new_session=True, env=env,\n\
             cwd='/' if env else None, stdin=subprocess.DEVNULL,\n\
             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n\
         open(pidfile, 'w').write(str(child.pid))\n",
    )
    .unwrap();
    std::fs::write(dir.join("command.sh"), command).unwrap();
    format!(
        "    [ -f '{pid}' ] || python3 '{spawn}' '{pid}' {flag} \"$(cat '{cmd}')\"",
        pid = pidfile.display(),
        spawn = spawn.display(),
        flag = u8::from(cleared),
        cmd = dir.join("command.sh").display(),
    )
}

fn alive(pid: &str) -> bool {
    Command::new("kill")
        .args(["-0", pid.trim()])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// Kills the exact process a fixture recorded in `pidfile` when the test ends,
/// however it ends, so a failing assertion cannot leave a detached writer.
struct KillOnDrop(PathBuf);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Ok(pid) = std::fs::read_to_string(&self.0) {
            let _ = Command::new("kill").args(["-9", pid.trim()]).status();
        }
    }
}

/// The throwaway root the transcript names.
fn smoke_root(smoke: &Smoke) -> PathBuf {
    let transcript = smoke.transcript();
    let home = transcript
        .lines()
        .find_map(|line| line.strip_prefix("HOME:       "))
        .unwrap_or_else(|| panic!("no HOME line: {transcript}"));
    Path::new(home).parent().unwrap().to_path_buf()
}

const STANDBY: &str =
    "cd \"$HOME\"; while :; do mkdir -p .mvm/pool; echo x >> .mvm/pool/log; sleep 0.05; done";

/// A standby the last boot spawned keeps writing into the throwaway HOME. The
/// smoke ends it before removing the root, and exits with its own verdict.
#[test]
fn a_standby_left_writing_into_the_home_is_stopped_before_the_root_is_removed() {
    for (body_ok, code) in [(true, 0), (false, 1)] {
        let smoke = Smoke::new();
        let pidfile = smoke.dir.path().join("standby.pid");
        let _guard = KillOnDrop(pidfile.clone());
        let run = if body_ok {
            ECHO_TOKEN.to_string()
        } else {
            fail_from_run(4, "egress broke")
        };
        let body = format!(
            "{}\n{run}",
            detached_once(smoke.dir.path(), &pidfile, STANDBY, false)
        );
        let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", &body), 0);

        let output = smoke.run(&installer, Some("v1.2.3"), &[]);

        assert_eq!(output.status.code(), Some(code), "{}", combined(&output));
        assert!(
            !combined(&output).contains("cleanup incomplete"),
            "{}",
            combined(&output)
        );
        assert!(!smoke_root(&smoke).exists(), "the root must be gone");
        let pid = std::fs::read_to_string(&pidfile).unwrap();
        assert!(!alive(&pid), "the standby {pid} must not outlive the smoke");
    }
}

/// A root that will not come off, whatever the reason: an `rm` that always
/// fails stands in for it, so the path is taken every time and no race decides it.
/// The leftovers are named once on stderr and the verdict is still the smoke's.
#[test]
fn a_root_that_cannot_be_removed_is_named_and_keeps_the_verdict() {
    for (body_ok, code) in [(true, 0), (false, 1)] {
        let smoke = Smoke::new();
        let bin = smoke.dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let calls = smoke.dir.path().join("rm.calls");
        let rm = bin.join("rm");
        std::fs::write(
            &rm,
            format!("#!/bin/sh\necho \"$@\" >> '{}'\nexit 1\n", calls.display()),
        )
        .unwrap();
        std::fs::set_permissions(&rm, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = if body_ok {
            ECHO_TOKEN.to_string()
        } else {
            fail_from_run(4, "egress broke")
        };
        let installer = stand_in_installer(smoke.dir.path(), &fake_mvmctl("1.2.3", &run), 0);
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

        let output = smoke.run(&installer, Some("v1.2.3"), &[("PATH", &path)]);
        let root = smoke_root(&smoke);
        let text = combined(&output);
        let leftover_exists = root.exists();
        let _ = std::fs::remove_dir_all(&root);

        assert_eq!(output.status.code(), Some(code), "{text}");
        assert!(leftover_exists, "the stub rm must leave the root: {text}");
        let marker = format!("[smoke] cleanup incomplete: {}", root.display());
        assert_eq!(text.matches(&marker).count(), 1, "{text}");
        assert!(
            std::fs::read_to_string(&calls)
                .unwrap()
                .contains(root.to_str().unwrap()),
            "rm must have been asked to remove the root"
        );
    }
}
