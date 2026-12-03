#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fake_bin="$repo_root/tests/fixtures/cve-gcloud-bin"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/mvm-gcp-kvm-test.XXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT

run_case() {
  name="$1"
  expected_status="$2"
  create_status="$3"
  upload_status="$4"
  remote_status="$5"
  download_status="$6"
  expected_deletes="$7"
  auth_status="${8:-0}"
  remote_run_status="${9:-0}"
  case_dir="$scratch/$name"
  mkdir -p "$case_dir/results"
  log="$case_dir/gcloud.log"
  output="$case_dir/output.log"

  set +e
  PATH="$fake_bin:$PATH" \
    MVM_CVE_FAKE_LOG="$log" \
    MVM_CVE_FAKE_CREATE_STATUS="$create_status" \
    MVM_CVE_FAKE_UPLOAD_STATUS="$upload_status" \
    MVM_CVE_FAKE_REMOTE_STATUS="$remote_status" \
    MVM_CVE_FAKE_DOWNLOAD_STATUS="$download_status" \
    MVM_CVE_FAKE_AUTH_STATUS="$auth_status" \
    MVM_CVE_FAKE_REMOTE_RUN_STATUS="$remote_run_status" \
    bash "$repo_root/scripts/run-gcp-kvm-test.sh" \
      --project test-project \
      --zone us-central1-a \
      --results-dir "$case_dir/results" \
      -- printf '%s\n' 'argument with spaces' '; touch /tmp/not-executed' \
      >"$output" 2>&1
  actual_status=$?
  set -e

  [[ "$actual_status" -eq "$expected_status" ]] || {
    printf '%s: expected status %s, got %s\n' "$name" "$expected_status" "$actual_status" >&2
    sed -n '1,200p' "$output" >&2
    exit 1
  }
  actual_deletes="$(grep -c '^compute instances delete ' "$log" || true)"
  [[ "$actual_deletes" -eq "$expected_deletes" ]] || {
    printf '%s: expected %s instance deletions, got %s\n' \
      "$name" "$expected_deletes" "$actual_deletes" >&2
    sed -n '1,200p' "$log" >&2
    exit 1
  }
  if ((auth_status == 0)); then
    grep -q -- '--no-service-account' "$log"
    grep -q -- '--no-scopes' "$log"
    grep -q -- '--max-run-duration=2h' "$log"
    grep -q -- '--metadata=block-project-ssh-keys=true' "$log"
  fi
}

run_case success 0 0 0 0 0 1
run_case create-failure 13 13 0 0 0 1
run_case upload-failure 17 0 17 0 0 1
run_case remote-failure 23 0 0 23 0 1
run_case remote-test-failure 23 0 0 0 0 1 0 23
run_case results-failure 1 0 0 0 29 1
run_case auth-failure 1 0 0 0 0 0 42

if grep -q '^compute instances create ' "$scratch/auth-failure/gcloud.log"; then
  echo "a failed auth refresh must not create a billable instance" >&2
  exit 1
fi
grep -Fq 'mvm-command.argv /tmp/mvm-source.sha unprivileged' "$scratch/success/gcloud.log"
argv_log="$scratch/success/gcloud.log.argv"
grep -Fxq 'printf' "$argv_log"
grep -Fxq '%s\n' "$argv_log"
grep -Fxq 'argument with spaces' "$argv_log"
grep -Fxq '; touch /tmp/not-executed' "$argv_log"
[[ "$(cat "$scratch/success/gcloud.log.sha")" == \
  "$(git -C "$repo_root" rev-parse HEAD)" ]]

set +e
PATH="$fake_bin:$PATH" MVM_CVE_FAKE_LOG="$scratch/missing.log" \
  bash "$repo_root/scripts/run-gcp-kvm-test.sh" --project test-project \
  >"$scratch/missing.out" 2>&1
missing_status=$?
PATH="$fake_bin:$PATH" MVM_CVE_FAKE_LOG="$scratch/name.log" \
  bash "$repo_root/scripts/run-gcp-kvm-test.sh" --project test-project \
    --run-name 'INVALID/name' -- true >"$scratch/name.out" 2>&1
name_status=$?
set -e
[[ "$missing_status" -eq 64 ]]
grep -Fq "PROGRAM is required after '--'" "$scratch/missing.out"
[[ "$name_status" -eq 64 ]]
grep -Fq -- '--run-name must be' "$scratch/name.out"

runner="$repo_root/scripts/run-gcp-kvm-test.sh"
# shellcheck disable=SC2016 # Literal source fragment under test.
grep -Fq 'results_dir="/tmp/mvm-gcp-kvm-results/$run_id"' "$runner"
grep -Fq 'sudo systemd-run --unit=mvm-gcp-kvm-test --collect' "$runner"
# shellcheck disable=SC2016 # Literal source fragment under test.
grep -Fq 'deadline=$((SECONDS + 5400))' "$runner"
# These are literal source fragments, not expressions for this test shell.
# shellcheck disable=SC2016
grep -Fq 'git -C "$repo_root" ls-files -z' "$runner"
# shellcheck disable=SC2016
grep -Fq -- '--from0 --files-from="$tracked_files"' "$runner"
grep -Fq 'COPYFILE_DISABLE=1 tar' "$runner"
remote_runner="$repo_root/scripts/run-gcp-kvm-test-remote.sh"
grep -Fq 'export HOME=/root' "$remote_runner"
grep -Fq 'selecting the canonical Ubuntu archive mirror' "$remote_runner"
grep -Fq 'archive.ubuntu.com/ubuntu' "$remote_runner"
grep -Fq 'dbus-user-session' "$remote_runner"
# shellcheck disable=SC2016 # Literal source fragment under test.
grep -Fq 'loginctl enable-linger "$run_user"' "$remote_runner"
# shellcheck disable=SC2016 # Literal source fragment under test.
grep -Fq 'systemctl start "user@$run_uid.service"' "$remote_runner"
grep -Fq 'just_version=1.58.0' "$remote_runner"
grep -Fq 'just_sha256=4a5cc2f53e6f0f8c59092a6cc38291eb729d46a7dd95d3ae582008881b84931d' "$remote_runner"
# This is a literal source fragment, not an expression for this test shell.
# shellcheck disable=SC2016
grep -Fq '[[ "$(just --version)" == "just $just_version" ]]' "$remote_runner"
grep -Fq 'firecracker_sha256=06094a1108ae9e82aa4c23a775aa92758f53f1175d422270d9d6162cb9ade558' "$remote_runner"
grep -Fq '| sha256sum -c -' "$remote_runner"
# shellcheck disable=SC2016 # Literal source fragments under test.
grep -Fq 'runuser -u "$run_user" -- env' "$remote_runner"
# shellcheck disable=SC2016 # Literal source fragments under test.
grep -Fq 'runuser -u "$run_user" -- test -w /dev/kvm' "$remote_runner"
grep -Fq 'crates/mvm-core/firecracker.lock' "$remote_runner"
grep -Fq 'MVM_FIRECRACKER_BIN=/usr/local/bin/firecracker' "$remote_runner"
# shellcheck disable=SC2016 # Literal source fragments under test.
grep -Fq 'RUSTUP_HOME="$repo/.mvm-test/rustup"' "$remote_runner"
# shellcheck disable=SC2016 # Literal source fragments under test.
grep -Fq 'PATH="$CARGO_HOME/bin:/usr/local/bin:/usr/bin:/bin"' "$remote_runner"
# shellcheck disable=SC2016 # Literal source fragments under test.
grep -Fq 'loginctl enable-linger "$run_user"' "$remote_runner"
# shellcheck disable=SC2016 # Literal source fragments under test.
grep -Fq 'systemctl start "user@$run_uid.service"' "$remote_runner"
# shellcheck disable=SC2016 # Literal source fragments under test.
grep -Fq 'DBUS_SESSION_BUS_ADDRESS="unix:path=$run_dir/bus"' "$remote_runner"

# A tracked-only upload has no .git directory. Recover the real, reachable
# commit without changing any uploaded bytes, and reject malformed or
# unreachable identities instead of manufacturing a clean checkout.
source_fixture="$scratch/source-fixture"
git init -q -b main "$source_fixture"
git -C "$source_fixture" config user.name 'MVM test'
git -C "$source_fixture" config user.email 'mvm-test@example.invalid'
printf 'original\n' >"$source_fixture/example.txt"
git -C "$source_fixture" add example.txt
git -C "$source_fixture" commit -qm 'fixture'
source_sha="$(git -C "$source_fixture" rev-parse HEAD)"
git clone -q --bare "$source_fixture" "$scratch/source-remote.git"
printf '%s\n' "$source_sha" >"$scratch/source.sha"

mkdir "$scratch/uploaded"
printf 'modified\n' >"$scratch/uploaded/example.txt"
bash "$repo_root/scripts/restore-gcp-source-git.sh" \
  "$scratch/uploaded" "$scratch/source.sha" "$scratch/source-remote.git"
[[ "$(git -C "$scratch/uploaded" rev-parse HEAD)" == "$source_sha" ]]
[[ "$(cat "$scratch/uploaded/example.txt")" == modified ]]
[[ "$(git -C "$scratch/uploaded" status --porcelain)" == ' M example.txt' ]]

printf 'not-a-sha\n' >"$scratch/invalid.sha"
mkdir "$scratch/invalid"
if bash "$repo_root/scripts/restore-gcp-source-git.sh" \
  "$scratch/invalid" "$scratch/invalid.sha" "$scratch/source-remote.git" \
  >"$scratch/invalid.out" 2>&1; then
  echo 'invalid source identity unexpectedly accepted' >&2
  exit 1
fi
grep -Fq 'invalid source commit' "$scratch/invalid.out"

printf '%040d\n' 0 >"$scratch/unreachable.sha"
mkdir "$scratch/unreachable"
if bash "$repo_root/scripts/restore-gcp-source-git.sh" \
  "$scratch/unreachable" "$scratch/unreachable.sha" "$scratch/source-remote.git" \
  >"$scratch/unreachable.out" 2>&1; then
  echo 'unreachable source identity unexpectedly accepted' >&2
  exit 1
fi
[[ ! -e "$scratch/unreachable/.git/HEAD" ]] || {
  echo 'failed source recovery left usable Git metadata' >&2
  exit 1
}

# The pinned CVE-2026-80521 witness is a `just e2e` arm over this runner: root
# on the disposable host, running only the reviewed remote bootstrap.
cve_arm='cve-3655-gcp) ./scripts/run-gcp-kvm-test.sh --run-name cve-3655 --run-as-root "$@" -- bash scripts/run-cve-2026-80521-gcp-remote.sh ;;'
grep -Fq -- "$cve_arm" "$repo_root/Justfile"
PATH="$fake_bin:$PATH" MVM_CVE_FAKE_LOG="$scratch/cve.log" \
  bash "$repo_root/scripts/run-gcp-kvm-test.sh" --run-name cve-3655 --run-as-root \
    --project test-project --evidence-dir "$scratch/cve-evidence" \
    -- bash scripts/run-cve-2026-80521-gcp-remote.sh >"$scratch/cve.out" 2>&1
grep -Fq 'mvm-command.argv /tmp/mvm-source.sha root' "$scratch/cve.log"
grep -Fxq 'scripts/run-cve-2026-80521-gcp-remote.sh' "$scratch/cve.log.argv"
cve_remote="$repo_root/scripts/run-cve-2026-80521-gcp-remote.sh"
grep -Fq 'cargo test -p mvm-conformance --test conformance --features bdd' "$cve_remote"
if grep -Fq -- '--test-threads' "$cve_remote"; then
  echo "Cucumber runner must not receive Rust test-harness arguments" >&2
  exit 1
fi

# The live recipe must prefetch the verified release kernel, never compile a
# workload kernel on the disposable KVM witness.
grep -Fq 'kernel build --which workload --source download' "$repo_root/Justfile"

echo "disposable GCP KVM runner lifecycle tests passed"
