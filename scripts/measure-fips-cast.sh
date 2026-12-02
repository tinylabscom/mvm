#!/usr/bin/env bash
# Measure the validated module's startup cost on this host: build the CAST
# probe against the software backend (baseline) and the fips backend
# (module), then time each spawning itself to readiness. Raw samples land in
# the results directory as JSON; statistics are computed from them at
# analysis time, never here, so every number a budget cites stays
# recomputable from the committed evidence.
#
# Runs on the disposable GCP host via:
#   scripts/run-gcp-kvm-test.sh --image al2023 -- bash scripts/measure-fips-cast.sh
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
results="${MVM_GCP_KVM_RESULTS_DIR:?MVM_GCP_KVM_RESULTS_DIR is required}"
target_dir="${CARGO_TARGET_DIR:-target}"
samples="${FIPS_CAST_SAMPLES:-200}"
[[ "$samples" =~ ^[1-9][0-9]*$ ]] || {
  echo "error: FIPS_CAST_SAMPLES must be a positive integer, got '$samples'" >&2
  exit 64
}

{
  echo "== date"; date -u +'%Y-%m-%dT%H:%M:%SZ'
  echo "== os-release"; cat /etc/os-release
  echo "== uname"; uname -srmo
  echo "== cpu"; lscpu
  echo "== source"; cat /tmp/mvm-source.sha 2>/dev/null || echo unknown
} >"$results/fips-cast-host.txt"

echo ">> building the baseline (software backend) probe"
cargo build --release -p mvm-crypto --example fips_cast_probe
install -m 0755 "$target_dir/release/examples/fips_cast_probe" /tmp/fips-cast-baseline

echo ">> building the module (fips) probe — compiles AWS-LC-FIPS from source"
cargo build --release -p mvm-crypto --example fips_cast_probe --features fips
install -m 0755 "$target_dir/release/examples/fips_cast_probe" /tmp/fips-cast-module

# One untimed warm-up run each: the first exec of a fresh binary pays page
# cache and loader work no later process start repeats, and the budgets this
# feeds are about steady-state process starts.
/tmp/fips-cast-baseline --samples 1 >/dev/null
/tmp/fips-cast-module --samples 1 >/dev/null

echo ">> timing $samples baseline spawns"
/tmp/fips-cast-baseline --samples "$samples" | tee "$results/fips-cast-baseline.json"
echo ">> timing $samples module spawns"
/tmp/fips-cast-module --samples "$samples" | tee "$results/fips-cast-module.json"
