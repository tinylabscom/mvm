#!/usr/bin/env bash
# Measure the validated module's startup cost on its validated operating
# environment: boot the pinned official Amazon Linux 2023 KVM image as a
# nested guest, build the CAST probe inside it, and bring the raw sample
# JSON back.
#
# Amazon publishes no AL2023 image for the hosts we measure on, so the
# AL2023 host is a KVM guest: it runs a real AL2023 kernel and userspace,
# and the measured cost is userspace CPU work (integrity HMAC plus CASTs),
# which nesting does not materially change — and the baseline probe runs in
# the same guest, so the delta the budgets use cancels any nesting overhead
# that remains.
#
# Runs directly on any x86_64 Linux host with read-write /dev/kvm,
# qemu-system-x86_64, qemu-img, python3, curl, tar and sha256sum; it installs
# nothing on the host:
#   scripts/measure-fips-cast-al2023.sh [RESULTS_DIR]
# RESULTS_DIR (or FIPS_CAST_RESULTS_DIR) defaults to a fresh temporary
# directory, printed at the end. The pinned image is cached under
# FIPS_CAST_CACHE_DIR (default ${XDG_CACHE_HOME:-~/.cache}/mvm-fips-cast) and
# reused while its digest matches.
#
# The guest runs the measurement from cloud-init at first boot. Its seed,
# the checkout and the returned results all cross one loopback-bound HTTP
# helper this script starts, which the guest reaches through qemu's
# user-mode network; nothing on the host ever logs into the guest. Every
# file this script creates lives in one temporary directory that its exit
# trap removes, and it stops only the processes it started.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

for tool in qemu-system-x86_64 qemu-img python3 curl tar sha256sum; do
  command -v "$tool" >/dev/null || {
    echo "error: $tool is required on this host" >&2
    exit 1
  }
done
[[ -r /dev/kvm && -w /dev/kvm ]] || {
  echo "error: /dev/kvm must be readable and writable by this user" >&2
  exit 1
}

results="${1:-${FIPS_CAST_RESULTS_DIR:-}}"
if [[ -z "$results" ]]; then
  results="$(mktemp -d "${TMPDIR:-/tmp}/fips-cast-results.XXXXXX")"
fi
mkdir -p "$results"
cache="${FIPS_CAST_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/mvm-fips-cast}"
mkdir -p "$cache"

# The measured operating environment, pinned by version and digest. Bump
# both together, deliberately, and re-run the measurement.
al2023_version=2023.12.20261127.0
al2023_image="al2023-kvm-${al2023_version}-kernel-6.1-x86_64.xfs.gpt.qcow2"
al2023_sha256=d99dd3477cdaf7aa6c0aa79ae27ff4487432985a45651d5dbbd0e32834feae31
al2023_url="https://cdn.amazonlinux.com/al2023/os-images/${al2023_version}/kvm/${al2023_image}"

work="$(mktemp -d /var/tmp/fips-cast-al2023.XXXXXX)"
qemu_pid=""
server_pid=""
# Invoked indirectly by the EXIT trap installed below.
# shellcheck disable=SC2317,SC2329
cleanup() {
  status=$?
  trap - EXIT
  for pid in "$qemu_pid" "$server_pid"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT

image="$cache/$al2023_image"
digest() { sha256sum "$1" | cut -d' ' -f1; }
if [[ -f "$image" ]] && [[ "$(digest "$image")" == "$al2023_sha256" ]]; then
  echo ">> reusing the pinned AL2023 KVM image from $cache"
else
  echo ">> fetching the pinned AL2023 KVM image into $cache"
  curl -fsSL -o "$image.part" "$al2023_url"
  if [[ "$(digest "$image.part")" != "$al2023_sha256" ]]; then
    rm -f -- "$image.part"
    echo "error: the downloaded AL2023 image does not match its pinned digest" >&2
    exit 1
  fi
  mv -- "$image.part" "$image"
fi

echo ">> preparing the guest overlay, the checkout and the cloud-init seed"
qemu-img create -q -f qcow2 -b "$image" -F qcow2 "$work/overlay.qcow2" 30G
mkdir "$work/serve" "$work/upload"
# .mvm-test holds the host bootstrap's toolchain state, which the guest
# rebuilds for itself.
tar --exclude=./.mvm-test -czf "$work/serve/source.tar.gz" .
git rev-parse HEAD >"$work/serve/source.sha" 2>/dev/null || echo unknown >"$work/serve/source.sha"
cp "$work/serve/source.sha" "$results/fips-cast-source.sha"

# The whole measurement runs unattended at first boot; the guest powers off
# when it finishes, pass or fail, and the exit status travels back in the
# results tar. $1 is the helper's base URL.
cat >"$work/guest.sh" <<'GUEST'
#!/bin/bash
set -uo pipefail
base="$1"
export HOME=/root
out=/root/results
mkdir -p "$out" /root/mvm
measure() {
  set -euo pipefail
  # The image ships curl-minimal, which provides curl and conflicts with the
  # full curl package; everything else here is additive.
  dnf install -y -q gcc cmake golang git perl tar gzip
  curl -fsS -o /tmp/mvm-source.sha "$base/source.sha"
  curl -fsS "$base/source.tar.gz" | tar -xzf - -C /root/mvm
  cd /root/mvm
  toolchain="$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' rust-toolchain.toml)"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain "$toolchain"
  # shellcheck source=/dev/null
  . "$HOME/.cargo/env"
  FIPS_CAST_RESULTS_DIR="$out" bash scripts/measure-fips-cast.sh
}
# The console log mirrors the run, so a guest that never returns results
# still leaves its evidence on the host.
(measure) 2>&1 | tee "$out/fips-cast-guest.log"
echo "${PIPESTATUS[0]}" >"$out/exit-status"
tar -cf /root/results.tar -C "$out" .
curl -fsS -T /root/results.tar "$base/results.tar"
GUEST

# Loopback-only helper: serves the seed and the checkout under a random
# path prefix and accepts exactly one upload, the results tar. qemu's
# user-mode network forwards the guest's 10.0.2.2 to the host's loopback.
token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
# shellcheck disable=SC2016
server_py='
import http.server, os, sys
root, upload, token, port_file = sys.argv[1:5]
prefix = "/" + token + "/"

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=root, **kwargs)

    def do_GET(self):
        if not self.path.startswith(prefix):
            self.send_error(404)
            return
        self.path = self.path[len(prefix) - 1:]
        super().do_GET()

    def do_PUT(self):
        if self.path != prefix + "results.tar":
            self.send_error(403)
            return
        length = int(self.headers["Content-Length"])
        part = os.path.join(upload, "results.tar.part")
        body = self.rfile.read(length)
        if len(body) != length:
            self.send_error(400)
            return
        with open(part, "wb") as f:
            f.write(body)
        os.replace(part, os.path.join(upload, "results.tar"))
        self.send_response(201)
        self.end_headers()

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file + ".tmp", "w") as f:
    f.write(str(server.server_address[1]))
os.replace(port_file + ".tmp", port_file)
server.serve_forever()
'
python3 -c "$server_py" "$work/serve" "$work/upload" "$token" "$work/port" \
  >"$work/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 50); do
  [[ -s "$work/port" ]] && break
  kill -0 "$server_pid" 2>/dev/null || {
    echo "error: the HTTP helper exited; its log follows" >&2
    cat "$work/server.log" >&2 || true
    exit 1
  }
  sleep 0.2
done
[[ -s "$work/port" ]] || { echo "error: the HTTP helper never bound a port" >&2; exit 1; }
base="http://10.0.2.2:$(cat "$work/port")/$token"

cat >"$work/serve/meta-data" <<EOF
instance-id: fips-cast-al2023
local-hostname: fips-cast-al2023
EOF
: >"$work/serve/vendor-data"
{
  cat <<'EOF'
#cloud-config
write_files:
  - path: /root/fips-cast-guest.sh
    permissions: '0755'
    content: |
EOF
  sed 's/^/      /' "$work/guest.sh"
  cat <<EOF
runcmd:
  - [bash, /root/fips-cast-guest.sh, "$base"]
power_state:
  mode: poweroff
  condition: true
EOF
} >"$work/serve/user-data"

echo ">> booting the nested AL2023 guest"
# NoCloud-net reads its seed URL from the SMBIOS serial. The user-mode
# network is outbound only: nothing on the host listens beyond the helper.
qemu-system-x86_64 \
  -machine pc,accel=kvm -cpu host -smp 4 -m 8192 \
  -drive file="$work/overlay.qcow2",if=virtio,format=qcow2 \
  -smbios "type=1,serial=ds=nocloud-net;s=$base/" \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0 \
  -display none -serial file:"$work/console.log" &
qemu_pid=$!

# The guest's run is externally owned state with no event this host can
# arm; reconcile at a bounded cadence with a hard deadline, and keep the
# console log as evidence either way.
echo ">> waiting for the guest to measure and power off"
deadline=$((SECONDS + 4500))
while kill -0 "$qemu_pid" 2>/dev/null; do
  if ((SECONDS >= deadline)); then
    echo "error: the guest did not power off in time" >&2
    break
  fi
  sleep 10
done
cp "$work/console.log" "$results/fips-cast-console.log" 2>/dev/null || true

echo ">> collecting the guest evidence"
if [[ ! -f "$work/upload/results.tar" ]]; then
  echo "error: the guest returned no results; console tail follows" >&2
  tail -100 "$work/console.log" >&2 || true
  exit 1
fi
mkdir "$work/out"
tar -xf "$work/upload/results.tar" -C "$work/out"
cp "$work/out"/fips-cast-* "$results/"
guest_status="$(cat "$work/out/exit-status")"
if [[ "$guest_status" != 0 ]]; then
  echo "error: the guest measurement exited $guest_status; see $results/fips-cast-guest.log" >&2
  exit 1
fi

echo ">> measurement complete: $results"
ls -l "$results"/fips-cast-*
