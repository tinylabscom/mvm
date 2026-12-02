#!/usr/bin/env bash
# Measure the validated module's startup cost on its validated operating
# environment: boot the pinned official Amazon Linux 2023 KVM image as a
# nested guest on the disposable GCP host, build the CAST probe inside it,
# and bring the raw sample JSON back.
#
# Amazon publishes no AL2023 image for Compute Engine, so the AL2023 host is
# a KVM guest on the disposable Ubuntu instance: the guest runs a real
# AL2023 kernel and userspace, and the measured cost is userspace CPU work
# (integrity HMAC plus CASTs), which nesting does not materially change —
# and the baseline probe runs in the same guest, so the delta the budgets
# use cancels any nesting overhead that remains.
#
# Runs on the disposable GCP host via the standard Ubuntu lane:
#   scripts/run-gcp-kvm-test.sh --run-as-root --run-name fips-cast \
#     -- bash scripts/measure-fips-cast-al2023.sh
# (--run-as-root because this orchestrates qemu and apt on the disposable
# host; nothing here runs Firecracker or a workload builder.)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
results="${MVM_GCP_KVM_RESULTS_DIR:?MVM_GCP_KVM_RESULTS_DIR is required}"

# The measured operating environment, pinned by version and digest. Bump
# both together, deliberately, and re-run the measurement.
al2023_version=2023.12.20261127.0
al2023_image="al2023-kvm-${al2023_version}-kernel-6.1-x86_64.xfs.gpt.qcow2"
al2023_sha256=d99dd3477cdaf7aa6c0aa79ae27ff4487432985a45651d5dbbd0e32834feae31
al2023_url="https://cdn.amazonlinux.com/al2023/os-images/${al2023_version}/kvm/${al2023_image}"

work="$(mktemp -d /var/tmp/fips-cast-al2023.XXXXXX)"
# The guest's sshd is forwarded to loopback only; the port is overridable
# because this script also runs on shared hosts where 2222 may be taken.
ssh_port="${FIPS_CAST_SSH_PORT:-2222}"
qemu_pid=""
# Invoked indirectly by the EXIT trap installed below.
# shellcheck disable=SC2317,SC2329
cleanup() {
  status=$?
  trap - EXIT
  if [[ -n "$qemu_pid" ]] && kill -0 "$qemu_pid" 2>/dev/null; then
    kill "$qemu_pid" 2>/dev/null || true
    wait "$qemu_pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT

echo ">> installing the seed-ISO tool"
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -q --no-install-recommends genisoimage

# The outer runner fetched this checkout at an exact commit; carry the
# identity into the evidence.
cp /tmp/mvm-source.sha "$results/fips-cast-source.sha" 2>/dev/null || true

echo ">> fetching the pinned AL2023 KVM image"
curl -fsSL -o "$work/$al2023_image" "$al2023_url"
printf '%s  %s\n' "$al2023_sha256" "$work/$al2023_image" | sha256sum -c -

echo ">> preparing the guest overlay and cloud-init seed"
qemu-img create -q -f qcow2 -b "$work/$al2023_image" -F qcow2 \
  "$work/overlay.qcow2" 30G

ssh_key="$work/guest_key"
ssh-keygen -q -t ed25519 -N '' -f "$ssh_key"
cat >"$work/meta-data" <<EOF
instance-id: fips-cast-al2023
local-hostname: fips-cast-al2023
EOF
cat >"$work/user-data" <<EOF
#cloud-config
users:
  - name: ec2-user
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat "$ssh_key.pub")
ssh_pwauth: false
EOF
genisoimage -quiet -output "$work/seed.iso" -volid cidata \
  -joliet -rock "$work/user-data" "$work/meta-data"
# NoCloud accepts the seed as any block device carrying a filesystem
# labeled cidata; a virtio disk avoids depending on cdrom emulation.

echo ">> booting the nested AL2023 guest"
qemu-system-x86_64 \
  -machine pc,accel=kvm -cpu host -smp 4 -m 8192 \
  -drive file="$work/overlay.qcow2",if=virtio,format=qcow2 \
  -drive file="$work/seed.iso",if=virtio,format=raw,readonly=on \
  -netdev user,id=net0,hostfwd="tcp:127.0.0.1:${ssh_port}-:22" \
  -device virtio-net-pci,netdev=net0 \
  -display none -serial file:"$work/console.log" \
  -daemonize -pidfile "$work/qemu.pid"
qemu_pid="$(cat "$work/qemu.pid")"

# IdentitiesOnly keeps the operator's agent keys out of the handshake: the
# guest accepts exactly one key, and a chatty agent trips MaxAuthTries.
ssh_opts=(
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o ConnectTimeout=10
  -o LogLevel=ERROR
  -o IdentitiesOnly=yes
  -i "$ssh_key"
)
# ssh takes the port as -p; scp takes it as -P.
scp_opts=(-P "$ssh_port" "${ssh_opts[@]}")
guest() { ssh "${ssh_opts[@]}" -p "$ssh_port" ec2-user@127.0.0.1 "$@"; }

# The guest's sshd is externally owned state with no event this host can
# arm; reconcile at a bounded cadence with a hard deadline, and keep the
# console log as the failure evidence.
echo ">> waiting for the guest to accept ssh"
ssh_ready=0
for _ in $(seq 1 60); do
  if guest true 2>/dev/null; then
    ssh_ready=1
    break
  fi
  if ! kill -0 "$qemu_pid" 2>/dev/null; then
    echo "error: the guest exited while booting; console follows" >&2
    cat "$work/console.log" >&2 || true
    exit 1
  fi
  sleep 5
done
if ((ssh_ready == 0)); then
  echo "error: the guest never accepted ssh; console follows" >&2
  tail -100 "$work/console.log" >&2 || true
  exit 1
fi

echo ">> copying the checkout into the guest"
# .mvm-test holds the host bootstrap's toolchain state, which the guest
# rebuilds for itself.
tar --exclude=./.mvm-test -czf - . | guest 'mkdir -p ~/mvm && tar -xzf - -C ~/mvm'

echo ">> provisioning the guest toolchain and running the measurement"
guest 'bash -s' >"$results/fips-cast-guest.log" 2>&1 <<'GUEST'
set -euo pipefail
cd ~/mvm
# The image ships curl-minimal, which provides curl and conflicts with the
# full curl package; everything else here is additive.
sudo dnf install -y -q gcc cmake golang git perl tar gzip
toolchain="$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' rust-toolchain.toml)"
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --profile minimal --default-toolchain "$toolchain"
# shellcheck source=/dev/null
. "$HOME/.cargo/env"
export MVM_GCP_KVM_RESULTS_DIR="$HOME/results"
mkdir -p "$MVM_GCP_KVM_RESULTS_DIR"
bash scripts/measure-fips-cast.sh
GUEST

echo ">> collecting the guest evidence"
scp "${scp_opts[@]}" \
  'ec2-user@127.0.0.1:~/results/fips-cast-*' "$results/"
guest 'sudo poweroff' || true
# The guest powers itself off; give qemu a bounded window to exit before the
# trap's kill becomes the answer.
for _ in $(seq 1 12); do
  kill -0 "$qemu_pid" 2>/dev/null || break
  sleep 5
done

echo ">> measurement complete"
ls -l "$results"/fips-cast-*
