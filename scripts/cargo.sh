#!/usr/bin/env bash
set -euo pipefail

workspace_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Keep compilation isolated to this worktree.
_mvm_claim_target_only=1
# shellcheck source=/dev/null
source "${workspace_root}/scripts/dev-env.sh"
unset _mvm_claim_target_only
toolchain="$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' "${workspace_root}/rust-toolchain.toml")"
if cargo_bin="$(rustup which --toolchain "${toolchain}" cargo 2>/dev/null)"; then
  rustc_bin="$(rustup which --toolchain "${toolchain}" rustc)"
elif [[ "$(rustc --version 2>/dev/null)" == "rustc ${toolchain} "* ]]; then
  # No rustup toolchain, as in the Nix dev shell: the pinned compiler is on PATH.
  cargo_bin="$(command -v cargo)"
  rustc_bin="$(command -v rustc)"
else
  echo "cargo.sh: need Rust ${toolchain}: run 'just setup toolchain' or enter 'nix develop'" >&2
  exit 1
fi
toolchain_bin="$(dirname "${cargo_bin}")"

# `just setup toolchain` installs zig outside PATH; point cargo-zigbuild at it.
zig_pin="$(sed -n 's/^zig = "\([^"]*\)"$/\1/p' "${workspace_root}/Cargo.toml")"
pinned_zig="${HOME}/.local/share/mvm/toolchains/zig/${zig_pin}/ziglang/zig"
if [[ -z "${CARGO_ZIGBUILD_ZIG_PATH:-}" && -x "${pinned_zig}" ]]; then
  export CARGO_ZIGBUILD_ZIG_PATH="${pinned_zig}"
fi

PATH="${toolchain_bin}:${PATH}" \
RUSTUP_TOOLCHAIN="${toolchain}" \
RUSTC="${rustc_bin}" \
  export PATH RUSTUP_TOOLCHAIN RUSTC

if [[ "${1:-}" == "--direct" ]]; then
  shift
  exec "$@"
fi

exec "${cargo_bin}" "$@"
