# `ops/bootstrap/`

First-time host setup. Run once per machine, manually, with eyes open.

| Script | Mutates | Why elevated |
|---|---|---|
| [`dev-setup.sh`](dev-setup.sh) | Installs system build dependencies (apt/dnf/pacman on Linux; Xcode Command Line Tools and Homebrew `openssl`/`pkg-config` on macOS), Rust via rustup, `cargo-watch`, and pnpm. May run package-manager commands with sudo. | Package-manager installs need root on most hosts. Idempotent (existing installs are detected and skipped). |

The script is not invoked by `mvmctl`, `nix develop`, or any flake
output. It is intentionally outside the automated path so the user
sees exactly what runs as root. Installing `mvmctl` itself is the repository-root
`install.sh`, which never elevates.
