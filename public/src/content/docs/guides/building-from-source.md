---
title: Building from source
description: Build mvm and docs from the repository.
---

Use host cargo for normal Rust checks when they compile cleanly on macOS or Linux.

```sh
cargo check --workspace
cargo test --workspace
```

Nix builds and evals run inside the builder VM that `mvmctl` launches; there is no shell into it, and `mvmctl` runs on the host. `#[cfg(target_os = "linux")]` tests are compiled by `just check gated` and run in CI's Linux lanes or on a [disposable KVM host](/contributing/ai-coding-workflow/#disposable-remote-kvm-test-host).

Docs live under `public/`:

```sh
cd public
npm install
npm run build
```

Security-sensitive build and runtime changes should update docs and tests in the same PR.
