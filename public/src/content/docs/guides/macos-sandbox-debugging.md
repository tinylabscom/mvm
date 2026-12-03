---
title: macOS sandbox debugging
description: Debug local macOS workflows, with Nix builds in the builder VM and workloads run from the host.
---

macOS is a supported local development target. Nix evaluation and builds run inside the builder VM; `mvmctl` and its workload microVMs run from the host.

## Checklist

- Use host cargo for checks that compile cleanly.
- Let `mvmctl` run Nix builds in the builder VM; there is no shell into it.
- Keep worktree state isolated with `MVM_HOME`, `CARGO_TARGET_DIR`, and `CARGO_HOME`.

## Useful commands

```sh
mvmctl doctor
mvmctl machine logs <name>
mvmctl machine boot-report <name>
```

When debugging runtime behavior, name the backend and platform in bug reports.
