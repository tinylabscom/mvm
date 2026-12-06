---
title: "Sandboxes ship one definition from local to hosted and are driven by messages, which wait for the new mailbox envelope"
author: Ari
date: 2026-12-04
branch: docs/adr-065-hosted-sandboxes
cost: { minutes: 1, tokens: 1700 }
id: l-2f1cc729
scope: repo
status: active
src: agent
touches:
  - specs/adrs/065-hosted-sandboxes.md
---

## Decided
A hosted sandbox is rebuilt from the same definition as the local one; only declared volumes survive. Interaction is by mailbox messages with no remote shell or exec, and the owner chose to wait for the V3 envelope instead of taking an exception on the current one. Free-text tasks are acceptable only because the box's authority is limited, not because the text can be checked.
In the code: specs/adrs/065-hosted-sandboxes.md, sections 3 to 8 and the release conditions.

## Tried and ruled out
A live file-sync engine between the local and hosted machine: definition and code changes rebuild the box, so it is not needed first. Fitting sandboxes inside the application-access contract as written: it cancels work on disconnect, caps requests at minutes and allows only local owners.

## Watch out
Persistent machines can only be created from image-based manifests, so a machine built from a package list needs its own path before it can keep volumes.
`data_disk` is parsed and recorded, but no code was found that attaches such a disk.
An application pack descriptor names a single guest architecture, so one pack reference does not yet resolve per host.
In the code: crates/mvm-cli/src/commands/machine/manifest_source.rs (load_machine_manifest_source), crates/mvm-core/src/registry_pack/application.rs (guest_arch).
