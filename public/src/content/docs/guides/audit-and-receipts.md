---
title: Audit and receipts
description: Use signed run receipts, audit chain entries, metrics, and boot reports without exposing payload data.
---

`mvm` treats auditability as part of the runtime contract. A run should be
explainable after the fact without forcing raw command arguments, environment
values, stdout, stderr, or guest file contents into logs.

Use this guide when you need to prove what ran, connect an SDK result to host
evidence, or give CI a portable artifact to verify.
For application-level result correlation and redaction rules, see
[Observability and results](/guides/observability-and-results/).

## Evidence surfaces

| Surface | Purpose | Payload rule |
| --- | --- | --- |
| Signed run receipt | Portable proof for one `mvmctl run` execution. | Stores invocation hashes, output hashes, exit status, timing, and signature metadata. |
| Audit chain | Host-local sequence of signed lifecycle and policy events. | Stores event metadata and chain links, not guest payload bytes. |
| Boot report | Machine-readable launch and guest readiness state. | Reports boot and probe metadata. |
| Metrics | Operational counters and gauges. | Use labels for IDs, states, and counts, not raw command or file data. |
| Logs | Debug stream for an operator. | Treat as sensitive because guest-controlled output can appear there. |

Receipts and audit entries are complementary. A receipt is the artifact to hand
to CI, a customer, or a later verifier. The audit chain is the local evidence
stream that lets an operator inspect lifecycle history on the host.

## Write a run receipt

```sh
mvmctl run --receipt /tmp/run-receipt.json -- python task.py
```

The receipt contains hashes and result metadata. It does not store raw argv,
environment values, stdout, stderr, or host paths.

For automation, request JSON on stdout and a receipt on disk:

```sh
mvmctl run --json --receipt /tmp/run-receipt.json -- python task.py
```

`--json` returns a redacted execution summary for machine callers. Guest stdout
and stderr are not streamed in that summary.

## Verify a receipt

Verify with the default host signer public key:

```sh
mvmctl trust receipt verify /tmp/run-receipt.json
```

Verify with an explicit Ed25519 public key:

```sh
mvmctl trust receipt verify /tmp/run-receipt.json --pubkey ./host-signer.pub
```

Verification should happen before a receipt is trusted by CI, copied into a
release artifact bundle, or attached to an external audit record.

## Compare a completed run with a policy refusal

Use this local development experiment to answer four questions: Was the run
admitted? Did the guest become ready? What did the command return? Did the VM
stop? It uses a disposable MVM home, no guest network grants, and no secrets.
The first run may need to fetch Alpine and runtime assets on the host. This is
not a production or latency test.

```sh
(
  umask 077
  evidence=$(mktemp -d /tmp/mvm-evidence.XXXXXX) || exit 1
  export MVM_HOME="$evidence/home" MVM_RESIDENCY=cold
  cd "$evidence" || exit 1
  printf 'Evidence directory: %s\n' "$evidence"
  mvmctl --version >version.txt

  printf '[env]\ndeny = ["EXPERIMENT_BLOCKED"]\n' >deny.toml
  mvmctl machine run --name evidence-refusal --profile dev --image alpine \
    --no-detect --cpus 1 --memory 256M --timeout 30 --policy "$evidence/deny.toml" \
    --env EXPERIMENT_BLOCKED=synthetic --json \
    --receipt "$evidence/refusal.receipt.json" -- /bin/true \
    >refusal.json 2>refusal.stderr && rc=0 || rc=$?
  printf '%s\n' "$rc" >refusal.status

  # Keep the foreground workload alive briefly so another CLI can observe it.
  mvmctl machine run --name evidence-success --profile dev --image alpine \
    --no-detect --cpus 1 --memory 256M --timeout 30 --json \
    --receipt "$evidence/success.receipt.json" -- /bin/sleep 8 \
    >success.json 2>success.stderr &
  run_pid=$!
  mvmctl machine wait evidence-success --for control-plane --timeout 90 --json \
    >readiness.json 2>readiness.stderr && rc=0 || rc=$?
  printf '%s\n' "$rc" >readiness.status
  wait "$run_pid" && rc=0 || rc=$?
  printf '%s\n' "$rc" >success.status

  mvmctl trust receipt verify success.receipt.json >receipt-verification.txt 2>&1
  mvmctl trust audit sessions --tenant local --json >sessions.json
  mvmctl machine ps --json >machines-after.json
)
```

Set `evidence` to the printed directory. In `sessions.json`, find the
`plan_id` for `evidence-success` and set `plan_id` to that value. Use the same
MVM home to verify and inspect that specific session:

```sh
MVM_HOME="$evidence/home" mvmctl trust audit verify "$plan_id" --json
MVM_HOME="$evidence/home" mvmctl trust audit show "$plan_id" --kind 'plan.*'
```

| Question | Completed run | Expected refusal |
| --- | --- | --- |
| Admitted? | Look for `plan.admitted` in the verified session. | `refusal.stderr` must name the denied `EXPERIMENT_BLOCKED` variable. An unrelated nonzero exit is not a policy refusal. |
| Ready? | Check that `readiness.status` is `0` and `control_plane` is `ready` in `readiness.json`. That witnesses live guest-agent readiness, not application readiness. If the probe misses the guest, mark readiness unknown. | Not reached for this pre-launch refusal. |
| Result? | Match the guest exit code in `success.json` with the verified receipt. | No guest result or execution receipt is expected. The CLI exit status is not a guest exit code. |
| Stopped? | A verified `exited` seal records that the host stopped the VM. `machines-after.json` is a separate check for anything still listed. A missing seal is not proof of stop. | Not applicable: this invocation was refused before launch. |

Keep the evidence directory private: its MVM home contains a local signing
key, and logs can include local paths. Do not share the whole directory.

## Verify signed-root extension

Keep a previously verified signed root as `saved.json` on independent storage,
not only on the host whose rollback you want to detect. Obtain a candidate
published root as `candidate.json` and provision the trusted host public key
independently as `trusted.pub`.

On the host retaining the audit chain, generate the proof:

```sh
mvmctl trust audit prove-consistency \
  --old-root saved.json --new-root candidate.json \
  --pubkey trusted.pub --tenant local > proof.json
```

Copy the proof and candidate to the verifier holding the saved root. Verification
needs only those three JSON files and the trusted public key, not a running
host daemon, signing secret, or live audit files:

```sh
mvmctl trust audit verify-consistency \
  --old-root saved.json --new-root candidate.json --proof proof.json \
  --pubkey trusted.pub --tenant local
```

Both commands reject bad signatures, unexpected tenants, and proofs not bound
to the exact signed roots. Verification rejects shrinking trees and rewritten
prefixes; equal nonempty roots without growth are accepted, while empty prefixes
are refused. Failures return nonzero and
never reset the saved anchor. Neither command replaces it automatically.

Success establishes append-only extension relative to that saved root, not
freshness or complete execution history. It does not prove all real-world events
were captured, recover deleted payloads, or detect every isolated split view.
A compromised host holding the signer can fabricate new events. Existing signed
root and consistency-proof formats are unchanged; this is not a new checkpoint
schema or a runtime capture guarantee.

## Read the audit stream

Show recent audit events:

```sh
mvmctl trust audit tail -n 20
```

Follow new events:

```sh
mvmctl trust audit tail -f
```

Read the chain-backed audit stream for the local tenant:

```sh
mvmctl trust audit tail --chain --tenant local -n 20
```

Verify the chain links and signatures:

```sh
mvmctl trust audit verify --tenant local
```

Use the audit chain for host-local investigation. Use receipts when another
system needs a portable artifact for a specific command result.

## Sessions

A session is one admitted run: every chain entry carrying the plan id that a
`plan.admitted` entry introduced. When the run exits, fails to boot, or — for a
persistent machine — is stopped, the host appends a chain-signed
`session.sealed` entry.

For a transient `machine run`, the host records `plan.exited` with the guest's
reported code and seals the session after VM stop, before removing its state
directory. If dispatch fails without a reported code, the exit record says
`captured=false` rather than claiming success.

A transient `machine run --entrypoint` call ends the same way once its VM has
stopped. `plan.exited` carries the entrypoint's exit code, and the seal reason
is `exited`. A call that times out, is cancelled, or fails to dispatch records
no exit code and seals as `failed`. If the VM could not be stopped, nothing is
sealed and the session stays `UNSEALED`, because a guest that may still be
running can extend it.

A `machine session start` session, or an entrypoint call kept alive past its
exit (`-d`, for example), has no workload exit to record. When it is killed,
reaped for idling, or ends after its one ephemeral call, the host stops its VM
and seals the session with reason `stopped`, as `machine stop` does. The same
rule applies: a VM that could not be stopped leaves the session `UNSEALED`.

A persistent machine whose VMM exits with no stop is sealed by `mvmctl
reconcile`, or by the next `mvmctl machine stop`, `rm`, `ls` (without `--all`)
or `inspect`. If the workload had reported its exit code, the host records
`plan.exited` and seals with reason `exited`. Otherwise it records
`plan.failed` with `error_class` `vmm-exited-outside-stop` and seals with
reason `failed`. A session already sealed keeps its reason.

Commands that may boot a machine do not read or write the audit chain for a
dead one, though admitting the new boot writes the chain as every boot does.
Starting, restarting or recreating a dead machine under its own name, from the
CLI or the library, is refused until its session is sealed.

A library `stop` or `remove` of a dead machine that no sealing command has seen
seals its session as `stopped`. Otherwise, until a sealing command runs, for
example on a host driven only through an SDK or with `MVM_SKIP_RECONCILE=1`, the
session stays `UNSEALED`. It also stays `UNSEALED`, with the machine's state
kept for the next pass, when the process cannot be confirmed gone, the admitted
plan is missing or unreadable, or the seal cannot be written. Reconcile does not
seal a transient run, or a machine whose registry record or state directory is
already gone.

### A session that ends without a seal

For each session end the host observes, it writes a seal or records why the
session remains unsealed:

- **`plan.teardown_failed`**, chain-signed under the session's plan, when there
  is an admitted plan and the chain accepts the write. Its `reason` label is
  `stop-failed` (the VM could not be shown to be stopped) or `seal-failed` (the
  exit record or the seal could not be written). For `stop-failed`,
  `error_message` carries a fixed reason, never the error text, which is
  printed to the operator; for `seal-failed` it still carries the seal
  error (tracked in #6130). It is synced to disk before the call returns, like every
  terminal event.
- **`session_unsealed`** in the local audit log, which
  `mvmctl trust audit tail` reads without `--chain`, when there is no verified
  plan to bind an entry to, or the chain refused the write. Its detail carries
  the same `reason` tag, the plan id when one was known, and the error.
  `no-verified-plan` is the reason for a session with no admitted plan
  persisted, or a signed plan that did not verify.

Neither record stands in for a seal: `trust audit verify <session>` still
reports the session `UNSEALED`. Such a session may still be running, or have a
record saying why it ended unsealed. One with neither may have ended in a way
the host never saw, such as a crash or power loss, or its log write may have
failed or been truncated.

The seal records:

- how many entries the session had
- the position and hash of its first and last entries
- the chain head it was computed against
- an RFC 6962 Merkle root over exactly those entries
- an ordered Merkle root of checkpoint-creation digests, if this session
  created checkpoints
- how the session ended (exit code, failure class, or stopped)
- the admitted rootfs image digest and pinned kernel digest, when the plan
  records a kernel pin; verification checks both against the signed admission
  entry

List sessions, newest last:

```sh
mvmctl trust audit sessions
mvmctl trust audit sessions --since 7d --json
mvmctl trust audit sessions --since 2026-09-01 --until 2026-09-02T12:00:00Z
```

`--since` and `--until` accept an RFC 3339 timestamp, a `YYYY-MM-DD` date, or a
duration back from now (`30m`, `12h`, `7d`, up to 30 days). A session is listed
when any part of it falls in the range.

Show one session's entries. The session is its plan id, or at least eight
leading hex characters of it; an ambiguous prefix is refused:

```sh
mvmctl trust audit show 1e9fca73063e
mvmctl trust audit show 1e9fca73063e --kind 'plan.*' --since 1h --json
```

`--kind` is a shell-style glob over the event name.

Verify one session:

```sh
mvmctl trust audit verify 1e9fca73063e
mvmctl trust audit verify 1e9fca73063e --json
```

The verdict is one of the following. Each has its own exit status, so a
script can branch on it.

| Verdict     | Exit | Meaning                                                                                                                                                                                                                                                                                                    |
| ----------- | ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `VERIFIED`  | 0    | The whole chain verifies from genesis, and every seal of the session matches the chain it sits in.                                                                                                                                                                                                       |
| `MISMATCH`  | 1    | Either the chain does not verify, or a seal disagrees with it. The reason is named: `chain_break`, `signature`, `malformed`, `truncated_tail`, `count_mismatch`, `sequence_mismatch`, `root_mismatch`, `environment_mismatch`, `snapshot_root_mismatch`, `head_mismatch`, `ledger_break`, `malformed_seal`, or `io`.                                          |
| `UNSEALED`  | 2    | The chain verifies but the session has no seal. It may still be running, it may have ended without a seal (a crash or power loss), or the log may have been truncated through the seal. Treat this verdict as "cannot vouch for completeness".                                                             |
| `NOT_FOUND` | 3    | No such session in this chain.                                                                                                                                                                                                                                                                              |

A seal inside a broken chain vouches for nothing. That is why a chain that does
not verify makes every session a `MISMATCH` with the chain's own reason. Entries
the session gained after its last seal are reported as `late_entries`; they are
not a mismatch, but the seal does not cover them.

When a seal carries a checkpoint root, verification recomputes it from that
session's ordered `checkpoint.created` records. Older seals without this field
remain verifiable, but make no separate checkpoint-root claim.
New seals also carry the rootfs image digest and, for kernel-pinned plans, the
kernel digest. Both are checked against `plan.admitted`; older seals without
these fields remain verifiable but do not make a separate identity claim. The
older `compute_environment` asset digest identifies the rootfs image alone,
not the kernel.

The `plan.asset_identities` entry lists every content identity in the signed
plan as `asset_<i>_kind`, `asset_<i>_name` and `asset_<i>_digest`, plus
`asset_<i>_size_bytes` when the plan records a size. A sealed local build booted
on HVF records five `local_build_boot_member` identities: its rootfs, dm-verity
tree, `mvm-meta.json` and `rootfs.roothash` (each with a size) and the source
guest-runtime archive it booted with. That entry also carries
`runtime_provenance=source-unverified`: the bytes are pinned, but no publisher
vouches for them.

### The session ledger

Each seal names the one before it (`seal.prev_seal`, the SHA-256 of the
previous `session.sealed` line). The seals are therefore a hash-chained ledger
of sessions. `trust audit sessions` checks that linkage and reports it on its
last line (`ledger` in `--json`).

The ledger lives inside the audit chain rather than in a file of its own. That
keeps it under the same host key and the same verification as every other
entry, so there is no second trust root to keep consistent with the first.

### What a seal detects, and what it does not

- **An edited, removed, or reordered entry.** The chain already refuses these,
  and the session verdict carries the chain's reason.
- **A seal that misdescribes its session.** A seal whose count, positions,
  session or checkpoint root, head, or ledger link do not match the chain is
  refused field by field.
  Such a seal can come from a faulty writer or from anyone holding the host
  key.
- **Truncation through a session's seal.** The session becomes `UNSEALED`,
  which is visible.
- **Truncation after a seal.** The session stays `VERIFIED`, because
  everything the seal claimed is still present.
- **Not detected: a session that never sealed, or a whole session cut from
  the tail.** From the log alone, these are indistinguishable from a crash
  and from a shorter history. Detecting them needs an anchor outside the host
  (next section).

## Durability

The signer decides per event whether an append must reach stable storage
before the call returns.

- **Synced before the call returns (barrier).** Every event that authorizes
  something, or bounds something: `plan.admitted`, `plan.failed`,
  `plan.exited`, `session.sealed`, the segment `chain.sealed` /
  `chain.continued` / `chain.pruned` records, and every command's terminal
  `cmd.*.completed` / `cmd.*.failed`. An event the signer does not recognise
  is synced by default.
- **Written immediately, synced by the next barrier on the same file.**
  Descriptive records of a decision already durable: `plan.policy_resolved`,
  `plan.boot_posture`, `plan.start_mode`, `plan.shares_admitted`,
  `plan.oci_provenance`, `plan.launched`, and `cmd.*.invoked`.

`plan.start_mode` records how a run started: `mode=warm` when it claimed a
standby, or `mode=cold` with a `cold_reason` of `no_standby_ready`, `named`,
`ineligible_shape`, `standbys_disabled`, `backend_unsupported` or
`preloaded_child_unusable`.

An admission writes its burst of entries and syncs them once before the boot
proceeds.

Segment names are synced as well as their contents. A new segment file, whether
the first of a chain or the successor of a rotation, takes no record until the
audit directory has been synced. A rotation also syncs the segment it seals
before renaming it, even inside a batch, and syncs the directory again once the
successor is written. A failed sync fails the append.

For a sealed production or signed-release workload without a serving native
network endpoint, the host also appends a plan- and epoch-bound
`audit.journal.ready` record before cold boot or warm activation. On actor
launches this precedes the final caller `before_dispatch` gate: the record
attests journal readiness, not that every later launch check passed. A failed
required append refuses dispatch. Native endpoint paths use the serving
endpoint's bound sink to probe the journal before it reports ready; portable
backends get the host append rather than borrowing that native path.
Development admission remains best-effort. Neither readiness probe proves
that later writes will succeed or that an audit failure will stop the VM.
The required append also syncs the journal's directory and its ancestors;
production launch refuses if the host cannot open an ancestor for that sync.
Provision `MVM_HOME` under directories the invoking user can open and sync.

This is deliberately not "fsync every entry". Measured on 1 KiB appends:

| Host                       | Append only | Append + fsync |
| -------------------------- | ----------- | -------------- |
| macOS 26, internal SSD     | 6–10 µs     | 4.3–5.2 ms     |
| Linux 6.8, rotational RAID | 2–10 µs     | 44–49 ms       |

A deferred entry lost in a crash leaves a shorter log. With a barrier after
every authorization, it can never leave an action whose authorization is
missing. A seal is a barrier because it is a completeness claim: losing the
claim while keeping the entries it describes would afterwards read as a
truncation.

### Flow decision failures

FlowMux workload records carry their admitted plan identity and an
`execution_epoch` label. Host-stamped identity overrides event or plan-author
labels. Builder records carry an explicit builder identity instead; a missing
workload binding never falls back to builder activity.

The endpoint keeps a private `flow-health-*.json` sidecar in the audit directory,
outside the VM state directory. It records the binding, failed-write count,
consecutive-failure count, and suppressed UDP denial count. A write failure
marks `host_record_incomplete` before the refusal is returned. Successful writes
do not erase that mark. Suppression counts are accumulated without a synchronous
write per repeated datagram and flushed when a session finishes.

The initial status is `active`, not `complete`. If the endpoint crashes or the
health sidecar itself cannot be updated, the retained record does not prove
completeness, and its counters are only the last persisted observation.
These sidecars are operational health records, not signed epoch seals.
`trust audit verify` still verifies the signed chain; a valid chain alone is
not evidence that no host decision was lost.

In development and production, the sink refuses an operation whose required
authorization write fails. A recovered journal permits later recorded
operations without erasing the incomplete mark. These failures do not change
VM lifetime: automatic termination after three consecutive production failures
is still unimplemented work under
[#5538](https://github.com/tinylabscom/mvm/issues/5538). Loss accounting alone
does not satisfy that shutdown requirement.

## Rotation

The chain rotates into sequenced segments once the active file reaches
`MVM_AUDIT_SEGMENT_BYTES`. The default is 4 MiB, and `0` disables rotation.
The active segment stays at `~/.mvm/audit/<tenant>.jsonl`, and retired ones
become `<tenant>.seg-NNNNNN.jsonl`. Every segment after the first opens with a
signed handoff naming its predecessor's final chain hash. `trust audit
verify`, `sessions`, `show`, and session seals all span the whole segment
set, and a session may cross a rotation.

The per-VM workload chains (`<tenant>.<vm>.workload.jsonl`) are not rotated:
each is bounded by one machine's life. The unsigned command log read by
`trust audit tail` without `--chain` rolls over to `.1` at 10 MiB.

## Anchoring the chain head

The chain proves nothing was altered among the entries it holds. On its own it
cannot notice entries that were removed from the end.

`mvmctl trust audit publish-root` signs a Merkle root over the whole segment
set and appends it to `~/.mvm/audit/<tenant>.roots.jsonl`. It also writes the
latest root to `<tenant>.root.json`. The host publishes one at every
admission, exit, and stop. A root is a host-signed statement that "the first
`tree_size` entries hash to `root_hash`". A later log shorter than a published
`tree_size`, or one whose prefix no longer hashes to it, contradicts a
signature. `trust audit verify` reports whether the published roots still
describe the log.

Those roots are stored beside the log they describe, so a host that rewrites
the log can rewrite them too. Set `MVM_AUDIT_WITNESS` to a file path or an
`http(s)://` URL to copy each root off the host as it is published. After
that, a rewrite of anything before the newest witnessed root is detectable by
comparing the host's claims against the witness. Entries appended after the
newest witnessed root remain unprotected until the next one lands.

## Export decision provenance

`mvm` can export the chain-signed decision records it caches from audit events.
These exports are read-only views of the derived decision store; the
chain-signed audit log remains the source of truth.

Export all cached decision records for a tenant as JSON:

```sh
mvmctl trust audit decisions export --tenant local
```

Export as TIBET-compatible JSON tokens:

```sh
mvmctl trust audit decisions export --tenant local --format tibet
```

Write the export to a file:

```sh
mvmctl trust audit decisions export --tenant local --format tibet -o decisions.tibet.json
```

Trace the causal chain that led to a decision (backward traversal):

```sh
mvmctl trust audit decisions trace <decision-id> --tenant local
```

Show decisions that depend on or were caused by a decision (forward traversal):

```sh
mvmctl trust audit decisions impact <decision-id> --tenant local
```

Find cached decisions that are similar to a given decision:

```sh
mvmctl trust audit decisions similar <decision-id> --tenant local
```

Export the full audit chain as W3C PROV-O/Turtle for compliance reporting:

```sh
mvmctl trust audit provenance export --tenant local -o provenance.ttl
```

Use `--local` with `provenance export` to read the local `mvmctl` audit log
instead of the chain-signed tenant log.

The TIBET export is informational: `token_id` is derived deterministically
from the decision content address, `hash` covers the canonical token body, and
`signature` is empty because the read-only export path does not have access to
the host signer. Verify the underlying chain-signed audit entry when a
signature is required.

## Inspect boot and metrics data

Boot reports are useful when the question is "did the sandbox boot and become
ready?"

```sh
mvmctl machine boot-report devbox --json
```

Metrics are useful for dashboards and automated health checks:

```sh
mvmctl ops metrics --json
```

Metrics should stay operational: counts, durations, byte totals, IDs, states,
and backend names. Do not add labels that contain argv values, env values,
secret names, stdout, stderr, or file contents.

## Security rules

- Put secrets in the local secret store or an explicit secret injection path,
  not in command-line arguments.
- Store receipts outside the repository, such as `/tmp`, a CI artifact store,
  or a controlled evidence bucket.
- Treat logs as sensitive because guest code controls stdout and stderr.
- Verify receipts and chain links before using them as evidence.
- Include run and audit identifiers in higher-level traces instead of copying
  raw payloads into those traces.

## SDK parity target

SDK result types should expose correlation fields such as `run_id` and
`audit_id` when the underlying command path can provide them. Higher-level SDKs
should also make receipt verification and metrics access available without
weakening the same redaction rules:

- do not log raw args, env values, stdout, stderr, or file contents by default;
- keep receipts portable and verifiable;
- return typed policy, timeout, transport, and command-failure errors;
- let callers opt into bounded output capture explicitly.

Current language SDK pages mark these lifecycle helpers as parity targets until
shared tests prove the same behavior across supported languages.

## Related pages

- [Run commands and processes](/working/commands/)
- [Errors and metrics](/sdk/errors-metrics/)
- [Observability and results](/guides/observability-and-results/)
- [Security and isolation](/architecture/security-isolation/)
- [CLI commands](/reference/cli-commands/)
