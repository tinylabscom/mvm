# Local-durable mailbox acceptance: TLC pilot

This opt-in model checks the commit/receipt ordering and exact-retry rules in
[ADR-057 §6](../../specs/adrs/057-mailbox-semantics-and-threat-model.md#6-acceptance-delivery-ordering-and-deduplication).
It covers one destination, one message ID, and up to two attempts with
identical sealed bytes. The destination can crash before or after commit or
reply. Committed state survives a process crash; in-flight work does not.
Authority is abstracted as a fresh decision per attempt. The attempt number
stands for the receipt's original observation time, so recomputing a receipt
on retry is distinguishable from returning the original.

This is a safety check of the design, not of the Rust implementation. It
assumes the commit is atomic and recovery can read it; it does not check fsync
or recovery internals, wire bytes or signatures, authority changes within an
attempt, cross-epoch transfer, or eventual delivery. A receipt is not an
application acknowledgement. The pilot adds no conformance claim or CI gate.

## Run

From this directory, with Java and `tla2tools.jar` from the
[TLA+ v1.7.4 release](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4):

```sh
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -workers 1 -metadir "$(mktemp -d)" MailboxLocalDurable.tla
```

To check that the assertions detect the intended faults, copy the `.tla` and
`.cfg` files to a temporary directory and run the same command there once for
each `Fault` setting:

| `Fault` | Expected failing invariant |
| --- | --- |
| `"early-receipt"` | `CommitBeforeAcceptance`: destination emits a receipt before commit. |
| `"fresh-receipt"` | `RetryPreservesReceipt`: the second attempt emits a newly dated receipt. |
