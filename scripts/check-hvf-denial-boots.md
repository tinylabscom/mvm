# Native HVF denied-egress witness

Run only after the shared Apple Silicon host owner clears the HVF slot. This is
not the twenty-session endpoint test: the runner invokes `mvmctl machine run
--name ... --hypervisor hvf --image ...` twenty times, once per new VM name and
isolated `MVM_HOME`. It does not stop or inspect unrelated processes. Keep the
new output root; a failed iteration leaves its stdout, stderr, command and
previous successful observations available for diagnosis. Do not count an
incomplete batch as twenty successful boots.

From this worktree on the cleared Mac, with the checkout's source-built guest
runtime prepared as for `scripts/check-hvf-oci-allow-host-smoke.sh`:

```sh
source scripts/dev-env.sh
cargo build -p mvmctl -p mvm-hostd \
  --features mvmctl/user,mvm-hostd/hvf-denial-witness \
  --bin mvmctl --bin mvm-network-endpoint --bin mvm-hvf-supervisor
python3 scripts/check-hvf-denial-boots.py \
  --target-dir "$CARGO_TARGET_DIR" \
  --out "/tmp/mvm-hvf-denial-boots-$(date -u +%Y%m%dT%H%M%SZ)"
```

The explicit feature installs a bounded Unix-socket barrier in the real
endpoint's `host.flow.denied` path, **after** the bound journal sink returns
successfully and **before** FlowMux sends `Refused` over the guest transport.
The endpoint presents a per-boot random challenge and exact destination. While
it is paused, the observer uses `mvmctl trust audit verify` and the verified
timeline to require `plan.admitted` and exactly one signed, plan/epoch-bound
`host.flow.denied` with reason `policy_denied`. The admission's signed
`execution_epoch` is independently compared with the bound denial epoch. It
also requires the guest boot marker and absence of the denial-response marker.
Only then does it release the endpoint, requiring an endpoint ACK after it
consumes the release. Missing or incorrect evidence gets no observer release;
the endpoint's wait is bounded and the runner fails that boot.

`machine run` is transient: its `plan.launched` entry is emitted during
post-stop sealing, not while the guest is paused. After the guest reports the
specific HTTP-CONNECT 403 refusal and the command completes, the runner
re-verifies the chain and session, requires the same admission and denial plus
the matching named HVF launch, successful exit and seal in that order, and
requires the per-VM state directory and isolated home's VM list to be empty.
An uncertain owner or missing terminal evidence quarantines that home's
evidence and stops the batch before the next boot. A post-response chain check
alone is **not** the temporal witness.

This test build must not be shipped. Compilation with
`hvf-denial-witness` and `debug_assertions` disabled fails (ordinary Cargo
release profiles disable them; a custom profile could re-enable them).
The hook does not substitute a mock audit sink or
network endpoint. Results are evidence only for a trusted host against a
compromised guest, not a malicious-host guarantee. Hermetic tests of the
observer assert rejection behavior but are not native HVF evidence. Neither
those tests nor this document close the twenty-boot acceptance criterion.
