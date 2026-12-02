# ADR-023: Secrets subsystem — egress substitution, never in the guest

## Status

Accepted

**Folded in 2026-12-02** (#4839): decision record 003, "Egress — one
host-mediated chokepoint per guest, default-deny" (Accepted; it owns the
workload egress data path), as the section 'Decision record 003' below.

## Context

The guest is the untrusted workload. A raw secret value that reaches
guest RAM can be exfiltrated, logged, or baked into a snapshot. The
workload still needs secrets to reach external services — an API key, a
SigV4 signature, a webhook HMAC — so the requirement is narrower than
"never touch secrets": a raw secret value must never enter the guest, and
the same story must hold whether mvm runs standalone (local dev) or under
a fleet control plane (only the value's source differs). No hardware
requirement (Secure Enclave/TPM) may gate the demo path — hardware
sealing must be a transparent upgrade, never a prerequisite.

## Decision

A secret is a reference. The host substitutes the real value into
outbound traffic at the egress boundary; the guest holds only an **opaque
placeholder the host mints** — `mvm-secret-` and 48 random hex characters,
one per plan binding — never the value. Each placeholder is valid only for
the destinations its own binding names.

### Mechanism — host-side termination of a flow to a bound host, no SDK required

The guest has no network interface. Every outbound connection leaves over
the vsock `NetworkFlow` channel to the per-VM `mvm-network-endpoint`,
which admits it against the egress policy before anything is dialled. A
client that honours the guest's proxy environment reaches the endpoint
either as a typed HTTP request or as a `CONNECT` tunnel. When an admitted
TCP flow names a host that a secret is bound to, the endpoint terminates
it instead of relaying it: on `:443` under a leaf minted by a per-VM
name-constrained CA the guest trusts, on `:80` in cleartext. Each request
is then read and put through the same substitution pipeline as a typed
request, so the destination bind check, redaction and metering apply in
one place. A flow to any other host is relayed opaquely and never
decrypted. A bound host the endpoint cannot terminate — another port, or
no per-VM CA — is refused rather than relayed, since relaying it would put
the placeholder on the wire. A plain `curl https://<bound-host> -H
"Authorization: Bearer $PLACEHOLDER"` using the proxy environment, with no
SDK cooperation, gets the real credential substituted host-side.

The workload never makes its own TLS handshake to the destination for a
secret-bearing request and never holds the value. The endpoint originates
the upstream TLS connection itself and verifies the destination's
certificate the ordinary way; a destination that fails verification gets
nothing, and the guest gets a `502`. There is no fallback to relaying the
guest's own bytes for a bound destination — not on a TLS error, not on an
exhausted termination budget. The host does not MITM the guest's other TLS
sessions — only flows to a bound destination are opened host-side, and only
for that destination.

Within a terminated flow, substitution happens only in request headers, and
only for a placeholder whose binding admits the flow's destination. A
placeholder presented to a destination its binding does not name is refused
before the forward leg runs and recorded as `secret.placeholder_dropped`; one
in the request URL or body is refused and recorded as `secret.flow_refused`.
The typed HTTP path applies the same checks. A tunnel to a destination no
secret is bound to is relayed opaquely, so a placeholder sent down one leaves
the VM as the meaningless token it is — the endpoint does not see inside it,
and there is no value in it to leak.

### The response path

Substituting a value puts it on the wire, and a destination can send it
back: an echo endpoint, an error page quoting the request, an API listing
the caller's own key. The endpoint therefore remembers every value it has
substituted in the VM and replaces each occurrence in a response — header or
body, on every terminated and typed flow — with that binding's placeholder
before a byte reaches the guest, recording `secret.reflection_scrubbed`
(name, destination, count; never the value). The set is VM-wide, so a value
returned on a later request, or by another bound destination, is caught too.
The body scrub is streaming and carries one value's length across chunk
boundaries, so a split value is still found.

A compressed body cannot be scanned without decompressing it, and the
endpoint does not decompress. Of the two fail-closed answers — refuse every
encoded response, or ask for none — it does both, in that order of
preference: a VM holding an injected credential sends `Accept-Encoding:
identity` upstream in place of the client's, which costs bandwidth and nothing
else, and a response that arrives encoded anyway is refused rather than
relayed unread. HTTP/2 does not arise: neither the guest-facing terminator
nor the forward leg negotiates it.

The scrub matches the bytes that were sent. A value returned transformed —
base64-encoded, split by markup — is not caught, and values under 8 bytes are
not scrubbed because they cannot be told apart from content. Both are stated
limits, not holes the design closes.

### Where the destinations come from

`mvmctl secret set` records a secret's destination allow-list and auth type in
the host binding store. It also records one injection position selected with
`--inject header|query_param|url_path|basic_auth`; `header` is the default for
existing bindings. URL values are percent-encoded, Basic credentials are
decoded/substituted/re-encoded, and a placeholder in any position other than
the one its binding declares is refused before forwarding. A run binds a stored secret with `--secret
NAME[:HOST,...]` on `mvmctl run` / `mvmctl machine run`, through a `[secrets]`
table in the project's `mvm.toml` (names and destinations only; the schema has
no field for a value), or through a Workload IR declaration. A flag naming a
secret the manifest declares narrows that entry and cannot widen it. The binding the signed `ExecutionPlan` carries names
the guest variable, the keystore address and, optionally, a destination list.
At assembly the endpoint reads the stored allow-list and narrows it to the
plan's destinations; a plan destination the stored allow-list does not admit
fails the launch rather than widening the binding. The per-VM CA's name
constraints and the substitution registry are computed from the same narrowed
set, so the certificate and the enforcement cannot disagree. Unknown secrets,
secrets with no binding, and out-of-allow-list destinations are refused before
the VM boots.

**Named providers author the allow-list; enforcement never reads them.**
`mvmctl secret set --provider NAME` takes the destination hosts, auth type and
SigV4 service from a catalog compiled into the binary
(`mvm_contract::service_catalog`, listed by `mvmctl secret providers`), so the
most dangerous hand-typed field, `--host`, is not typed for a catalogued
service. `--provider` and `--host`/`--type` are mutually exclusive, and the
explicit form stays for destinations the catalog does not carry. The provider
is expanded once, at `set` time: the binding stores the literal hosts and
records the provider name only as provenance, and the egress path never
consults the catalog. A binding therefore means what it meant the day it was
written, a later catalog edit cannot widen it, and `mvmctl secret ls` and the
audit chain show the hosts actually enforced. An unrecognised provider refuses
and names the known ones; it never falls through to the explicit form or a
default. The SigV4 region is never inferred, because it belongs to the
operator's account, not the provider. Witnessed by
`provider_resolves_to_its_catalog_hosts_and_auth_type`,
`unknown_provider_refuses_rather_than_falling_through`,
`binding_records_resolved_hosts_not_the_provider_name` and
`catalog_entry_rejects_mismatched_auth_scope`.

### Resolver — pluggable, identical story with or without a fleet control plane

A `SecretResolver` trait resolves a secret reference (name + auth-type +
allowed-hosts) to material at substitution time. `LocalResolver` reads named
credential values through `mvm-core::crypto::secret_store::SecretStore`.
The network endpoint's local resolver selects the encrypted `FileSecretStore`;
it does not select the CLI's keyring/auto store. The separate
`mvm-core::crypto::keystore::KeyProvider` boundary retrieves tenant
data-encryption keys, not named credential values; `KeyringProvider` implements
that key-retrieval boundary. Secret values and bindings are configured with
`mvmctl secret set <NAME> --host <allowed-host> --type sigv4|hmac|bearer|basic`.
The value can be read, on the host and once, from where it already lives —
`--from env://…`, `file://…`, `keychain://…`, `op://…` or `bw://…` — instead of
being typed. The password-manager CLIs run only from `PATH` directories
outside the current project and `MVM_HOME`, with validated arguments, a
scrubbed environment and a timeout.
A fleet-backed resolver implements the same trait against a tenant
control plane. The placeholder, the egress flow, and the audit trail are
identical on top; the resolver is an implementation detail the workload
never sees.

### Keyholder — software-first, hardware-optional, split by auth-type

How a secret is *used* is independent of where its value came from:

- **Signing-based** (`Sigv4`, `Hmac`): a jailed signer receives the
  canonical request and returns a signature. The key never goes on the
  wire. Sealed in a Secure Enclave/TPM when present — the host never sees
  plaintext key material; otherwise a confined software signer
  decrypts-signs-zeroizes. Same flow either way; the property only
  strengthens with hardware.
- **Injected** (`Bearer`, `Basic`): the raw value must hit the wire, so a
  host component necessarily sees it. It is confined to the per-VM
  network endpoint, which terminates the guest's flow, injects, originates
  verified TLS to the bound destination, and zeroizes — never written to disk in plaintext, never to
  the guest. Blast radius is one audited component scoped to that
  secret's destinations.

No hardware is required: the default is encrypted-at-rest with a
software-managed key, decrypted only inside the minimal jailed keyholder.
Hardware sealing changes nothing about the code path, only what the host
process ever sees.

### OAuth client-credentials refresh

A secret bound to an OAuth client-credentials flow keeps its client secret in
the same encrypted store entry as its token set. The per-VM network endpoint
refreshes that token set before it expires, which sends the client secret to
the binding's `token_url` as an HTTP Basic credential. That is the one time the
client secret leaves the host, and it is held to the same policy as the
substitution path:

- The token endpoint must be an absolute `https` URL with a host. A binding
  naming anything else fails the endpoint's assembly, whoever wrote the
  binding.
- The endpoint decides the token endpoint's destination against the VM's
  egress gate before sending anything, and dials only the addresses the gate
  admits. The decision is made on the host even when an operator proxy
  carries the connection, so a destination the admitted network policy does
  not allow, or a restricted address such as cloud metadata, never receives
  the client secret.
- Every attempt is a chain-signed `secret.oauth_refresh` entry carrying the
  secret's name, the token endpoint's host, and a fixed outcome label:
  refreshed, failed, policy denied, or stopped. It records no URL path,
  no error text, and no client secret, token, or response body.

### OAuth consent on the host, and refresh-token renewal

An API a person signs in to is reached the same way, with the consent moved
out of the guest. A sign-in performed inside the guest would leave its session
cookie and refresh token in guest memory and on guest disk, readable by the
workload and copied into every snapshot and warm fork. Instead `mvmctl secret
login` runs the authorization-code grant on the host as a native public client
(RFC 8252):

- The redirect comes back to a listener bound to `127.0.0.1` on a
  kernel-chosen port, named by the IPv4 literal rather than `localhost`.
- The authorization request carries a PKCE S256 challenge (RFC 7636) and a
  fresh random `state`, compared in constant time. A callback whose `state`
  is missing or not this login's is answered 400 and ignored, whatever else it
  carries, and the login keeps waiting: the port is reachable by any local
  process or browser page, so letting such a callback end the login would let
  anyone on the host cancel it. Request heads are read concurrently with a
  short per-connection timeout, so a stalled connection cannot delay the real
  callback.
- The code is redeemed at the binding's `https` token endpoint with the
  verifier, through the same exchange code the refresher uses. A confidential
  client authenticates with its stored client secret; a public client names
  its client id.
- The token set replaces the stored value in the encrypted store, and the
  login is a `secret.oauth_login` entry in the secret audit log carrying the
  outcome only.

The stored set records the grant that renews it. A consented set is renewed
with the refresh-token grant, under every rule above for the client-credentials
grant: `https` only, the VM's egress gate decides the token endpoint before
anything is sent, and each attempt is a `secret.oauth_refresh` entry with no
credential in it. A rotated refresh token replaces the stored one; an
unrotated one is kept. A consented set without a refresh token is never renewed
with the client-credentials grant, even when a client secret is stored: that
would swap the user's identity for the application's without anyone deciding
to. The guest sees none of this — it holds a placeholder for the access token,
exactly as for any other bound secret.

### IR contract, placeholder, audit

- A workload's secret reference (`mvm_contract::ir::Workload`) carries
  `auth_type` (`Sigv4 | Hmac | Bearer | Basic`) and `allowed_hosts`
  (exact host or `*.suffix` wildcard) alongside its name and mount shape
  — never bytes. IR validation refuses a secret reference with no
  `allowed_hosts`: an unbound secret is a build-time error, not a
  runtime surprise.
- The placeholder handed to the guest is an **opaque token the host
  mints** at boot from the OS random source, one per plan binding, under the
  guest variable the binding names. Substitution fires only when the token
  was minted in this VM's session **and** the request is bound for a
  destination that binding admits; a token the session never minted is
  refused. A leaked placeholder reveals nothing about the value and cannot
  be substituted for a destination outside its binding — the security is the
  destination binding and host-side-only injection, not the token's opacity.
- Every substitution emits a `secret.substituted` audit entry (name,
  destination, auth-type — never the value) when the request is handed to the
  forward leg, before any response, so a forward that fails after sending
  still records that the credential went out. A separate
  `secret.forward_outcome` entry records how the forward ended. Every dropped
  leak emits a drop entry. The chain-signed audit verifier covers both; `mvmctl trust
  audit verify` surfaces drift.

## Consequences

- Stronger than a general MITM proxy: signing keys can be hardware-sealed
  and never seen by the host process; the host sees only the requests a
  workload routes to a bound destination, not all of its TLS; injected
  values are confined to one audited component.
- The demo path runs with no hardware and no fleet control plane:
  `mvmctl secret set` plus a run.
- A workload that emits a placeholder to a host its binding does not name
  fails safe: refused on a terminated or typed flow, carried as an inert
  token through an opaque one — never substituted. That is a coverage
  boundary (substitution only fires on the bound path), not a hole.
- A compromised workload can still use the credential through the
  placeholder against a bound destination. Substitution keeps the value
  from being copied out of the VM; it does not limit what the key is used
  for at that destination.

## Alternatives considered

- **TLS MITM of all guest egress.** Rejected: the host would terminate
  every TLS session and see all plaintext, breaking the guest's
  end-to-end TLS for non-secret traffic and requiring a blanket-trust
  host CA. The terminator this ADR ships is narrower by construction — it
  only ever sees plaintext for hosts it already substitutes into, via a
  per-VM name-constrained certificate that cannot vouch for any host
  outside the plan's allow-list.
- **Pure SDK-cooperative substitution with no proxy-side detection.**
  Rejected: no backstop for a placeholder leaking through a
  non-cooperative side channel. The default-deny proxy plus leak-scan is
  cheap and closes it.
- **Hardware-sealed keys required.** Rejected: unacceptable DX; hardware
  is a transparent upgrade, not a gate.
- **Resolve the credential into the guest for in-guest signing.**
  Rejected: it brings the credential into guest RAM, which is exactly the
  exposure this design eliminates. Signing happens host-side, in the
  keyholder.

## Encryption layering — one primitive per boundary, never stacked

Each trust boundary gets the primitive its own threat calls for, and no second
layer is stacked on a transport that already authenticates both ends:

| Boundary | Transport | Mechanism |
|---|---|---|
| Fleet coordinator ↔ fleet agent | `mvmd`'s own transport (QUIC through iroh) | TLS native to the transport, authenticated by both nodes' identities; mvm adds no TLS layer of its own |
| Host ↔ guest control plane | virtio-vsock, no TLS | `SealedFrame` (`mvm_core::net::session`): an AES-GCM sealed payload, an Ed25519 signature over the frame context and ciphertext, and a session id with a monotonic sequence for replay rejection |
| Host process ↔ OS keystore | Keychain, Secret Service or Credential Manager | `KeyProvider` (`mvm_core::crypto::keystore`) returns key material as `secrecy::SecretBox`, zeroized on drop |
| Volume and snapshot bytes at rest | local disk | AES-256-GCM (`mvm_core::crypto::snapshot_crypto`), chunked for large snapshots (`snapshot_encryption`), with an HMAC-SHA256 integrity envelope (`snapshot_hmac`) |
| Outbound HTTPS the host terminates for a workload | TLS | the per-VM name-constrained CA (`mvm_core::crypto::egress_ca`) described above |

The egress CA is self-signed per VM rather than an intermediate under a
long-lived host root. An intermediate handed to the guest would need
partial-chain verification, which older OpenSSL-backed clients do not do, and
the mechanism exists so that an unmodified client works. A per-VM anchor also
keeps a leaked key's reach inside that VM.

Secret-carrying types return `SecretBox`-wrapped material (`KeyProvider`,
`SecretStore`), and `xtask check-no-display-on-secret-types` rejects a derived
or hand-written `Debug`/`Display` on a type whose name looks secret-shaped.
Key rotation (`mvm_core::crypto::key_rotation`) re-wraps data keys under a new
master-key version without touching the ciphertext they protect, and an
interrupted migration converges when re-run: records already at the target
version are skipped. A passphrase handed to a
subprocess such as `cryptsetup` is staged through a mode-0600 tempfile that is
unlinked on drop, never placed in argv.

mvm owns these single-host primitives. Object-store volume encryption,
per-volume key derivation for it, and fleet-wide key orchestration belong to
`mvmd`, built on this substrate; so does `mvmd`'s own key hierarchy. Hardware
key attestation stays out of scope, as ADR-001 records.

## Primitive selection — wire, crypto and storage stay on in-tree primitives

The wire format is `serde` with canonical
JSON (`serde_jcs`) under Ed25519 signatures (`ed25519-dalek`); TLS
re-origination for substitution uses `rustls` and `rcgen` on `ring`; secret
buffers are `zeroize`d; storage is the append-only chain-signed JSONL audit log
(read by the wasm-clean `mvm_contract::verify`), content-addressed cache
directories and mode-0600 key files under one `~/.mvm` root. Four proposed
replacements are declined, each with the condition that would reopen it:

- **Cap'n Proto.** It would break the byte-identical signed wire shared with
  mvmd and the SDK codegen, and add a zero-copy untrusted-input parser to
  re-fuzz, for small control-plane messages `serde` already handles on
  `no_std` and `wasm32`. Revisit only for a genuine high-rate data path, and
  then with a targeted frame codec.
- **libsignal.** Its ratcheting protocol targets asynchronous multi-party
  messaging over an untrusted relay; host-to-guest traffic is local vsock with
  a trusted host and no secret in the guest. Revisit only for true end-to-end
  messaging across an untrusted relay.
- **SQLite.** It works against the append-only, tamper-evident audit log, the
  content-addressed cache and the single-root layout, and adds a host C
  dependency. Queryable state at fleet scale belongs to mvmd.
- **IOTA Stronghold.** Its protections target a compromised host and hardware
  key attestation, which ADR-001 scopes out. At-rest key encryption, if wanted,
  is a focused change with an in-tree AEAD. Revisit only alongside an ADR-001
  amendment that brings host compromise into scope.

Any future framework proposal is held to the bar these failed: a real problem
the in-tree primitive cannot solve, weighed against the CI-enforced invariant
the swap would disturb.

## Claim — egress substitution keeps a raw secret off the guest

---
claim: egress-no-secret-to-guest
status: Preview
gated_phrases:
  - "egress secret substitution"
  - "raw secret never reaches the guest"
  - "no secret value reaches the guest"
exempt_paths:
  - "specs/**"
  - "CHANGELOG.md"
  - ".github/**"
  - "memory/**"
  - "crates/mvm-core/src/lib.rs"
  - "crates/mvm-hostd/**"
  - "public/src/content/docs/contributing/adr/**"
---

### Assertion

The guest receives an opaque host-minted placeholder where its
credential would go; the host substitution endpoint holds the real value
and substitutes it on the outbound forward leg, after binding-checking
the request's destination. Three invariants back this:

- **No secret value reaches a guest-facing artifact.** The env/argv pairs
  handed to the guest carry only opaque placeholders — never the value.
- **Substitution fires only for bound destinations.** A placeholder bound
  to host A and routed to host B is refused before the forward leg runs.
- **The audit chain carries no secret bytes.** A successful substitution
  records name, destination, and auth-type — never the value.
- **A value the destination sends back reaches the guest as its
  placeholder.** Every substituted value is replaced in response headers and
  bodies before delivery; an encoded response the endpoint cannot read is
  refused.

### CI gate that ratifies the claim

`crates/mvm-hostd/tests/egress_secret_leak_gate.rs` drives a distinctive
canary secret through the path on every PR, with three witnesses:
`fn:handed_placeholders_never_contain_the_secret_value`,
`fn:substitution_endpoint_refuses_unbound_destination`, and
`fn:audit_chain_carries_no_secret_value`. The fourth invariant is witnessed
on the terminated path by
`fn:a_value_echoed_in_a_header_and_a_split_body_reaches_the_guest_as_its_placeholder`
and `fn:an_encoded_response_is_refused_rather_than_relayed_unread`
(`crates/mvm-hostd/src/supervisor/endpoint/terminator/flow/tests/reflection.rs`).
`xtask check-claim-catalog` resolves these against the tree on every PR.

### Status

Filed at `Preview`: the mechanism above is delivered and these invariants
are enforced, but the gated phrases stay blocked from user-facing surface
until a maintainer promotes the claim to the numbered ledger.

## Decision record 003: Egress — one host-mediated chokepoint per guest, default-deny (folded 2026-12-02)

### Status

Accepted

Owns the workload egress data path, including connect completion, DNS
and the single flow-aware vsock path (folded in 2026-11-27,
[#4839](https://github.com/tinylabscom/mvm/issues/4839)). The claims this path
enforces (10 and 13) and their witnesses stay in ADR-001; the secret
substitution mechanism stays in ADR-023.

### Context

A workload guest is untrusted: code running inside it may try to exfiltrate
data or reach hosts the operator never authorized. The hypervisor boundary is
the only place enforcement can hold, because the guest's own network stack —
where it has one — is inside the thing being defended against.

Historically, workload backends attached different network hardware to a
guest, and an opt-in raw-packet mode later gave the guest a TUN and an IP
stack. Two production paths meant two policy implementations, and claim 10's
"one decision point" was true of only one of them. Both are retired.

Separately, some workloads need to reach destinations that require a real
credential — an API key, a registry token — without that credential ever
existing in guest memory. The credential has to be substituted by something
the guest doesn't control, on a per-destination basis, without breaking
end-to-end TLS for every other destination the guest talks to.

### Decision

**There is exactly one external networking path for an untrusted
workload.**

```text
guest loopback adapter
  -> FlowMux session on GuestService::NetworkFlow (vsock port 5253)
  -> one per-VM mvm-network-endpoint
  -> EgressGate: policy, DNS, substitution, rate and audit
  -> host-originated TCP/UDP socket or host-owned ingress listener
```

The guest has no NIC on any workload backend. Default-deny admission is
enforced before launch, and the host endpoint spawner
(`RealNetworkEndpointSpawner`) is the sole raw egress path, so Firecracker,
HVF and libkrun share one host seam and cannot fall back to a routable guest
NIC or a userspace L3 tunnel. `Off` is the absence of a network grant and of
`NetworkFlow`, not a second mode; there is no transport selector.

**The endpoint is flow-aware at L4, with L7 only where the plan asks.** TCP
and UDP payloads whose signed plan requests no transformation are relayed as
opaque bytes; the host does not parse them or claim to have inspected them.
TLS termination, substitution and route rules run only for a destination the
plan binds a secret or an intercepting route to. A plan that requires a
transformation on a flow shape the endpoint cannot enforce is refused rather
than downgraded. Universal host TLS termination is rejected: pinning, mutual
TLS, QUIC and ECH defeat it, it makes enforcement depend on decrypting
everything, and it would turn a per-destination endpoint compromise into a
universal one. Arbitrary guest-originated TLS and host-side credential
replacement are therefore mutually exclusive, and the plan says which a flow
gets.

**Secret-bound destinations never put the real credential in the guest.**
The guest sends a request carrying an opaque placeholder in place of a
credential. The per-VM endpoint checks the request's destination against the
plan's secret bindings and substitutes the real credential only on the
outbound leg, after that check passes. For `https` destinations that need
substitution, TLS is terminated at the host only for those specific bound
hosts: each VM gets a freshly minted, self-signed CA whose `nameConstraints`
are exactly that plan's bound hosts. The guest receives that CA's certificate
and nothing else — no private key, and no long-lived root shared across VMs,
because there is none. A flow to a host outside the plan's bound hosts is
relayed opaquely; the endpoint never decrypts it. The certificate constraint
is defense in depth: the real boundary is the host-side allow-list check the
endpoint runs before every substitution, which holds whatever the guest's TLS
library validates.

**Internal addresses are refused by the gate, not by the allow-list alone.**
One classifier (`mvm_contract::policy::restricted_address`) decides which
destinations are internal, for every connect, datagram, DNS answer and
forward-leg dial. Cloud metadata endpoints (`169.254.169.254`,
`169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`), loopback, the
unspecified block, link-local and carrier-grade NAT are refused under every
policy. RFC1918, IPv6 unique-local, multicast and reserved addresses are
refused by default and re-admitted only by a grant that names the address — a
literal IP, a CIDR inside the private range, or an allow-listed host that
resolved to it at admission. An open policy, or a `0.0.0.0/0` rule, names
none of them. An IPv6 address carrying an IPv4 one (mapped, compatible, NAT64,
6to4, Teredo) is judged by the IPv4 address it reaches. Each refusal is
recorded with its class (`cloud_metadata`, `private_range`, …), not a generic
denial.

**A host is resolved once.** The gate resolves a destination — against the
admission pins, or live under an open policy — and every connection to it is
made to exactly those addresses: FlowMux dials the verdict's addresses, and
the substitution path's forward leg resolves through the gate's recorded
answer rather than the system resolver. A name cannot answer the decision
with one address and the connection with another.

**An admitted connect completes or fails fast.** The guest adapter reports
success to its client only after the host's connect returns; a failed
admitted connect is a `502 Bad Gateway` or SOCKS `REP_GENERAL_FAILURE`, never
a tunnel that silently delivers nothing. The host tries every admitted
address for a name, first success wins, each bounded by a per-address
budget (`flowmux::tcp_relay::connect_first_admitted`), so an unreachable AAAA
pin does not stall a dual-stack connect.

**DNS is part of the same seam, not beside it.** The guest egress client
serves a DNS stub on `127.0.0.1:53` and forwards queries over the same
FlowMux session; there is no guest resolver of its own and no plain
forwarding resolver. The host resolves a name only if the workload's signed
`NetworkPolicy` admits it, answers `REFUSED` otherwise with no upstream
lookup, filters answers through the same internal-address classifier, and
records refusals (`dns.refused`) in the audit chain. The codec is
`hickory-proto` limited to question records and A/AAAA answers with a bounded
message size, fuzzed by `fuzz_dns_codec`; the query rate is bounded per workload. One policy drives the name gate and the connect gate.

**Endpoint routes are decided by the gate, where the request is read.** A
plan's network policy can carry routes: a destination, rules over HTTP method
and path glob, and an outcome of allow, deny or ask
(`mvm_contract::policy::routes`). `EgressGate::decide_route` decides a request
against them on every flow the endpoint reads — typed flows and terminated
ones — and each decision is recorded with the route and rule. A route never
causes interception by itself: a destination no secret is bound to is
terminated for its rules only when the route grants it (`intercept`), the
per-VM certificate is minted over those hosts too, and an opaque flow to a
destination whose rules cannot be enforced is refused.

**An `ask` is held and answered in the endpoint, never in the guest.** The
same endpoint that read the request holds the flow and puts the question —
route, rule, destination, method, path — to an approval broker on a socket in
the VM's socket directory, bound by the `mvmctl` that launched the run
(`mvm_hostd::supervisor::endpoint::runtime_approval`). A secret binding marked
`approve = ask` raises the same question before its placeholder is
substituted. The broker only answers; the endpoint records each request in
the contract's `ApprovalLedger`, enforces the timeout, the per-VM prompt rate
and the session-grant lifetime, and chain-signs `approval.requested`,
`approval.granted`, `approval.denied` and `approval.timed_out`. Every failure —
no broker, an unreachable socket, a malformed or late answer — is a denial,
so the decision point stays single and fails closed. The endpoint's
confinement grants the broker's socket by its directory, the VM's own socket
directory, because the broker binds after the endpoint has confined itself.

**Per-VM network provisioning goes through one trait.** Each backend's
provider brings a VM up against an admitted network spec and reports the
same vsock-only capability shape; a caller never branches on which backend it
is talking to. QEMU remains a non-production development substrate outside
the workload claim boundary.

**What is unsupported, by design.** Raw sockets, arbitrary IP protocols and
in-guest resolvers have no route; a program that ignores the loopback
adapters (HTTP proxy, SOCKS5h, SOCKS5 UDP, the DNS stub, the mediated
`mvm-ping`, typed SDK connectors) fails closed. A stale declaration asking
for the retired raw IP stack (`raw_ip_stack`) is refused with a migration
error. No compatibility concession may weaken `PR_SET_DUMPABLE`, ptrace
isolation, capability bounding, seccomp, verified boot, the read-only rootfs
or secret handling.

### Alternatives rejected

- **An L3 TUN-over-vsock mode and its userspace (smoltcp) socket datapath.**
  Shipped, then deleted: a second production path with its own policy code
  and audit shape. If a packet path is ever reconsidered, the reasons the TUN
  was chosen still hold: a virtio-net NIC deletes "the host originates every
  flow"; packets on the control RPC tie backpressure to control liveness; an
  L2 TAP needs ARP, DHCP and broadcast policing; slirp-style gateways are a
  second policy engine outside the signed plan.
- **Transparent connect interception through ptrace or seccomp
  user-notification.** It needs weaker process isolation, or reading workload
  memory, to serve programs that bypass the adapters.
- **A raw-packet path kept for dev/test.** A second network stack with a
  different label; hermetic protocol doubles are allowed instead.
- **A privileged macOS network helper** (utun, PF anchors). Nothing needs
  ICMP or raw IP, and a root process widens a helper bug to root on the host.
  mvm adds no root-capable component.
- **A plain forwarding resolver.** DNS would bypass the connect allow-list.

### Consequences

Removing the guest NIC and the L3 stack closes the guest-side network-device
attack class for every production workload backend. One runner seam means
default-deny, DNS and secret substitution are enforced in one place, instead
of being re-derived once per VMM's network stack. Workloads that need an
in-guest IP stack, ICMP beyond `mvm-ping`, or opaque TLS with substitution
have no supported path; that is a deliberate ceiling.

The name-constrained per-VM CA bounds the blast radius of a leaked CA key
to exactly the hosts that plan was allowed to reach, and to that one VM:
nothing signs across VMs. A client that did not enforce `nameConstraints`
would get no benefit from the constraint itself, but the endpoint's
allow-list check still holds regardless of what the guest's TLS library
validates.
