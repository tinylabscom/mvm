# mvm-crypto

Backing: shipped-source
Validation: `cargo test -p mvm-crypto`

Shared cryptographic primitives, published so the public `mvm-contract`
crate can route its `host-crypto` feature through them.

## Purpose

Keep low-level crypto operations together, organized as modules rather than
separate crates per algorithm. The `backend` module defines the crypto-backend
trait family (AEAD, hash, HMAC, HKDF, Ed25519 signing) with compile-time
selection: default builds get the `software` backend (pure-Rust crates), and
the Linux-only opt-in `fips` feature swaps in the `fips` backend (the
AWS-LC-FIPS validated module) and compiles the software backend out. The
`fips` backend also holds the process to the module's operating-environment
requirement: at module initialization it refuses all services in a
ptrace-traced process (or one whose trace state is unreadable), because
tracing tools in the OE invalidate the module's validation; the `env`
module owns that check. The `aead` module provides the lower-level
AES-256-GCM algorithm interface that predates the family.

AES-GCM's generic encryption loops are instantiated in their caller. Optimizing
the entire `mvm-core` crate to accelerate those loops makes development builds
expensive. This small crate owns the concrete calls and receives the development
profile's optimization override; the rest of `mvm-core` stays unoptimized.

The implementation delegates directly to the existing `aes-gcm` dependency.
It does not implement a cipher or introduce a new third-party dependency.

## Algorithm interface

`aead::Aead` exposes encryption and authenticated decryption with associated
`Key`, `Nonce`, and `Error` types. Implementations can use different key and
nonce representations; callers can use a generic bound or a trait object with
those types specified.

`aead::Aes256Gcm` is the current implementation. Existing storage and session
protocols select it explicitly, keeping their wire formats unchanged. The trait
does not introduce algorithm negotiation or a runtime configuration switch.

## Ownership

AES-256-GCM callers borrow a 32-byte key and 12-byte nonce for one operation.
They remain responsible for key custody and zeroization, nonce uniqueness,
associated-data selection, framing, signatures, admission, and replay protection.
This crate returns ciphertext with its authentication tag, or verified plaintext;
it neither generates nor prepends a nonce.

## Tests

Run `cargo test -p mvm-crypto` for the AES-256-GCM known-answer vector and rejection
of wrong keys, nonces, associated data, truncated tags, and tampered bytes.
Integration tests exercise trait-object dispatch and a downstream refusal-only
test implementation with different key, nonce, and error types.
`tests/backend_family.rs` runs published known-answer vectors (SHA-256,
RFC 4231, RFC 5869, RFC 8032) against the selected backend, so a Linux
`--features fips` run checks the validated-module backend against the same
vectors a default run checks the software backend against.
`mvm-core` retains its independent direct-cipher compatibility tests, at-rest
frame tests, and authenticated-session tests.
