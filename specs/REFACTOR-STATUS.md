# Refactor status

Backing: preview
Validation: none — this records completion evidence for in-flight refactor plans.

## Plan 126: dependency reduction — aws-lc-rs removal, B4/C1

**Goal:** remove `aws-lc-rs` from the non-FIPS dependency graph by migrating the
workspace to the stable RustCrypto 0.11 generation (aes-gcm, sha2, hmac, hkdf,
ed25519-dalek) and ensuring no non-FIPS crate selects the aws-lc-rs TLS backend.

**Gate:** work was blocked on `aes-gcm >=0.11.0` (stable) and `ed25519-dalek >=3.0.0`
(stable) — ADR-002 forbids RC crypto. Both shipped stable on 2026-07-06
(`ed25519-dalek` 3.0.0) and 2026-08-21 (`aes-gcm` 0.11.1).

### B4: RustCrypto 0.11 workspace migration

- [x] `aes-gcm = "0.11"` workspace pin; Cargo.lock resolves 0.11.1
- [x] `sha2 = "0.11"` workspace pin; single version 0.11.0 in graph
- [x] `hmac = "0.13"` workspace pin; single version 0.13.0 in graph
- [x] `ed25519-dalek = "3"` workspace pin; single version 3.0.0 in graph
- [x] `signature` single at 3.0.0 (all users on new generation)
- [x] `rand` / `rand_core` unified on 0.10 / 0.10 (sigstore-tsa aligned)
- [x] `aws-lc-rs` absent from non-FIPS graph: `cargo tree -i aws-lc-rs` returns
      "did not match any packages"; fips feature in `mvm-crypto` keeps it optional
- [x] `check-duplicate-majors` passes (13 allowlisted pairs; 3 stale entries
      dropped in this PR — itertools, nom, windows-core)

### C1: oci-client rustls-tls-no-provider

Not applicable: `mvm-fs` uses `mvm-http` (the in-tree minimal HTTP/1.1 client)
rather than the `oci-client` crate. The equivalent aws-lc-rs removal was done
through the S3 registry reqwest feature selection (see `build-dependency-decisions.md`
#5951 row).

### Outstanding (not B4/C1 scope)

The 0.10-generation `digest` / `block-buffer` / `crypto-common` / `cpufeatures`
remain in the graph via `sha1 =0.10.6` (`mvm-macho-sign`) and `sha1-checked 0.10.0`
(`mvm-build` Git object IDs). Removing them requires either moving to a sha1
implementation on the 0.11 digest line or vendoring the collision-detection
primitive. Tracked separately.
