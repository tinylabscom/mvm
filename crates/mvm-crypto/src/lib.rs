//! Shared cryptographic primitives, optimized independently of protocol owners.
//!
//! Algorithms live in modules within this crate; protocol state and key custody
//! remain with their callers.
//!
//! ## Backend selection
//!
//! The `backend` module defines the crypto-backend trait family (AEAD, hash,
//! HMAC, HKDF, Ed25519 signing) and re-exports the one backend selected for
//! this build as `backend::Selected`. Selection is compile-time only: default
//! builds get the software backend (`software` module, compiled out under
//! `fips`), and `fips` builds get the validated-module backend (`fips`
//! module). The lower-level `aead` algorithm module predates the family and
//! stays unchanged for its existing callers.
//!
//! ## FIPS profile build requirements
//!
//! The opt-in `fips` feature (Linux-only) adds a `fips` module: the backend
//! family backed by the embedded AWS-LC-FIPS validated module. Compiling it
//! builds the module from source and requires `cmake3` and a Go toolchain on
//! the build host; the default build needs neither and contains no aws-lc
//! code.

#![forbid(unsafe_code)]

// `fips` links the statically built AWS-LC-FIPS module, whose validated build
// is Linux-only; on any other OS the feature could only produce an unvalidated
// configuration, so it is refused outright.
#[cfg(all(feature = "fips", not(target_os = "linux")))]
compile_error!(
    "feature `fips` is Linux-only: the validated AWS-LC-FIPS module build does not exist for \
     this target; fix: build the FIPS profile on Linux (the validated OE is Amazon Linux 2023), \
     or drop `fips`"
);

pub mod aead;
pub mod backend;
// Linux-only: the check reads `/proc/self/status`. Compiled regardless of
// the `fips` feature so its tests run in ordinary Linux lanes; the FIPS
// backend is its one production caller.
#[cfg(target_os = "linux")]
pub mod env;
// Target-gated as well as feature-gated so a non-Linux `fips` build fails
// with exactly the `compile_error!` above, not unresolved-import noise.
#[cfg(all(feature = "fips", target_os = "linux"))]
pub mod fips;
// The software backend is the non-FIPS half of the compile-time selection;
// under `fips` it is compiled out so a FIPS-profile binary carries no
// non-module crypto for the family's purposes.
#[cfg(not(feature = "fips"))]
pub mod software;
