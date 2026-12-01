//! Shared cryptographic primitives, optimized independently of protocol owners.
//!
//! Algorithms live in modules within this crate; protocol state and key custody
//! remain with their callers.
//!
//! ## FIPS profile build requirements
//!
//! The opt-in `fips` feature (Linux-only) adds a `fips` module: an
//! AES-256-GCM backend backed by the embedded AWS-LC-FIPS validated module. Compiling it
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
// Target-gated as well as feature-gated so a non-Linux `fips` build fails
// with exactly the `compile_error!` above, not unresolved-import noise.
#[cfg(all(feature = "fips", target_os = "linux"))]
pub mod fips;
