//! Host signing key primitives.
//!
//! [`keystore::Keystore`] loads the host key file. The resident signer
//! helper answers `SignHost` requests through `dispatch::dispatch_local`,
//! and plan admission mints verb grants with [`mint_verb_grant`].

pub mod dispatch;
pub mod keystore;
pub mod verb_grant_mint;
pub use verb_grant_mint::{VerbGrantAuthority, mint_verb_grant};
