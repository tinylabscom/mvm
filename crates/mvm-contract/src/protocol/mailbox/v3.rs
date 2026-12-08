//! The V3 mailbox record format: one bounded reader and writer, the common
//! prefix and signature trailer, and every record the design defines.
//!
//! The module encodes and decodes bytes and judges signatures and lock rules.
//! It encrypts nothing, signs nothing, reads no clock and enables no V3 launch, send or receive.

/// A closed set of wire values: any other value is refused.
macro_rules! wire_enum {
    ($(#[$meta:meta])* $name:ident($repr:ty) { $($variant:ident = $value:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($variant),+ }

        impl $name {
            /// The value on the wire.
            #[must_use]
            pub fn to_wire(self) -> $repr {
                match self { $(Self::$variant => $value),+ }
            }

            /// Parse a wire value, refusing any not defined.
            pub fn from_wire(v: $repr) -> Result<Self, $crate::protocol::mailbox::v3::wire::WireError> {
                match v {
                    $($value => Ok(Self::$variant),)+
                    _ => Err($crate::protocol::mailbox::v3::wire::WireError::UnknownValue),
                }
            }
        }
    };
}

pub mod acceptance;
pub mod any;
pub mod approval;
pub mod authority;
pub mod chain;
pub mod channel;
pub mod core;
pub mod delivery;
pub mod envelope;
pub mod frame;
pub mod policy;
pub mod roster;
pub mod sandbox;
pub mod state;
pub mod trust;
pub mod verify;
pub mod wire;

/// Whether `next` is exactly one above `previous`. The authority takes a
/// roster or revocation snapshot only this way; a decoder holds no earlier
/// record, so the caller that does applies this.
#[must_use]
pub fn is_next_version(previous: u64, next: u64) -> bool {
    previous.checked_add(1) == Some(next)
}

/// Whether working-key generation `next` is exactly one above `previous`.
#[must_use]
pub fn is_next_generation(previous: u32, next: u32) -> bool {
    previous.checked_add(1) == Some(next)
}

/// A 32-byte identifier, digest or hash.
pub type Id = [u8; 32];

/// A 1,216-byte key-agreement public key (X25519 and ML-KEM-768).
pub type KeyAgreementKey = [u8; 1216];
