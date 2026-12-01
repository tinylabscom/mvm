//! The stable error codes a programmatic caller branches on.
//!
//! One definition, used by every surface that reports an error to code
//! rather than to a person: `MvmError::code`, the MCP tool server, the host
//! library's error bodies, and the error classes generated for the language
//! SDKs. Ungated, so crates that do not enable this crate's `client` feature
//! can name them.

/// The machine named does not exist.
pub const NOT_FOUND: &str = "NOT_FOUND";
/// The request described a machine that cannot be built.
pub const INVALID_SPEC: &str = "INVALID_SPEC";
/// The backend failed while carrying the request out.
pub const BACKEND_ERROR: &str = "BACKEND_ERROR";
/// The caller is not allowed to do this.
pub const UNAUTHORIZED: &str = "UNAUTHORIZED";
/// The request conflicts with the machine's current state.
pub const CONFLICT: &str = "CONFLICT";
/// A policy refused the request.
pub const REJECTED: &str = "REJECTED";
/// The backend cannot answer right now. The only retryable code.
pub const UNAVAILABLE: &str = "UNAVAILABLE";
/// The machine needs explicit recovery rather than retrying the request.
pub const RECOVERY_REQUIRED: &str = "RECOVERY_REQUIRED";

/// A host-library call whose method is unknown or whose request did not
/// parse.
pub const INVALID_INPUT: &str = "INVALID_INPUT";
/// A host-library call made before the binding confirmed its ABI version.
pub const ABI_NOT_NEGOTIATED: &str = "ABI_NOT_NEGOTIATED";
/// The host library could not set itself up in the process that loaded it.
pub const EMBEDDER: &str = "EMBEDDER";
/// A fault inside the host library itself.
pub const INTERNAL: &str = "INTERNAL";

#[cfg(test)]
mod tests {
    use super::*;

    /// The whole code set, pinned to its wire spelling. These strings cross
    /// the host-library ABI and land in generated SDK error classes, so a
    /// rename, a removal, or a re-pointed constant is a breaking change that
    /// must fail here. Append new codes; never edit or reuse an entry.
    const PINNED: [(&str, &str); 12] = [
        ("NOT_FOUND", NOT_FOUND),
        ("INVALID_SPEC", INVALID_SPEC),
        ("BACKEND_ERROR", BACKEND_ERROR),
        ("UNAUTHORIZED", UNAUTHORIZED),
        ("CONFLICT", CONFLICT),
        ("REJECTED", REJECTED),
        ("UNAVAILABLE", UNAVAILABLE),
        ("RECOVERY_REQUIRED", RECOVERY_REQUIRED),
        ("INVALID_INPUT", INVALID_INPUT),
        ("ABI_NOT_NEGOTIATED", ABI_NOT_NEGOTIATED),
        ("EMBEDDER", EMBEDDER),
        ("INTERNAL", INTERNAL),
    ];

    #[test]
    fn every_code_is_stable_and_the_set_is_complete() {
        for (spelling, constant) in PINNED {
            assert_eq!(spelling, constant, "{spelling} was renamed or re-pointed");
        }
        let unique: std::collections::BTreeSet<&str> =
            PINNED.iter().map(|(spelling, _)| *spelling).collect();
        assert_eq!(unique.len(), PINNED.len(), "two codes share a spelling");
    }
}
