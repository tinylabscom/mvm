//! Hardware attestation provider names.
//!
//! mvm ships no hardware attestation provider; this names the provider a
//! trusted runtime quote verifier reports.

/// Identifies a hardware attestation backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HwProviderKind {
    /// Discrete or firmware TPM2.
    Tpm2,
}

impl HwProviderKind {
    /// Return the snake_case identifier for this provider.
    pub fn as_str(&self) -> &'static str {
        match self {
            HwProviderKind::Tpm2 => "tpm2",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_kind_as_str_is_snake_case() {
        assert_eq!(HwProviderKind::Tpm2.as_str(), "tpm2");
    }
}
