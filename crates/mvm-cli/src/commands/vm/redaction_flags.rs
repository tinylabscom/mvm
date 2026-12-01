//! `--redact HOST=audit`: downgrade one destination's egress redaction from
//! masking to audit-only, inside the signed plan.

use mvm_contract::ir::{host_pattern_is_single_label_wildcard, host_pattern_subtree};
use mvm_contract::policy::network_policy::{canonical_pattern, is_mandatory_deny};
use mvm_core::policy::{RedactionAction, RedactionPolicy, RedactionProfile};

/// Parse one `--redact` value into the canonical host pattern it names.
/// `HOST` is a host name, an address, or a `*.`-wildcard over two or more
/// labels; `audit` is the only mode.
pub(in crate::commands) fn parse_redact(value: &str) -> Result<String, String> {
    let Some((host, mode)) = value.rsplit_once('=') else {
        return Err(format!("{value:?}: expected HOST=audit"));
    };
    if mode != "audit" {
        return Err(format!("{value:?}: the only mode is `audit`, got {mode:?}"));
    }
    canonical_pattern(host)
        .filter(|pattern| !host_pattern_is_single_label_wildcard(pattern))
        .filter(|pattern| names_an_egress_destination(pattern))
        .ok_or_else(|| {
            format!(
                "{value:?}: {host:?} is not a host name, an address, or a `*.` wildcard \
                 over two or more labels (no scheme, port or path)"
            )
        })
}

/// An address the endpoint never lets the guest reach, `localhost`, a name
/// whose last label is numeric, or a label edged with `-` names no egress
/// destination. Refusing them also keeps a loopback bind address from
/// downgrading the declared-ingress transform that resolves by it.
fn names_an_egress_destination(pattern: &str) -> bool {
    let host = host_pattern_subtree(pattern);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !is_mandatory_deny(ip);
    }
    let labels: Vec<&str> = host.split('.').collect();
    host != "localhost"
        && !host.ends_with(".localhost")
        && labels
            .last()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
        && labels
            .iter()
            .all(|label| !label.starts_with('-') && !label.ends_with('-'))
}

/// The per-launch policy: the default for every destination, and an
/// audit-only profile for each `--redact` host.
pub(in crate::commands) fn redaction_policy(hosts: &[String]) -> RedactionPolicy {
    RedactionPolicy {
        default: RedactionAction::default(),
        profiles: hosts
            .iter()
            .map(|host| RedactionProfile {
                host: host.clone(),
                action: RedactionAction::audit_only(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_is_stored_as_its_canonical_identity() {
        for (flag, host) in [
            ("api.example.com=audit", "api.example.com"),
            ("Api.Example.COM.=audit", "api.example.com"),
            ("*.Example.com=audit", "*.example.com"),
            ("10.0.0.5=audit", "10.0.0.5"),
            ("[::ffff:10.0.0.5]=audit", "10.0.0.5"),
        ] {
            assert_eq!(parse_redact(flag).as_deref(), Ok(host), "{flag}");
        }
    }

    #[test]
    fn anything_but_host_equals_audit_is_refused() {
        for flag in [
            "",
            "api.example.com",
            "=audit",
            "api.example.com=",
            "api.example.com=redact",
            "api.example.com=AUDIT",
            "api.example.com:443=audit",
            "https://api.example.com=audit",
            "api.example.com/v1=audit",
            "*=audit",
            "*.com=audit",
            "a.*.example.com=audit",
            "**.example.com=audit",
            "api example.com=audit",
            // Never an egress destination, and a bind address would also
            // downgrade the declared-ingress transform there.
            "localhost=audit",
            "app.localhost=audit",
            "127.0.0.1=audit",
            "[::1]=audit",
            "169.254.169.254=audit",
            "0.0.0.0=audit",
            // A decimal or hyphen-edged label is not a host name.
            "2130706433=audit",
            "api.123=audit",
            "-api.example.com=audit",
            "api-.example.com=audit",
        ] {
            assert!(parse_redact(flag).is_err(), "{flag:?} was accepted");
        }
    }

    #[test]
    fn no_flag_is_the_default_policy() {
        assert_eq!(redaction_policy(&[]), RedactionPolicy::default());
    }

    #[test]
    fn each_flag_adds_an_audit_only_profile() {
        let policy = redaction_policy(&["api.example.com".into(), "*.corp.example".into()]);
        assert_eq!(policy.default, RedactionAction::default());
        let hosts: Vec<_> = policy.profiles.iter().map(|p| p.host.as_str()).collect();
        assert_eq!(hosts, ["api.example.com", "*.corp.example"]);
        assert!(
            policy
                .profiles
                .iter()
                .all(|p| p.action == RedactionAction::audit_only())
        );
    }
}
