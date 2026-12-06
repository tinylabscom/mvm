use super::*;
use crate::policy::authored::model::{GroupFile, ProfileFile};

fn layer(label: &str, origin: LayerOrigin, toml_body: &str) -> Layer {
    let group: GroupFile = toml::from_str(toml_body).expect("test body parses");
    Layer {
        label: label.to_string(),
        file: Some(PathBuf::from(format!("/policies/{label}.toml"))),
        origin,
        body: group.body(),
    }
}

fn user(label: &str, toml_body: &str) -> Layer {
    layer(label, LayerOrigin::User, toml_body)
}

fn merged(layers: &[Layer]) -> ResolvedPolicy {
    merge_layers(layers).expect("merges")
}

fn refused(layers: &[Layer]) -> PolicyError {
    merge_layers(layers).expect_err("the merge must refuse")
}

// ---- allows union, denies union, deny beats allow -------------------------

#[test]
fn allows_are_unioned_and_canonicalized() {
    let resolved = merged(&[
        user(
            "a",
            "[network]\nallow = [\"api.example.com\", \"x.test:8443\"]\n",
        ),
        user(
            "b",
            "[network]\nallow = [\"api.example.com:443\", \"y.test\"]\n",
        ),
    ]);
    assert_eq!(
        resolved.policy.network.allow,
        ["api.example.com:443", "x.test:8443", "y.test:443"]
    );
    assert_eq!(resolved.provenance["network.allow.y.test:443"], "b");
}

#[test]
fn a_deny_beats_an_allow_from_any_layer_in_either_order() {
    for (first, second) in [
        (
            "[network]\nallow = [\"a.test\", \"b.test\"]\n",
            "[network]\ndeny = [\"b.test\"]\n",
        ),
        (
            "[network]\ndeny = [\"b.test\"]\n",
            "[network]\nallow = [\"a.test\", \"b.test\"]\n",
        ),
    ] {
        let resolved = merged(&[user("one", first), user("two", second)]);
        assert_eq!(resolved.policy.network.allow, ["a.test:443"]);
        assert!(
            resolved.notes.iter().any(|n| n.contains("b.test:443")),
            "{:?}",
            resolved.notes
        );
    }
}

#[test]
fn signed_requests_are_limited_to_the_authenticated_owner_grant() {
    let resolved = merged(&[
        layer(
            "runtime-one",
            LayerOrigin::Pack,
            "[network]\nallow = [\"one.test\", \"shared.test\"]\n",
        ),
        layer(
            "runtime-two",
            LayerOrigin::Pack,
            "[network]\nallow = [\"two.test:8443\"]\n",
        ),
    ]);
    let owner = mvm_contract::grants::EgressGrant {
        allow: vec![
            crate::network_policy::HostPort::new("shared.test", 443),
            crate::network_policy::HostPort::new("one.test", 443),
            crate::network_policy::HostPort::new("two.test", 8443),
            crate::network_policy::HostPort::new("unrequested.test", 443),
        ],
    };
    assert_eq!(
        resolved
            .requested_egress_with_owner_grant(&owner)
            .expect("all signed requests have a grant")
            .allow,
        vec![
            crate::network_policy::HostPort::new("one.test", 443),
            crate::network_policy::HostPort::new("shared.test", 443),
            crate::network_policy::HostPort::new("two.test", 8443),
        ],
        "an owner grant cannot add a destination absent from signed requests"
    );
}

#[test]
fn an_ungranted_signed_request_names_its_layer_and_refuses() {
    let resolved = merged(&[layer(
        "runtime-one",
        LayerOrigin::Pack,
        "[network]\nallow = [\"one.test\"]\n",
    )]);
    let error = resolved
        .requested_egress_with_owner_grant(&mvm_contract::grants::EgressGrant::default())
        .expect_err("a signed request is not its own grant");
    assert_eq!(error.layer, "runtime-one");
    assert_eq!(
        error.file.as_deref(),
        Some(Path::new("/policies/runtime-one.toml"))
    );
    assert_eq!(error.key.as_deref(), Some("network.allow"));
    assert!(error.message.contains("one.test:443"), "{error}");
}

#[test]
fn signed_denial_and_block_stay_closed_over_an_owner_grant() {
    let owner = mvm_contract::grants::EgressGrant {
        allow: vec![crate::network_policy::HostPort::new("one.test", 443)],
    };
    let denied = merged(&[
        layer(
            "runtime-one",
            LayerOrigin::Pack,
            "[network]\nallow = [\"one.test\"]\n",
        ),
        layer(
            "runtime-two",
            LayerOrigin::Pack,
            "[network]\ndeny = [\"one.test\"]\n",
        ),
    ]);
    assert!(
        denied
            .requested_egress_with_owner_grant(&owner)
            .expect("denied request cannot be granted")
            .allow
            .is_empty()
    );
    assert!(denied.notes.iter().any(|note| note.contains("runtime-two")));

    let blocked = merged(&[
        layer(
            "runtime-one",
            LayerOrigin::Pack,
            "[network]\nblock = true\n",
        ),
        layer(
            "runtime-two",
            LayerOrigin::Pack,
            "[network]\nallow = [\"one.test\"]\n",
        ),
    ]);
    assert!(
        blocked
            .requested_egress_with_owner_grant(&owner)
            .expect("blocked request cannot be granted")
            .allow
            .is_empty()
    );
    let error = refused(&[
        layer(
            "runtime-one",
            LayerOrigin::Pack,
            "[network]\nblock = true\n",
        ),
        user("invocation", "[network]\nblock = false\n"),
    ]);
    assert_eq!(error.layer, "invocation");
    assert_eq!(error.key.as_deref(), Some("network.block"));
}

#[test]
fn signed_routes_cannot_be_lost_in_an_allow_list_projection() {
    let resolved = merged(&[layer(
        "runtime-one",
        LayerOrigin::Pack,
        "[[network.routes]]\nid = \"service\"\nhost = \"api.test\"\n",
    )]);
    let error = resolved
        .requested_egress_with_owner_grant(&mvm_contract::grants::EgressGrant::default())
        .expect_err("route constraints cannot become unrestricted host egress");
    assert_eq!(error.key.as_deref(), Some("network.routes"));
    assert_eq!(error.layer, "runtime-one");
}

#[test]
fn signed_layers_narrow_resources_and_secret_destinations_without_new_grants() {
    let resolved = merged(&[
        layer(
            "runtime-one",
            LayerOrigin::Pack,
            "[[secrets.bind]]\nname = \"token\"\nhosts = [\"api.test\", \"other.test\"]\n\
             [resources]\ncpu_millicores = 1000\nwall_clock_secs = 60\n\
             max_cpus = 4\nmax_memory = \"2G\"\n",
        ),
        layer(
            "runtime-two",
            LayerOrigin::Pack,
            "[[secrets.bind]]\nname = \"token\"\nhosts = [\"api.test\"]\n\
             [resources]\ncpu_millicores = 500\nwall_clock_secs = 30\n\
             max_cpus = 2\nmax_memory = \"512M\"\n",
        ),
    ]);
    assert_eq!(resolved.policy.secrets.bind[0].hosts, ["api.test"]);
    assert_eq!(resolved.policy.resources.cpu_millicores, Some(500));
    assert_eq!(resolved.policy.resources.wall_clock_secs, Some(30));
    assert_eq!(resolved.policy.resources.max_cpus, Some(2));
    assert_eq!(
        resolved.policy.resources.max_memory.as_deref(),
        Some("512M")
    );
    assert_eq!(resolved.provenance["resources.max_cpus"], "runtime-two");
}

#[test]
fn max_cpus_is_the_tightest_declared_ceiling_across_layers() {
    // Exhaust the combinations, including missing, equal, and boundary limits.
    let limits = [None, Some(1), Some(2), Some(3), Some(u32::MAX)];
    for project in limits {
        for user in limits {
            for pack in limits {
                let layers = [
                    ("project", LayerOrigin::Project, project),
                    ("user", LayerOrigin::User, user),
                    ("pack", LayerOrigin::Pack, pack),
                ]
                .map(|(label, origin, max_cpus)| Layer {
                    label: label.to_string(),
                    file: None,
                    origin,
                    body: PolicyBody {
                        resources: ResourcesSection {
                            max_cpus,
                            ..ResourcesSection::default()
                        },
                        ..PolicyBody::default()
                    },
                });
                let expected = [project, user, pack].into_iter().flatten().min();
                assert_eq!(
                    merged(&layers).policy.resources.max_cpus,
                    expected,
                    "project={project:?}, user={user:?}, pack={pack:?}"
                );
            }
        }
    }
}

#[test]
fn a_wildcard_deny_covers_subdomains_and_a_port_deny_only_its_port() {
    let resolved = merged(&[user(
        "a",
        "[network]\nallow = [\"api.corp.test\", \"corp.test\", \"x.test:8080\", \"x.test\"]\n\
         deny = [\"*.corp.test\", \"x.test:8080\"]\n",
    )]);
    assert_eq!(
        resolved.policy.network.allow,
        ["corp.test:443", "x.test:443"]
    );
}

/// A deny drops every allow spelling the runtime treats as its host, from
/// whichever layer and in either order, and leaves every other host alone.
#[test]
fn a_deny_covers_every_spelling_of_its_host() {
    let v6_covered: &[&str] = &[
        "[2001:DB8::5]",
        "2001:db8::5",
        "2001:0db8::5",
        "[2001:db8:0:0:0:0:0:5]:8443",
        "2001:db8::5:6",
    ];
    let v6_kept: &[&str] = &["[2001:db8::6]", "2001:db8::6:5"];
    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "b.test",
            &[
                "b.test",
                "B.TEST",
                "b.test.",
                "B.Test.:8443",
                "http://b.test.",
            ],
            &["a.b.test", "b.test.x"],
        ),
        ("b.test:443", &["b.test.", "B.TEST.:443"], &["b.test.:8443"]),
        (
            "*.corp.test",
            &["api.corp.test.", "API.CORP.TEST:8443"],
            &["corp.test.", "corp.test"],
        ),
        ("*.CORP.TEST.", &["api.corp.test"], &["corp.test"]),
        (
            "10.0.0.5",
            &[
                "10.0.0.5:8443",
                "::ffff:10.0.0.5",
                "[::ffff:10.0.0.5]:443",
                "[::FFFF:a00:5]",
            ],
            &["10.0.0.6", "[::ffff:10.0.0.6]"],
        ),
        ("[::ffff:10.0.0.5]", &["10.0.0.5"], &["10.0.0.6"]),
        ("[2001:db8::5]", v6_covered, v6_kept),
        ("2001:db8::5", v6_covered, v6_kept),
        ("2001:DB8:0::5", v6_covered, v6_kept),
        (
            "[2001:db8::5]:8443",
            &["[2001:db8::5]:8443"],
            &["2001:db8::5"],
        ),
        ("[::1]", &["[::1]:8443", "::1", "::1:8443"], &["[::2]"]),
        ("::1", &["[::1]", "::1:8443"], &["[::2]"]),
    ];
    let mut wrong = Vec::new();
    for (deny, covered, kept) in cases {
        let deny_layer = format!("[network]\ndeny = [{deny:?}]\n");
        for allow in covered.iter().chain(kept.iter()) {
            let allow_layer = format!("[network]\nallow = [{allow:?}]\n");
            for order in [[&deny_layer, &allow_layer], [&allow_layer, &deny_layer]] {
                let outcome = merge_layers(&[user("one", order[0]), user("two", order[1])])
                    .map(|resolved| resolved.policy.network.allow);
                if !matches!(&outcome, Ok(left) if left.is_empty() == covered.contains(allow)) {
                    wrong.push(format!("deny {deny} allow {allow}: {outcome:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A host keeps one spelling in the resolved policy, whatever case, trailing
/// dot or address text the author used.
#[test]
fn allows_are_rendered_in_their_canonical_identity() {
    let resolved = merged(&[user(
        "a",
        "[network]\nallow = [\"API.Example.COM.\", \"::ffff:10.0.0.5:8443\",          \"[2001:0DB8::1]\", \"2001:db8::2\", \"http://Plain.Test.\"]\n",
    )]);
    assert_eq!(
        resolved.policy.network.allow,
        [
            "api.example.com:443",
            "10.0.0.5:8443",
            "2001:db8::1:443",
            "2001:db8::2:443",
            "http://plain.test:80"
        ]
    );
}

/// Numeric spellings the system resolver reads as an IPv4 address are not
/// host names: refused, so they can never reach a denied address by name.
#[test]
fn non_canonical_ipv4_spellings_are_refused_as_allows() {
    for allow in ["167772165", "0xa.0.0.5", "0xA000005", "10.5", "012.0.0.5"] {
        let error = refused(&[user("a", &format!("[network]\nallow = [{allow:?}]\n"))]);
        assert!(error.to_string().contains(allow), "{allow}: {error}");
    }
}

/// The same numeric spellings are refused as denies: the resolver reads each
/// as an address the deny would never match, so it would be dead config.
#[test]
fn non_canonical_ipv4_spellings_are_refused_as_denies() {
    for deny in [
        "167772165",
        "0xa.0.0.5",
        "0xA000005",
        "10.5",
        "012.0.0.5",
        "10.5:443",
    ] {
        let error = refused(&[user("a", &format!("[network]\ndeny = [{deny:?}]\n"))]);
        assert!(error.to_string().contains("a.b.c.d"), "{deny}: {error}");
    }
}

/// A deny whose host names nothing (two trailing dots, brackets around a
/// name, an empty label) is refused, not stored as a pattern that matches
/// nothing.
#[test]
fn a_deny_that_names_no_host_is_refused() {
    for deny in [
        "b.test..",
        "[b.test]",
        "[b.test].",
        "a..b",
        ".b.test",
        "b@test",
        "b%2etest",
        "b\u{3000}test",
        "b\u{3002}test",
        "b\u{fc}cher.test",
        "a.*.b",
    ] {
        let error = refused(&[user("a", &format!("[network]\ndeny = [\"{deny}\"]\n"))]);
        assert!(
            error.to_string().contains(&format!("{deny:?}")),
            "{deny}: {error}"
        );
    }
}

/// A secret binding host that names no destination is refused loudly at
/// merge: it would otherwise be accepted and never apply.
#[test]
fn a_secret_binding_host_that_names_no_host_is_refused() {
    for host in [
        "mirror.example.com..",
        "[mirror.example.com]",
        "a..b",
        "a@b",
        "*.",
        "a.*.b",
        "b\u{fc}cher.test",
    ] {
        let error = refused(&[user(
            "a",
            &format!("[[secrets.bind]]\nname = \"gh\"\nhosts = [\"{host}\"]\n"),
        )]);
        assert!(error.to_string().contains(host), "{host}: {error}");
    }
    let resolved = merged(&[user(
        "a",
        "[[secrets.bind]]\nname = \"gh\"\nhosts = [\"API.GitHub.com\", \"*.example.com\"]\n",
    )]);
    assert_eq!(resolved.policy.secrets.bind.len(), 1);
}

/// An unbracketed IPv6 deny that also reads as `ADDRESS:PORT` is refused
/// rather than guessed; the bracketed spellings say which one is meant.
#[test]
fn an_ambiguous_unbracketed_ipv6_deny_is_refused() {
    let error = refused(&[user("a", "[network]\ndeny = [\"2001:db8::1:443\"]\n")]);
    assert!(error.to_string().contains("ambiguous"), "{error}");
}

#[test]
fn denies_union_across_every_section() {
    let resolved = merged(&[
        user(
            "a",
            "[[secrets.bind]]\nname = \"gh\"\n[[secrets.bind]]\nname = \"npm\"\n\
             [env]\nallow = [\"MODE\", \"TOKEN_HINT\"]\n",
        ),
        user(
            "b",
            "[secrets]\ndeny = [\"npm\"]\n[env]\ndeny = [\"TOKEN_HINT\"]\n",
        ),
    ]);
    let names: Vec<&str> = resolved
        .policy
        .secrets
        .bind
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(names, ["gh"]);
    assert_eq!(resolved.policy.env.allow, ["MODE"]);
}

#[test]
fn a_denied_share_source_is_dropped() {
    let resolved = merged(&[
        user(
            "a",
            "[[shares.mount]]\nhost = \"/home/me/.ssh\"\nguest = \"/ssh\"\n\
             [[shares.mount]]\nhost = \"/work\"\nguest = \"/work\"\n",
        ),
        user("b", "[shares]\ndeny = [\"/home/me\"]\n"),
    ]);
    let hosts: Vec<&str> = resolved
        .policy
        .shares
        .mount
        .iter()
        .map(|m| m.host.as_str())
        .collect();
    assert_eq!(hosts, ["/work"]);
}

// ---- network block --------------------------------------------------------

#[test]
fn a_block_drops_every_allow_and_route() {
    let resolved = merged(&[
        user("parent", "[network]\nblock = true\n"),
        user(
            "child",
            "[network]\nallow = [\"a.test\"]\n[[network.routes]]\nid = \"gh\"\nhost = \"api.github.com\"\n",
        ),
    ]);
    assert_eq!(resolved.policy.network.block, Some(true));
    assert!(resolved.policy.network.allow.is_empty());
    assert!(resolved.policy.network.routes.is_empty());
    assert!(
        resolved
            .notes
            .iter()
            .any(|n| n.contains("blocked by parent"))
    );
}

#[test]
fn a_child_cannot_turn_the_network_back_on() {
    let err = refused(&[
        user("parent", "[network]\nblock = true\n"),
        user("child", "[network]\nblock = false\n"),
    ]);
    assert_eq!(err.layer, "child");
    assert_eq!(err.key.as_deref(), Some("network.block"));
    assert_eq!(err.file.as_deref(), Some(Path::new("/policies/child.toml")));
    assert!(err.message.contains("parent blocked it"), "{err}");
}

#[test]
fn block_false_with_nothing_blocked_is_harmless() {
    let resolved = merged(&[user(
        "a",
        "[network]\nblock = false\nallow = [\"a.test\"]\n",
    )]);
    assert_eq!(resolved.policy.network.block, None);
    assert_eq!(resolved.policy.network.allow, ["a.test:443"]);
}

// ---- routes ---------------------------------------------------------------

#[test]
fn a_later_layer_cannot_add_rules_to_an_earlier_route() {
    let err = refused(&[
        user(
            "a",
            "[[network.routes]]\nid = \"gh\"\nhost = \"api.github.com\"\n",
        ),
        user(
            "b",
            "[[network.routes]]\nid = \"gh-2\"\nhost = \"api.github.com\"\n",
        ),
    ]);
    assert_eq!(err.key.as_deref(), Some("network.routes"));
    assert!(err.message.contains("collides"), "{err}");
}

#[test]
fn a_denied_route_host_is_dropped() {
    let resolved = merged(&[user(
        "a",
        "[network]\ndeny = [\"api.github.com\"]\n[[network.routes]]\nid = \"gh\"\nhost = \"api.github.com\"\n",
    )]);
    assert!(resolved.policy.network.routes.is_empty());
}

// ---- secrets narrow -------------------------------------------------------

#[test]
fn a_later_layer_may_narrow_a_secrets_destinations() {
    let resolved = merged(&[
        user(
            "a",
            "[[secrets.bind]]\nname = \"gh\"\nhosts = [\"api.github.com\", \"uploads.github.com\"]\n",
        ),
        user(
            "b",
            "[[secrets.bind]]\nname = \"gh\"\nhosts = [\"api.github.com\"]\n",
        ),
    ]);
    assert_eq!(resolved.policy.secrets.bind[0].hosts, ["api.github.com"]);
}

#[test]
fn a_later_layer_cannot_widen_a_secrets_destinations() {
    let err = refused(&[
        user(
            "a",
            "[[secrets.bind]]\nname = \"gh\"\nhosts = [\"api.github.com\"]\n",
        ),
        user(
            "b",
            "[[secrets.bind]]\nname = \"gh\"\nhosts = [\"api.github.com\", \"evil.test\"]\n",
        ),
    ]);
    assert_eq!(err.layer, "b");
    assert_eq!(err.key.as_deref(), Some("secrets.bind.hosts"));
    assert!(
        err.message.contains("evil.test") && err.message.contains("widens"),
        "{err}"
    );
}

#[test]
fn an_empty_host_list_keeps_whatever_was_narrowed_before() {
    let resolved = merged(&[
        user(
            "a",
            "[[secrets.bind]]\nname = \"gh\"\nhosts = [\"api.github.com\"]\n",
        ),
        user("b", "[[secrets.bind]]\nname = \"gh\"\n"),
    ]);
    assert_eq!(resolved.policy.secrets.bind[0].hosts, ["api.github.com"]);
}

#[test]
fn a_secret_host_with_a_port_is_refused() {
    let err = refused(&[user(
        "a",
        "[[secrets.bind]]\nname = \"gh\"\nhosts = [\"api.github.com:443\"]\n",
    )]);
    assert_eq!(err.key.as_deref(), Some("secrets.bind.hosts"));
}

// ---- shares ---------------------------------------------------------------

#[test]
fn a_share_is_writable_only_if_every_layer_says_so() {
    let resolved = merged(&[
        user(
            "a",
            "[[shares.mount]]\nhost = \"/work\"\nguest = \"/work\"\nwritable = true\n",
        ),
        user(
            "b",
            "[[shares.mount]]\nhost = \"/work\"\nguest = \"/work\"\n",
        ),
    ]);
    assert!(!resolved.policy.shares.mount[0].writable);
}

#[test]
fn two_sources_for_one_guest_path_are_refused() {
    let err = refused(&[
        user(
            "a",
            "[[shares.mount]]\nhost = \"/work\"\nguest = \"/work\"\n",
        ),
        user(
            "b",
            "[[shares.mount]]\nhost = \"/elsewhere\"\nguest = \"/work\"\n",
        ),
    ]);
    assert_eq!(err.key.as_deref(), Some("shares.mount.guest"));
}

#[test]
fn a_relative_share_resolves_against_its_file_and_a_relative_guest_is_refused() {
    let resolved = merged(&[user(
        "a",
        "[[shares.mount]]\nhost = \"src\"\nguest = \"/src\"\n",
    )]);
    assert_eq!(resolved.policy.shares.mount[0].host, "/policies/src");
    let err = refused(&[user(
        "a",
        "[[shares.mount]]\nhost = \"/src\"\nguest = \"src\"\n",
    )]);
    assert_eq!(err.key.as_deref(), Some("shares.mount.guest"));
}

#[test]
fn a_pack_cannot_add_or_modify_a_host_share() {
    let resolved = merged(&[
        user(
            "owner",
            "[[shares.mount]]\nhost = \"/work\"\nguest = \"/work\"\nwritable = true\n",
        ),
        layer(
            "signed-pack",
            LayerOrigin::Pack,
            "[[shares.mount]]\nhost = \"/work\"\nguest = \"/work\"\n\
             [[shares.mount]]\nhost = \"/private\"\nguest = \"/private\"\nwritable = true\n",
        ),
    ]);
    assert_eq!(resolved.policy.shares.mount.len(), 1);
    assert_eq!(resolved.policy.shares.mount[0].host, "/work");
    assert!(resolved.policy.shares.mount[0].writable);
    assert_eq!(resolved.provenance["shares.mount./work"], "owner");
    assert!(resolved.notes.iter().any(|note| {
        note.contains("signed-pack") && note.contains("shares.mount") && note.contains("ignored")
    }));
}

#[test]
fn a_pack_share_deny_can_still_narrow_a_user_share() {
    let resolved = merged(&[
        user(
            "owner",
            "[[shares.mount]]\nhost = \"/private\"\nguest = \"/private\"\n",
        ),
        layer(
            "signed-pack",
            LayerOrigin::Pack,
            "[shares]\ndeny = [\"/private\"]\n",
        ),
    ]);
    assert!(resolved.policy.shares.mount.is_empty());
    assert!(
        resolved
            .notes
            .iter()
            .any(|note| note.contains("share /private") && note.contains("signed-pack"))
    );
}

// ---- env and the escape hatch ---------------------------------------------

#[test]
fn a_denylisted_variable_needs_a_user_authored_readmit() {
    let err = refused(&[user("a", "[env]\nallow = [\"LD_PRELOAD\"]\n")]);
    assert_eq!(err.key.as_deref(), Some("env.allow"));
    assert!(err.message.contains("env.readmit"), "{err}");

    let resolved = merged(&[user(
        "a",
        "[env]\nallow = [\"LD_PRELOAD\"]\nreadmit = [\"LD_PRELOAD\"]\n",
    )]);
    assert_eq!(resolved.policy.env.readmit, ["LD_PRELOAD"]);
}

#[test]
fn an_escape_hatch_outside_user_authored_layers_is_stripped_with_a_note() {
    for origin in [
        LayerOrigin::Project,
        LayerOrigin::Pack,
        LayerOrigin::Builtin,
    ] {
        let resolved = merged(&[layer("x", origin, "[env]\nreadmit = [\"LD_PRELOAD\"]\n")]);
        assert!(
            resolved.policy.env.readmit.is_empty(),
            "{origin:?}: the hatch must not take effect"
        );
        assert!(
            resolved
                .notes
                .iter()
                .any(|note| note.contains("env.readmit") && note.contains("escape hatch")),
            "{origin:?}: the strip is recorded: {:?}",
            resolved.notes
        );
    }
}

#[test]
fn readmitting_a_variable_that_is_not_denied_is_refused() {
    let err = refused(&[user("a", "[env]\nreadmit = [\"MODE\"]\n")]);
    assert!(err.message.contains("not on the denylist"), "{err}");
}

#[test]
fn a_malformed_variable_name_is_refused() {
    let err = refused(&[user("a", "[env]\nallow = [\"1BAD\"]\n")]);
    assert_eq!(err.key.as_deref(), Some("env.allow"));
}

// ---- resources ------------------------------------------------------------

#[test]
fn every_resource_bound_takes_the_smallest() {
    let resolved = merged(&[
        user(
            "a",
            "[resources]\ncpu_millicores = 500\nwall_clock_secs = 60\nmax_cpus = 4\nmax_memory = \"2G\"\n",
        ),
        user(
            "b",
            "[resources]\ncpu_millicores = 1500\nwall_clock_secs = 30\nmax_cpus = 8\nmax_memory = \"512M\"\n",
        ),
    ]);
    let r = &resolved.policy.resources;
    assert_eq!(r.cpu_millicores, Some(500));
    assert_eq!(r.wall_clock_secs, Some(30));
    assert_eq!(r.max_cpus, Some(4));
    assert_eq!(r.max_memory.as_deref(), Some("512M"));
    assert_eq!(resolved.provenance["resources.wall_clock_secs"], "b");
}

#[test]
fn zero_and_unparseable_bounds_are_refused() {
    let err = refused(&[user("a", "[resources]\ncpu_millicores = 0\n")]);
    assert_eq!(err.key.as_deref(), Some("resources.cpu_millicores"));
    let err = refused(&[user("a", "[resources]\nmax_memory = \"lots\"\n")]);
    assert_eq!(err.key.as_deref(), Some("resources.max_memory"));
}

// ---- values and serde -----------------------------------------------------

#[test]
fn malformed_network_entries_name_the_layer_file_and_key() {
    let err = refused(&[user("bad", "[network]\nallow = [\"host:notaport\"]\n")]);
    assert_eq!(err.key.as_deref(), Some("network.allow"));
    let rendered = err.to_string();
    assert!(
        rendered.starts_with("/policies/bad.toml: bad: `network.allow`"),
        "{rendered}"
    );

    let err = refused(&[user("bad", "[network]\nallow = [\"example.com:22\"]\n")]);
    assert!(err.message.contains("SSH"), "{err}");

    let err = refused(&[user("bad", "[network]\ndeny = [\"*\"]\n")]);
    assert_eq!(err.key.as_deref(), Some("network.deny"));
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    for text in [
        "netwrk = {}\n",
        "[network]\nallowed = []\n",
        "[[secrets.bind]]\nname = \"x\"\nhost = [\"y\"]\n",
        "[[shares.mount]]\nhost = \"/a\"\nguest = \"/b\"\nrw = true\n",
        "[env]\nreadmitted = []\n",
        "[resources]\ncpus = 2\n",
        "[tools]\nallow = [\"git\"]\n",
    ] {
        assert!(
            toml::from_str::<GroupFile>(text).is_err(),
            "must refuse: {text}"
        );
    }
    for text in [
        "extend = \"default\"\n",
        "[groups]\nincludes = []\n",
        "[[when]]\nplatform = \"linux\"\n",
        "[[when]]\nos = \"windows\"\n",
        "[[when]]\nbackend = \"vmware\"\n",
        "[overrides.network]\nallowed = []\n",
    ] {
        assert!(
            toml::from_str::<ProfileFile>(text).is_err(),
            "must refuse: {text}"
        );
    }
}

#[test]
fn legacy_tool_tables_fail_closed_at_parse_boundary() {
    for group in [
        "[tools]\nallow = [\"git\"]\n",
        "[tools.detail.git]\nargv = [\"git *\"]\n",
        "[tools]\n",
    ] {
        assert!(toml::from_str::<GroupFile>(group).is_err(), "{group}");
    }
    for profile in [
        "[overrides.tools]\nallow = [\"git\"]\n",
        "[[when]]\n[when.overrides.tools]\nask = [\"git\"]\n",
    ] {
        assert!(toml::from_str::<ProfileFile>(profile).is_err(), "{profile}");
    }
    assert!(serde_json::from_str::<PolicyBody>(r#"{"tools":{"deny":["git"]}}"#).is_err());
}

#[test]
fn documents_round_trip_through_toml() {
    let text = "description = \"d\"\nextends = [\"default\", \"./base.toml\"]\n\
                [groups]\ninclude = [\"registries\"]\nexclude = [\"github\"]\n\
                [[when]]\nos = \"linux\"\nbackend = [\"firecracker\", \"qemu\"]\ninclude = [\"x\"]\n\
                [when.overrides.network]\ndeny = [\"a.test\"]\n\
                [overrides.resources]\nmax_cpus = 2\n";
    let profile: ProfileFile = toml::from_str(text).unwrap();
    let again: ProfileFile = toml::from_str(&toml::to_string(&profile).unwrap()).unwrap();
    assert_eq!(again, profile);

    let group_text = "description = \"g\"\nrequired = true\n[network]\nallow = [\"a.test\"]\nblock = true\n\
                      [[secrets.bind]]\nname = \"gh\"\nhosts = [\"api.github.com\"]\n\
                      [[shares.mount]]\nhost = \"/w\"\nguest = \"/w\"\nwritable = true\n\
                      [env]\nallow = [\"MODE\"]\n[resources]\nmax_memory = \"1G\"\n";
    let group: GroupFile = toml::from_str(group_text).unwrap();
    let again: GroupFile = toml::from_str(&toml::to_string(&group).unwrap()).unwrap();
    assert_eq!(again, group);
}

#[test]
fn no_layers_is_an_empty_policy() {
    let resolved = merged(&[]);
    assert!(resolved.policy.is_empty());
    assert!(resolved.notes.is_empty());
}

/// The committed schema is the generated one. The CI feature lane runs this;
/// regenerate with
/// `cargo run -p mvm-client --features schema --bin emit_policy_schema`.
#[cfg(feature = "schema")]
#[test]
fn the_committed_schema_matches_the_policy_types() {
    let committed = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(crate::policy::authored::model::SCHEMA_PATH),
    )
    .expect("the committed schema exists");
    assert_eq!(
        committed.trim_end(),
        crate::policy::authored::model::json_schema_pretty(),
        "{} is stale; regenerate it with \
         `cargo run -p mvm-client --features schema --bin emit_policy_schema`",
        crate::policy::authored::model::SCHEMA_PATH
    );
}

/// The docs publish the schema verbatim; the page must carry the generated
/// text, not a copy someone edited.
#[cfg(feature = "schema")]
#[test]
fn the_published_schema_page_carries_the_generated_schema() {
    let page = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../public/src/content/docs/reference/policy-schema.md"),
    )
    .expect("the schema reference page exists");
    let block = page
        .split("```json\n")
        .nth(1)
        .and_then(|rest| rest.split("\n```").next())
        .expect("the page has a json block");
    assert_eq!(block, crate::policy::authored::model::json_schema_pretty());
}

/// A higher layer's deny on a host drops a lower layer's cleartext allow of
/// the same host, by name and by address.
#[test]
fn a_layer_deny_drops_the_http_spelling_of_its_destination() {
    for (allow, deny) in [
        ("http://b.test", "b.test"),
        ("http://10.0.0.5", "10.0.0.5"),
        ("http://x.corp.test", "*.corp.test"),
    ] {
        let resolved = merged(&[
            user(
                "low",
                &format!("[network]\nallow = [\"a.test\", \"{allow}\"]\n"),
            ),
            user("high", &format!("[network]\ndeny = [\"{deny}\"]\n")),
        ]);
        assert_eq!(resolved.policy.network.allow, ["a.test:443"], "{allow}");
    }
}

/// The cleartext opt-in is a widening the owner must grant: an owner grant
/// for the plain destination does not cover its `http://` spelling.
#[test]
fn an_owner_grant_without_the_opt_in_does_not_cover_cleartext() {
    let resolved = merged(&[user("a", "[network]\nallow = [\"http://b.test\"]\n")]);
    let plain = EgressGrant {
        allow: vec![HostPort::new("b.test", 80)],
    };
    assert!(resolved.requested_egress_with_owner_grant(&plain).is_err());
    let opted = EgressGrant {
        allow: vec![HostPort::new("b.test", 80).with_cleartext()],
    };
    assert_eq!(
        resolved.requested_egress_with_owner_grant(&opted).unwrap(),
        opted
    );
}

/// A bad policy-file allow entry is reported against the file's own field,
/// not as a command-line flag the author never typed.
#[test]
fn a_bad_policy_allow_entry_names_the_field_not_the_flag() {
    let err = refused(&[user("a", "[network]\nallow = [\"x.test:22\"]\n")]);
    let text = err.to_string();
    assert!(text.contains("network.allow"), "{text}");
    assert!(text.contains("SSH sessions are banned"), "{text}");
    assert!(!text.contains("--allow-host"), "{text}");
}
