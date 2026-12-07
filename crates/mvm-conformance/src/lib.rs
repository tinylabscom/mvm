//! Library surface for the dev-only cucumber-rs BDD conformance harness.
//!
//! The `bdd` feature enables Cucumber and the runner in `tests/conformance.rs`.
//! Its `World` state lives under `tests/support/`, not in an auto-discovered
//! test target. Pure step logic belongs here so ordinary workspace tests can
//! exercise it without compiling Cucumber. Not a dependency of any shipped crate.

pub mod claims;
/// Pure host-evidence primitives for the `DestructiveLabOnly` CVE-containment
/// scenario (`features/suites/s37_cve_containment/`).
pub mod containment;
pub mod doc_examples;
pub mod journey;
/// Which guest requests, host services and library calls are proven to succeed
/// and to refuse.
pub mod operation_coverage;
/// Same-page-merge confinement policy used by the warm-restore scenarios.
pub mod page_merge;
pub mod prepared_once;
pub mod prompt_fixture;
pub mod sharding;
pub mod source_commands;
/// Tells a run's registered standby apart from leaked VM state.
pub mod standby_audit;
/// Which CLI verbs the feature files prove to succeed and to fail.
pub mod verb_coverage;
/// Stops host processes a scenario left running against a home it owned.
pub mod vmm_reaper;

/// Cucumber tag for a scenario whose steps aren't implemented yet; always skipped.
pub const PENDING_TAG: &str = "wip";

/// Cucumber tag for a scenario that boots a real microVM and reaches the
/// network; opt in with `MVM_BDD_LIVE=1` (skipped in the default hermetic lane).
pub const LIVE_TAG: &str = "live";

/// Cucumber tag for the narrow real-microVM lifecycle the merge queue selects
/// with `MVM_BDD_ONLY_TAG=ci_live`. Selection stays inside
/// [`scenario_gate_for_selection`] so it cannot replace or bypass the live and
/// Firecracker capability checks.
pub const CI_LIVE_TAG: &str = "ci_live";

/// Cucumber tag for a scenario that boots a real Firecracker microVM. Being a
/// real boot it also honors the `@live` opt-in (`MVM_BDD_LIVE`), and it runs
/// only where a usable `/dev/kvm` and a `firecracker` binary are both present —
/// skipped cleanly, never failed, elsewhere, so the suite stays green on hosts
/// without KVM (GitHub-hosted ARM runners, or any dev box lacking one).
pub const FIRECRACKER_TAG: &str = "firecracker";

/// Cucumber tag for a scenario that shells out to Node — the TypeScript
/// example checkers. A host without Node is a real configuration (the KVM
/// witness box is one), and failing there would report a missing toolchain as
/// a documentation defect. Gated rather than skipped inside the step, so the
/// run's own skip tally counts it instead of the scenario passing on no work.
pub const NODE_TAG: &str = "node";

/// Cucumber tag for a scenario that installs a pre-built signed bundle.
/// Sealing a bundle means a full image build, far too slow to run inline, so
/// the operator supplies one with `MVM_BDD_BUNDLE=<path to .mvmpkg>` plus the
/// publisher key it was sealed under in `MVM_BDD_BUNDLE_PUBKEY`; the scenario
/// is skipped cleanly when either is absent. `scripts/make-bundle-fixture.sh`
/// produces both.
pub const BUNDLE_TAG: &str = "bundle";

/// Cucumber tag for portable artifacts that must be created with the exact
/// signed runtime candidate being exercised. Nightly `main` has no versioned
/// release candidate, so these scenarios run in the release workflow that
/// supplies `MVM_E2E_RUNTIME_CANDIDATE_DIR` instead.
pub const RUNTIME_CANDIDATE_TAG: &str = "runtime_candidate";

/// Cucumber tag for a scenario that boots a guest from a prebuilt *workload*
/// kernel rather than building one. The kernel is taken from
/// `MVM_BDD_WORKLOAD_KERNEL`, or from the isolated cache then the host's
/// default cache when that is unset; the scenario is skipped cleanly when
/// neither yields a verified file.
///
/// Before this tag existed the step read the variable with `.expect(...)`, so on
/// a host with KVM the scenario *failed* — "MVM_BDD_WORKLOAD_KERNEL must name
/// the live workload kernel" — instead of skipping. The variable is named in no
/// Justfile recipe, no CI lane and no document, so that failure was the only
/// outcome it ever had, and it read as a broken volume path.
pub const WORKLOAD_KERNEL_TAG: &str = "workload_kernel";
/// A scenario that captures a full-VM memory snapshot. Not every backend can:
/// Firecracker reports snapshot tier `unsupported` on hosts without the
/// required support, and the verb then refuses rather than misbehaving.
pub const SNAPSHOT_TAG: &str = "snapshot";
/// A scenario that seeds the guest-runtime cache from a prebuilt directory of
/// `mvm-`prefixed guest binaries, named by `MVM_BDD_GUEST_BIN_DIR`.
pub const GUEST_BINS_TAG: &str = "guest_bins";
/// A scenario whose workload binds an SDK host service, which admission refuses
/// unless the SDK sidecar image is mounted read-only in the guest.
pub const SDK_SIDECAR_TAG: &str = "sdk_sidecar";
/// A scenario asserting a latency *budget*, not just recording a measurement.
/// A budget is a claim about hardware as much as about code: the same build
/// meets it on NVMe and misses it on spinning disk.
pub const PERF_BUDGET_TAG: &str = "perf_budget";
/// A scenario whose guest must tunnel TLS through the egress proxy. The proxy
/// offers CONNECT and SOCKS5; a client that can do neither (BusyBox `wget`
/// ignores `ALL_PROXY` and sends the absolute-URI form the proxy refuses rather
/// than forward in cleartext) cannot satisfy it.
pub const TLS_TUNNEL_CLIENT_TAG: &str = "tls_tunnel_client";
/// A scenario that shares a live host directory into the guest over virtio-fs.
/// libkrun and the in-house HVF VMM both serve one; Firecracker has no virtio-fs
/// device at all and refuses a `DirShare` volume before boot. Declared rather
/// than probed, for the same reason as
/// [`SNAPSHOT_TAG`] — deciding it here would mean re-deriving backend
/// auto-selection, a copy that drifts silently.
///
/// A refusal-shaped scenario needs this tag as much as a success-shaped one:
/// the share is refused with the same exit code the scenario is asserting, so
/// without the gate it passes while witnessing nothing.
pub const DIR_SHARE_TAG: &str = "dir_share";

/// A scenario that asserts a **refusal** which only happens on a tier with no
/// wall-clock mechanism — so, unusually, it needs the capability to be
/// *absent*.
///
/// `ResourceControls::for_backend` gives libkrun and HVF
/// `WallClockControl::SupervisorTimer`: both have a per-VM supervisor process
/// of ours that outlives the launch and can hold a deadline. Firecracker
/// detaches its session and QEMU daemonizes, so neither leaves a process to
/// fire a timer, and `negotiate_grants` reports a gap that admission refuses.
///
/// Declared rather than probed, for the same reason as [`SNAPSHOT_TAG`] and
/// [`DIR_SHARE_TAG`]: the answer depends on which backend a launch would
/// actually select, and re-deriving that here would be a copy that drifts.
///
/// The inversion is the point, and it is why this exists at all. Tagged with a
/// normal capability gate the scenario would run on an enforcing tier and fail;
/// left untagged it did exactly that, and passed for a while anyway because the
/// exit code it asserts (1) was also what a *separate* bug produced. A gate
/// that can only require presence cannot express "this refusal has no occasion
/// to happen here".
pub const UNENFORCEABLE_WALL_CLOCK_TAG: &str = "unenforceable_wall_clock";

/// Scenarios needing a host where a warm standby can actually be claimed.
///
/// Claiming a standby forks a child and waits for it to answer a post-restore
/// identity handshake. On this tier the child never answers it and the
/// claim is rejected, so the launch falls back to a cold boot — the workload
/// still runs, the start is just not warm.
///
/// Declared rather than probed, like every other capability here: probing it
/// means attempting a claim, which is the multi-second operation whose outcome
/// is in question. Set `MVM_BDD_WARM_CLAIM=1` on a host where the handshake is
/// known to complete.
///
/// This is a gate, not a suppression, and the difference is visible: a skipped
/// scenario is counted and named in the "did NOT run" tally, so a reader sees
/// that warm claiming went unexercised rather than seeing a green suite that
/// silently omitted it.
pub const WARM_CLAIM_TAG: &str = "warm_claim";

/// Cucumber tag for a scenario at the `DestructiveLabOnly` risk ceiling: it
/// deliberately runs a real, public exploit inside a guest to witness that a
/// guest-kernel compromise does not cross the host boundary.
///
/// This is the strictest gate in the suite and the only one that guards a
/// scenario which *intends harm to its own guest*. It is not a capability the
/// host either has or lacks; it is a standing risk ceiling the operator must
/// consciously raise, with `MVM_BDD_DESTRUCTIVE_LAB=1`, on a throwaway lab
/// host. A scenario carrying it also carries `@live` and `@firecracker`, so it
/// still needs the live opt-in and a bootable Firecracker — but the extra
/// ceiling is deliberately a *separate* opt-in from `MVM_BDD_LIVE`, so that no
/// ordinary live lane (including the merge-queue `@ci_live` selection, which
/// never carries this tag) can reach it. It runs only where a human named this
/// exact variable, which is nowhere in CI.
pub const DESTRUCTIVE_LAB_ONLY_TAG: &str = "destructive_lab_only";
/// Scenarios whose premise is a *cached* workload kernel being the kernel
/// source. When an explicit `MVM_IMAGES_DIR` selects a local image checkout,
/// the kernel comes from the pair build instead and the cached-kernel path —
/// including the capability check these scenarios stage a fixture for — is
/// never reached. Inverted gate: skips when a checkout *is* selected.
pub const NO_LOCAL_IMAGES_CHECKOUT_TAG: &str = "no_local_images_checkout";

/// Features that read the documentation corpus itself: the README contract
/// and the documented-example suite. `MVM_BDD_ONLY_TAG=docs` selects exactly
/// these. The tag goes on the `Feature:` line rather than
/// on each scenario, so a scenario added to one of those files cannot fall out
/// of the selection.
pub const DOCS_TAG: &str = "docs";

/// The tags a scenario carries once Gherkin inheritance is applied: its own,
/// plus those on its enclosing `Rule:` and `Feature:`.
///
/// cucumber hands the filter each level's tags separately. Reading only the
/// scenario's would make a feature-level `@live` or `@docs` mean nothing.
pub fn inherited_tags(feature: &[String], rule: &[String], scenario: &[String]) -> Vec<String> {
    feature
        .iter()
        .chain(rule)
        .chain(scenario)
        .cloned()
        .collect()
}

/// Host capabilities a scenario may require, probed once by the harness.
///
/// Plain data so [`scenario_should_run`] is a pure decision the harness can
/// unit-test without touching the environment.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeCaps {
    /// `MVM_BDD_LIVE` is set — the operator opted into real-microVM scenarios.
    pub live_opted_in: bool,
    /// A usable `/dev/kvm` and a `firecracker` binary on `PATH` are both present,
    /// so a real Firecracker boot can run here.
    pub firecracker_bootable: bool,
    /// `MVM_BDD_BUNDLE` names a readable `.mvmpkg` *and* `MVM_BDD_BUNDLE_PUBKEY`
    /// names the publisher key it was sealed under, so a bundle scenario has
    /// something to install and a trust anchor that admits it.
    pub bundle_fixture: bool,
    /// A `node` binary is resolvable, so the TypeScript example checkers can
    /// run at all.
    pub node_available: bool,
    /// A prebuilt workload kernel is resolvable, so a scenario that boots one
    /// has something to boot.
    pub workload_kernel: bool,
    /// `MVM_BDD_GUEST_BIN_DIR` names a directory of prebuilt guest binaries, so
    /// a scenario that seeds the guest-runtime cache has something to seed from.
    pub guest_bin_dir: bool,
    /// The SDK sidecar image is present in the version-keyed cache, so a
    /// workload binding an SDK host service can be admitted.
    pub sdk_sidecar: bool,
    /// The host is declared fast enough to hold the launch budget, so a
    /// threshold assertion measures the code rather than the disk.
    pub perf_budget_host: bool,
    /// The guest image ships a client that can tunnel TLS through the proxy.
    pub tls_tunnel_client: bool,
    /// The active backend can capture a full-VM memory snapshot, so
    /// `machine checkpoint create --class vm-full` and the pause/resume
    /// round-trip can succeed rather than refusing by capability.
    pub memory_snapshot: bool,
    /// The active backend serves a live host-directory share (virtio-fs), so a
    /// scenario passing `--mount` reaches a guest instead of being refused
    /// before boot.
    pub dir_share: bool,
    /// The active backend can hold a wall-clock deadline for the workload's
    /// whole life (`WallClockControl::SupervisorTimer`), so `--timeout` is
    /// admitted rather than refused as an unenforceable grant.
    ///
    /// Read by [`UNENFORCEABLE_WALL_CLOCK_TAG`], which skips when this is
    /// *true* — the only inverted gate here, because the scenario it guards
    /// asserts a refusal that an enforcing tier has no occasion to make.
    pub wall_clock_enforced: bool,
    /// The run asked for a live warm claim (`MVM_BDD_WARM_CLAIM`).
    ///
    /// Read by [`WARM_CLAIM_TAG`]. An opt-in rather than a probe: a claim warms
    /// and then consumes a standby, which is slow, so it stays out of runs that
    /// did not request it.
    pub warm_claim: bool,
    /// The operator raised the `DestructiveLabOnly` risk ceiling
    /// (`MVM_BDD_DESTRUCTIVE_LAB`), consenting to run a real exploit inside a
    /// throwaway guest.
    ///
    /// Read by [`DESTRUCTIVE_LAB_ONLY_TAG`]. A separate opt-in from
    /// `live_opted_in` on purpose: it must be impossible for any lane that only
    /// set `MVM_BDD_LIVE` to reach a scenario that detonates an exploit.
    pub destructive_lab_opted_in: bool,
    /// An explicit `MVM_IMAGES_DIR` selects a local mvm-images checkout for
    /// the mvmctl under test, so the workload kernel resolves from the pair
    /// build and the cached-kernel path is not exercised. Read by
    /// [`NO_LOCAL_IMAGES_CHECKOUT_TAG`], which skips when this is *true* — an
    /// inverted gate, like `UNENFORCEABLE_WALL_CLOCK_TAG`.
    pub local_images_checkout: bool,
}

/// Decide whether a scenario with `tags` should run given the host `caps`.
///
/// A required capability that is absent yields a clean skip, never a failure.
/// Pure so it is unit-testable: the harness supplies real probed capabilities,
/// tests supply synthetic ones.
pub fn scenario_should_run(tags: &[String], caps: RuntimeCaps) -> bool {
    matches!(scenario_gate(tags, caps), ScenarioGate::Run)
}

/// Why a scenario runs or does not.
///
/// `scenario_should_run` collapses this to a bool, which is all the cucumber
/// filter needs — but a bool cannot be counted by reason, and a suite that
/// reports nothing about what it declined to attempt reads as full coverage
/// when it is not. The harness tallies these and says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScenarioGate {
    /// The scenario runs.
    Run,
    /// Tagged `@wip`: unfinished by declaration, not by capability.
    Pending,
    /// Tagged `@live` on a host that did not opt in (`MVM_BDD_LIVE` unset).
    /// This is the one that matters: these are the scenarios that boot a real
    /// microVM, and skipping them is why a change can break every guest boot
    /// with a green suite.
    NeedsLiveOptIn,
    /// Opted into live, but this host cannot boot Firecracker — no `/dev/kvm`
    /// this process can open, or no `firecracker` on `PATH`.
    NeedsFirecracker,
    /// No `.mvmpkg` for a bundle-boot scenario to install.
    NeedsBundleFixture,
    /// No signed CLI runtime candidate was supplied for portable creation.
    NeedsRuntimeCandidate,
    /// No prebuilt workload kernel could be resolved.
    NeedsWorkloadKernel,
    /// The backend cannot capture a full-VM memory snapshot on this host.
    NeedsMemorySnapshot,
    /// The active backend serves no virtio-fs directory share.
    NeedsDirShare,
    /// No prebuilt guest-binary directory was named.
    NeedsGuestBinDir,
    /// The SDK sidecar image is not in the cache.
    NeedsSdkSidecar,
    /// The host is not declared fast enough to assert a latency budget.
    NeedsPerfBudgetHost,
    /// The guest image has no client that can tunnel TLS through the proxy.
    NeedsTlsTunnelClient,
    /// No `node` on `PATH`, so the TypeScript example checkers cannot run.
    NeedsNode,
    /// The active backend *can* enforce a wall-clock bound, so the refusal
    /// this scenario asserts never fires here.
    NeedsUnenforceableWallClock,
    /// Tagged [`WARM_CLAIM_TAG`] on a host whose standby claim does not
    /// complete its handshake.
    NeedsWarmClaim,
    /// Tagged [`DESTRUCTIVE_LAB_ONLY_TAG`] on a host that did not raise the
    /// risk ceiling (`MVM_BDD_DESTRUCTIVE_LAB` unset). This guards the only
    /// scenario that runs a real exploit against its own guest, so the opt-in
    /// is separate from `@live` and absent everywhere in CI.
    NeedsDestructiveLabOptIn,
    /// Tagged [`NO_LOCAL_IMAGES_CHECKOUT_TAG`] on a host where a local image
    /// checkout is selected: the workload kernel resolves from the pair, so
    /// the cached-kernel premise the scenario stages cannot be reached.
    NeedsNoLocalImagesCheckout,
    /// The lane selected one tag with `MVM_BDD_ONLY_TAG`, and this scenario
    /// does not carry it.
    OutsideSelectedTag,
}

impl ScenarioGate {
    /// A stable kebab-case name, so a lane can name the skips it tolerates in
    /// its own configuration and a reviewer can read the policy without
    /// consulting this enum's variant spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Pending => "pending",
            Self::NeedsLiveOptIn => "needs-live-opt-in",
            Self::NeedsFirecracker => "needs-firecracker",
            Self::NeedsBundleFixture => "needs-bundle-fixture",
            Self::NeedsRuntimeCandidate => "needs-runtime-candidate",
            Self::NeedsWorkloadKernel => "needs-workload-kernel",
            Self::NeedsMemorySnapshot => "needs-memory-snapshot",
            Self::NeedsDirShare => "needs-dir-share",
            Self::NeedsGuestBinDir => "needs-guest-bin-dir",
            Self::NeedsSdkSidecar => "needs-sdk-sidecar",
            Self::NeedsPerfBudgetHost => "needs-perf-budget-host",
            Self::NeedsTlsTunnelClient => "needs-tls-tunnel-client",
            Self::NeedsNode => "needs-node",
            Self::NeedsUnenforceableWallClock => "needs-unenforceable-wall-clock",
            Self::NeedsWarmClaim => "needs-warm-claim",
            Self::NeedsDestructiveLabOptIn => "needs-destructive-lab-opt-in",
            Self::NeedsNoLocalImagesCheckout => "needs-no-local-images-checkout",
            Self::OutsideSelectedTag => "outside-selected-tag",
        }
    }
}

/// The reason behind [`scenario_should_run`]. Same order of checks, so the two
/// cannot disagree about whether a scenario runs.
pub fn scenario_gate(tags: &[String], caps: RuntimeCaps) -> ScenarioGate {
    let tagged = |name: &str| tags.iter().any(|t| t == name);
    if tagged(PENDING_TAG) {
        return ScenarioGate::Pending;
    }
    if tagged(LIVE_TAG) && !caps.live_opted_in {
        return ScenarioGate::NeedsLiveOptIn;
    }
    // A firecracker scenario is a real boot, so it also requires the `@live`
    // opt-in and is additionally skipped where KVM or the binary is absent.
    if tagged(FIRECRACKER_TAG) && !caps.live_opted_in {
        return ScenarioGate::NeedsLiveOptIn;
    }
    if tagged(FIRECRACKER_TAG) && !caps.firecracker_bootable {
        return ScenarioGate::NeedsFirecracker;
    }
    // The strictest ceiling: a scenario that detonates a real exploit inside a
    // guest. Checked after the live/firecracker arms so a host missing those
    // gets the more basic reason first, but with its own opt-in so no ordinary
    // live lane can reach it.
    if tagged(DESTRUCTIVE_LAB_ONLY_TAG) && !caps.destructive_lab_opted_in {
        return ScenarioGate::NeedsDestructiveLabOptIn;
    }
    // Inverted, like the wall-clock gate: the scenario asserts a
    // cached-kernel path that a selected checkout replaces with the pair
    // build, so it runs only where no checkout is selected.
    if tagged(NO_LOCAL_IMAGES_CHECKOUT_TAG) && caps.local_images_checkout {
        return ScenarioGate::NeedsNoLocalImagesCheckout;
    }
    if tagged(BUNDLE_TAG) && !caps.bundle_fixture {
        return ScenarioGate::NeedsBundleFixture;
    }
    if tagged(NODE_TAG) && !caps.node_available {
        return ScenarioGate::NeedsNode;
    }
    if tagged(WORKLOAD_KERNEL_TAG) && !caps.workload_kernel {
        return ScenarioGate::NeedsWorkloadKernel;
    }
    if tagged(SNAPSHOT_TAG) && !caps.memory_snapshot {
        return ScenarioGate::NeedsMemorySnapshot;
    }
    if tagged(DIR_SHARE_TAG) && !caps.dir_share {
        return ScenarioGate::NeedsDirShare;
    }
    // Inverted, and the only one: this scenario asserts a refusal that an
    // enforcing tier never makes. Reading it as `&& !caps` like every arm above
    // would run it exactly where its premise is false.
    if tagged(UNENFORCEABLE_WALL_CLOCK_TAG) && caps.wall_clock_enforced {
        return ScenarioGate::NeedsUnenforceableWallClock;
    }
    if tagged(WARM_CLAIM_TAG) && !caps.warm_claim {
        return ScenarioGate::NeedsWarmClaim;
    }
    if tagged(GUEST_BINS_TAG) && !caps.guest_bin_dir {
        return ScenarioGate::NeedsGuestBinDir;
    }
    if tagged(SDK_SIDECAR_TAG) && !caps.sdk_sidecar {
        return ScenarioGate::NeedsSdkSidecar;
    }
    if tagged(PERF_BUDGET_TAG) && !caps.perf_budget_host {
        return ScenarioGate::NeedsPerfBudgetHost;
    }
    if tagged(TLS_TUNNEL_CLIENT_TAG) && !caps.tls_tunnel_client {
        return ScenarioGate::NeedsTlsTunnelClient;
    }
    ScenarioGate::Run
}

/// Narrow a run to the scenarios carrying `only_tag` without replacing the
/// capability checks.
///
/// Cucumber's raw command-line filter replaces its programmatic predicate.
/// The runner composes CLI selection with this gate instead, so name/tag
/// filtering cannot bypass a missing live opt-in or KVM capability.
/// `MVM_BDD_ONLY_TAG` is narrowed here without replacing those checks.
pub fn scenario_gate_for_selection(
    tags: &[String],
    caps: RuntimeCaps,
    only_tag: Option<&str>,
) -> ScenarioGate {
    if let Some(only) = only_tag
        && !tags.iter().any(|tag| tag == only)
    {
        return ScenarioGate::OutsideSelectedTag;
    }
    scenario_gate(tags, caps)
}

/// Apply the exact signed runtime-candidate gate after ordinary live
/// capabilities and tag selection.
///
/// Portable creation cannot use an unsigned source build as a substitute for
/// the signed runtime quartet. A nightly on unreleased `main` therefore names
/// this skip, while the release e2e workflow supplies the signed candidate and
/// runs the same scenarios.
pub fn gate_selected_scenario_with_runtime_candidate(
    tags: &[String],
    caps: RuntimeCaps,
    only_tag: Option<&str>,
    runtime_candidate_available: bool,
) -> ScenarioGate {
    let gate = scenario_gate_for_selection(tags, caps, only_tag);
    if !matches!(gate, ScenarioGate::Run) {
        return gate;
    }
    if tags.iter().any(|tag| tag == RUNTIME_CANDIDATE_TAG) && !runtime_candidate_available {
        return ScenarioGate::NeedsRuntimeCandidate;
    }
    ScenarioGate::Run
}

impl ScenarioGate {
    /// What to tell the operator, in the summary line.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Run => None,
            Self::Pending => Some("@wip"),
            Self::NeedsLiveOptIn => Some("need MVM_BDD_LIVE (these boot a real microVM)"),
            Self::NeedsFirecracker => Some("need /dev/kvm + firecracker on PATH"),
            Self::NeedsBundleFixture => Some(
                "need MVM_BDD_BUNDLE to name a readable .mvmpkg and \
                 MVM_BDD_BUNDLE_PUBKEY its publisher key",
            ),
            Self::NeedsRuntimeCandidate => Some(
                "need MVM_E2E_RUNTIME_CANDIDATE_DIR with the exact signed CLI runtime \
                 candidate; unreleased main builds cannot substitute for its signed assets",
            ),
            Self::NeedsNode => Some("need node on PATH (TypeScript example checkers)"),
            Self::NeedsWorkloadKernel => Some(
                "need a prebuilt workload kernel (MVM_BDD_WORKLOAD_KERNEL, or one \
                 in the host builder-VM cache)",
            ),
            Self::NeedsDirShare => Some(
                "need MVM_BDD_DIR_SHARE=1 on a host whose active backend serves \
                 virtio-fs directory shares (libkrun and HVF do; Firecracker has \
                 no virtio-fs device and refuses --mount before boot)",
            ),
            Self::NeedsUnenforceableWallClock => Some(
                "need a backend with no wall-clock mechanism, so the refusal this \
                 asserts can happen (Firecracker and QEMU leave no process to hold \
                 a deadline; libkrun and HVF do, and admit the grant instead)",
            ),
            Self::NeedsNoLocalImagesCheckout => Some(
                "need no selected mvm-images checkout: a local checkout routes the \
                 workload kernel through the pair build, so the cached-kernel path \
                 this scenario stages cannot be reached (unset MVM_IMAGES_DIR)",
            ),
            Self::NeedsWarmClaim => Some(
                "need MVM_BDD_WARM_CLAIM=1 on a host where a forked child answers \
                 the post-restore identity handshake; where it does not (#3039) the \
                 claim is rejected and the launch cold-boots instead, so warm \
                 claiming goes unexercised here",
            ),
            Self::NeedsDestructiveLabOptIn => Some(
                "need MVM_BDD_DESTRUCTIVE_LAB=1 on a throwaway lab host: this \
                 scenario detonates a real exploit inside a guest and is gated by \
                 a risk ceiling separate from MVM_BDD_LIVE, so no ordinary live \
                 lane can reach it",
            ),
            Self::NeedsMemorySnapshot => Some(
                "need MVM_BDD_SNAPSHOT=1 on a host whose active backend reports \
                 snapshot tier `save-restore` (see `mvmctl doctor`)",
            ),
            Self::NeedsGuestBinDir => Some(
                "need MVM_BDD_GUEST_BIN_DIR to name a directory of prebuilt \
                 guest binaries (mvm-guest-agent, mvm-guest-netinit, \
                 mvm-egress-client, mvm-oci-entrypoint)",
            ),
            Self::NeedsSdkSidecar => Some(
                "need the SDK sidecar image in the mvm cache (prepare it with \
                 `mvmctl bootstrap`)",
            ),
            Self::NeedsPerfBudgetHost => Some(
                "need MVM_BDD_PERF_BUDGET=1 on a host that can hold the launch \
                 budget (a latency threshold on rotational storage measures the \
                 disk, not the code)",
            ),
            Self::NeedsTlsTunnelClient => Some(
                "need MVM_BDD_TLS_CLIENT=1: the guest image must ship a client \
                 that tunnels TLS via CONNECT or SOCKS5 (BusyBox wget ignores \
                 ALL_PROXY and sends the absolute-URI form the proxy refuses)",
            ),
            Self::OutsideSelectedTag => Some("outside the tag selected by MVM_BDD_ONLY_TAG"),
        }
    }
}

/// Whether a version-keyed SDK sidecar cache under `sidecar_root` holds a
/// built image.
///
/// Walks version, arch and libc directories rather than hardcoding any of
/// them, so neither a version bump nor a new libc variant can quietly turn
/// this into "never available".
///
/// The libc level matters as much as the other two. The cache grew that
/// segment when the two variants stopped being interchangeable, and a probe
/// that stops at the arch directory reports "absent" on a correctly populated
/// cache — which skips every `@sdk_sidecar` scenario. A skipped scenario is
/// reported as a pass, so the gate would go green having proved nothing.
///
/// The root is an argument rather than resolved here, because the directory
/// that decides the gate is the one the *scenarios* run against. A probe that
/// resolves its own `MVM_HOME` reports on a home the subject never reads, and
/// where that home happens to hold an image, the gate admits a scenario that
/// then fails in the isolated home where it is absent.
///
/// Note what counts as present: the image file, not the version directory.
/// Those two answers diverge exactly when a cache was created and never
/// populated, which is the state that makes the distinction matter.
pub fn sidecar_image_cached_in(sidecar_root: &std::path::Path, image_file: &str) -> bool {
    let Ok(versions) = std::fs::read_dir(sidecar_root) else {
        return false;
    };
    versions
        .filter_map(Result::ok)
        .any(|version| holds_image_below(&version.path(), image_file))
}

/// Whether any `<arch>/<libc>/` directory below `version_dir` holds the image.
fn holds_image_below(version_dir: &std::path::Path, image_file: &str) -> bool {
    let Ok(arches) = std::fs::read_dir(version_dir) else {
        return false;
    };
    arches.filter_map(Result::ok).any(|arch| {
        std::fs::read_dir(arch.path()).is_ok_and(|libcs| {
            libcs
                .filter_map(Result::ok)
                .any(|libc| libc.path().join(image_file).is_file())
        })
    })
}

#[cfg(test)]
mod sidecar_cache {
    use super::sidecar_image_cached_in;

    const IMAGE: &str = "sdk.ext4";

    #[test]
    fn a_missing_cache_root_is_not_cached() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!sidecar_image_cached_in(&dir.path().join("absent"), IMAGE));
    }

    #[test]
    fn a_version_directory_without_the_image_is_not_cached() {
        // The shape that made the gate lie: the cache exists and is keyed
        // correctly, but nothing ever wrote the image into it.
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("0.18.0").join("x86_64")).expect("create arch dir");
        assert!(!sidecar_image_cached_in(dir.path(), IMAGE));
    }

    #[test]
    fn an_image_under_any_version_arch_and_libc_is_cached() {
        let dir = tempfile::tempdir().expect("tempdir");
        let libc = dir.path().join("9.9.9").join("aarch64").join("musl");
        std::fs::create_dir_all(&libc).expect("create libc dir");
        std::fs::write(libc.join(IMAGE), b"image").expect("write image");
        assert!(sidecar_image_cached_in(dir.path(), IMAGE));
    }

    /// The layout this probe reads is the one the resolver writes, and the
    /// resolver stopped writing here when the cache gained its libc segment.
    /// An image left at the old depth is a leftover, not a usable entry: the
    /// launch path would refuse it, so reporting it as cached hands the gate a
    /// scenario that cannot pass.
    #[test]
    fn an_image_at_the_old_unkeyed_depth_is_not_cached() {
        let dir = tempfile::tempdir().expect("tempdir");
        let arch = dir.path().join("9.9.9").join("aarch64");
        std::fs::create_dir_all(&arch).expect("create arch dir");
        std::fs::write(arch.join(IMAGE), b"image").expect("write image");
        assert!(!sidecar_image_cached_in(dir.path(), IMAGE));
    }
}

/// Which mvm home a live step runs against.
///
/// A home the scenario declared for itself wins over the artifact-warm
/// `MVM_E2E_HOME`. The two phrasings must agree: a scenario that creates a
/// machine through one step and starts it through another is talking about one
/// directory, and while they disagreed it failed with `machine "..." does not
/// exist` — an error naming the machine and never the home it was looked for
/// in, which is why it read as a product defect.
///
/// The warm home still applies to every scenario that declared none, which is
/// what keeps a live run from re-cross-compiling the guest binaries once per
/// scenario.
pub fn live_home_precedence<'a>(
    scenario_home: Option<&'a std::path::Path>,
    warm_home: Option<&'a std::path::Path>,
) -> Option<&'a std::path::Path> {
    scenario_home.or(warm_home)
}

/// The `mvmctl` every CLI scenario drives.
///
/// An explicit `CARGO_BIN_EXE_mvmctl` wins — the `just` recipes set it — and a
/// relative one is read from the workspace root, the directory the recipes
/// name it from. Otherwise the binary is found beside the test binary.
pub fn mvmctl_path() -> std::io::Result<std::path::PathBuf> {
    Ok(resolve_mvmctl_path(
        std::env::var_os("CARGO_BIN_EXE_mvmctl").map(std::path::PathBuf::from),
        &std::env::current_exe()?,
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
    ))
}

/// Prepare the same CLI and sibling-helper search path used by live steps.
pub fn command_for_binary(bin_path: &std::path::Path) -> std::process::Command {
    let mut cmd = mvm_core::env_hygiene::helper_command(bin_path);
    if let Some(bin_dir) = bin_path.parent() {
        let mut path = bin_dir.as_os_str().to_os_string();
        path.push(":");
        if let Some(existing) = std::env::var_os("PATH") {
            path.push(existing);
        }
        cmd.env("PATH", path);
    }
    cmd.env("MVM_COLD_BUILD", "auto");
    cmd
}

/// Resolve an explicit CLI override or the CLI beside the test executable.
pub fn resolve_mvmctl_path(
    explicit: Option<std::path::PathBuf>,
    test_binary: &std::path::Path,
    workspace_root: &std::path::Path,
) -> std::path::PathBuf {
    match explicit {
        Some(binary) if binary.is_absolute() => binary,
        Some(binary) => workspace_root.join(binary),
        None => mvmctl_beside_test_binary(test_binary),
    }
}

/// Where `mvmctl` sits relative to the running test binary.
///
/// `mvmctl` is another package's binary, so cargo never exports
/// `CARGO_BIN_EXE_mvmctl` to this crate's tests; the runner has to infer the
/// profile directory from its own path. Cargo has put test binaries in two
/// places: `target/<profile>/deps/`, and — on the pinned nightly —
/// `target/<profile>/build/<pkg>/<hash>/out/`. Popping one directory and
/// expecting `deps` handled only the first, so a plain `cargo test` looked for
/// `mvmctl` inside the `out/` directory and refused to run with "no mvmctl
/// binary", even though one was built right beside `deps/`.
///
/// The nearest `deps` or `build` ancestor names the profile directory. A test
/// binary under neither falls back to its own directory.
pub fn mvmctl_beside_test_binary(test_binary: &std::path::Path) -> std::path::PathBuf {
    let dir = test_binary.parent().unwrap_or(test_binary);
    let profile_dir = dir
        .ancestors()
        .find(|ancestor| {
            ancestor
                .file_name()
                .is_some_and(|name| name == "deps" || name == "build")
        })
        .and_then(std::path::Path::parent)
        .unwrap_or(dir);
    profile_dir.join("mvmctl")
}

#[cfg(test)]
mod mvmctl_location {
    use super::{mvmctl_beside_test_binary, resolve_mvmctl_path};
    use std::path::{Path, PathBuf};

    const TEST_BINARY: &str = "/w/target/debug/build/mvm-conformance/f633cde2/out/conformance";

    #[test]
    fn an_explicit_absolute_binary_is_used_as_given() {
        assert_eq!(
            resolve_mvmctl_path(
                Some(PathBuf::from("/tmp/mvmctl")),
                Path::new(TEST_BINARY),
                Path::new("/workspace")
            ),
            Path::new("/tmp/mvmctl")
        );
    }

    #[test]
    fn an_explicit_relative_binary_is_read_from_the_workspace_root() {
        assert_eq!(
            resolve_mvmctl_path(
                Some(PathBuf::from("target/debug/mvmctl")),
                Path::new(TEST_BINARY),
                Path::new("/workspace")
            ),
            Path::new("/workspace/target/debug/mvmctl")
        );
    }

    #[test]
    fn without_an_explicit_binary_the_one_beside_the_test_binary_is_used() {
        assert_eq!(
            resolve_mvmctl_path(None, Path::new(TEST_BINARY), Path::new("/workspace")),
            Path::new("/w/target/debug/mvmctl")
        );
    }

    #[test]
    fn a_test_binary_in_deps_finds_mvmctl_in_the_profile_dir() {
        assert_eq!(
            mvmctl_beside_test_binary(Path::new("/w/target/debug/deps/conformance-abc")),
            Path::new("/w/target/debug/mvmctl")
        );
    }

    #[test]
    fn a_test_binary_in_a_build_script_out_dir_finds_mvmctl_in_the_profile_dir() {
        assert_eq!(
            mvmctl_beside_test_binary(Path::new(
                "/w/target/debug/build/mvm-conformance/f633cde2/out/conformance-f633cde2"
            )),
            Path::new("/w/target/debug/mvmctl")
        );
    }

    #[test]
    fn the_nearest_marker_wins_over_a_build_directory_higher_up() {
        assert_eq!(
            mvmctl_beside_test_binary(Path::new("/src/build/w/target/release/deps/conformance")),
            Path::new("/src/build/w/target/release/mvmctl")
        );
    }

    #[test]
    fn a_test_binary_under_neither_marker_looks_beside_itself() {
        assert_eq!(
            mvmctl_beside_test_binary(Path::new("/opt/bin/conformance")),
            Path::new("/opt/bin/mvmctl")
        );
    }
}

#[cfg(test)]
mod live_home {
    use super::live_home_precedence;
    use std::path::Path;

    #[test]
    fn a_scenario_declared_home_wins_over_the_warm_one() {
        // The case that broke: create ran against the scenario home, start
        // against the warm one, and the machine was "missing".
        assert_eq!(
            live_home_precedence(Some(Path::new("/scenario")), Some(Path::new("/warm"))),
            Some(Path::new("/scenario"))
        );
    }

    #[test]
    fn the_warm_home_is_used_when_the_scenario_declared_none() {
        assert_eq!(
            live_home_precedence(None, Some(Path::new("/warm"))),
            Some(Path::new("/warm"))
        );
    }

    #[test]
    fn neither_home_yields_none_so_the_caller_must_create_one() {
        assert_eq!(live_home_precedence(None, None), None);
    }
}

/// The tier manifest, read only for the fields the ratchet needs.
#[derive(serde::Deserialize)]
struct TierManifest {
    command: Vec<TierEntry>,
}

#[derive(serde::Deserialize)]
struct TierEntry {
    tier: String,
}

/// How many documented command paths sit at the weakest tier.
///
/// `parse` proves only that clap accepts the invocation. It cannot see a verb
/// that parses and then refuses at runtime, which is the shape `machine
/// forward` had already decayed into while the docs still told a reader to run
/// it. Every entry there carries a written reason, so the tier is honest about
/// itself; what it is not is stable. Documentation lands continuously, and an
/// example whose tier nobody chose lands on the rung that asks least — the
/// count went 61 -> 65 during a single week of unrelated work.
///
/// Counted from the parsed manifest rather than by matching text, because the
/// obvious `tier = "parse"` grep also matches any reason string that quotes the
/// tier it is explaining, and a ratchet that miscounts upward blocks the merge
/// that was lowering it.
pub fn parse_tier_count(manifest: &str) -> Result<usize, toml::de::Error> {
    Ok(toml::from_str::<TierManifest>(manifest)?
        .command
        .iter()
        .filter(|entry| entry.tier == "parse")
        .count())
}

#[cfg(test)]
mod parse_tier_ratchet {
    use super::parse_tier_count;

    #[test]
    fn counts_only_entries_at_the_parse_tier() {
        let manifest = r#"
[[command]]
path = "a"
tier = "parse"
reason = "r"

[[command]]
path = "b"
tier = "exec"

[[command]]
path = "c"
tier = "parse"
reason = "r"
"#;
        assert_eq!(parse_tier_count(manifest).expect("parses"), 2);
    }

    #[test]
    fn a_reason_that_quotes_the_tier_does_not_inflate_the_count() {
        // The exact hazard a text match would hit: this entry is `exec`, and
        // its prose explains what `tier = "parse"` would have meant.
        let manifest = r#"
[[command]]
path = "a"
tier = "exec"
reason = "promoted from tier = \"parse\" once a fixture staged its input"
"#;
        assert_eq!(parse_tier_count(manifest).expect("parses"), 0);
    }

    #[test]
    fn a_malformed_manifest_is_an_error_not_a_zero() {
        // Zero would read as "nothing left at the weakest tier" — the best
        // possible result — from a file that failed to parse.
        assert!(
            parse_tier_count(
                "[[command]]
tier ="
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    const NONE: RuntimeCaps = RuntimeCaps {
        live_opted_in: false,
        firecracker_bootable: false,
        bundle_fixture: false,
        node_available: false,
        guest_bin_dir: false,
        sdk_sidecar: false,
        perf_budget_host: false,
        tls_tunnel_client: false,
        memory_snapshot: false,
        dir_share: false,
        workload_kernel: false,
        wall_clock_enforced: false,
        warm_claim: false,
        destructive_lab_opted_in: false,
        local_images_checkout: false,
    };
    const ALL: RuntimeCaps = RuntimeCaps {
        live_opted_in: true,
        firecracker_bootable: true,
        bundle_fixture: true,
        node_available: false,
        guest_bin_dir: true,
        sdk_sidecar: true,
        perf_budget_host: true,
        tls_tunnel_client: true,
        memory_snapshot: true,
        dir_share: true,
        workload_kernel: true,
        wall_clock_enforced: true,
        warm_claim: true,
        destructive_lab_opted_in: true,
        local_images_checkout: false,
    };

    /// The `DestructiveLabOnly` ceiling skips unless the operator raised it,
    /// even on a fully live, Firecracker-bootable host.
    #[test]
    fn destructive_lab_scenario_needs_its_own_opt_in() {
        assert_eq!(
            scenario_gate(
                &tags(&["live", "firecracker", "destructive_lab_only"]),
                RuntimeCaps {
                    destructive_lab_opted_in: false,
                    ..ALL
                },
            ),
            ScenarioGate::NeedsDestructiveLabOptIn,
            "a live, Firecracker-bootable host that did not raise the risk \
             ceiling must still skip"
        );
        assert!(
            scenario_should_run(&tags(&["live", "firecracker", "destructive_lab_only"]), ALL),
            "a host that raised the ceiling and can boot Firecracker runs it"
        );
    }

    /// Missing `@live` reports the more basic reason before the destructive
    /// opt-in, so an operator on a laptop is told to opt into live first.
    #[test]
    fn destructive_lab_reports_live_opt_in_first_when_both_absent() {
        assert_eq!(
            scenario_gate(
                &tags(&["live", "firecracker", "destructive_lab_only"]),
                RuntimeCaps {
                    live_opted_in: false,
                    destructive_lab_opted_in: false,
                    ..ALL
                },
            ),
            ScenarioGate::NeedsLiveOptIn,
        );
    }

    /// The `@ci_live` merge-queue selection never carries the destructive tag,
    /// so it can never select a detonation scenario even with the ceiling
    /// somehow raised.
    #[test]
    fn ci_live_selection_never_reaches_a_destructive_scenario() {
        assert_eq!(
            scenario_gate_for_selection(
                &tags(&["live", "firecracker", "destructive_lab_only"]),
                ALL,
                Some("ci_live"),
            ),
            ScenarioGate::OutsideSelectedTag,
        );
    }

    /// The gate is opt-in, so an untagged scenario is unaffected by the ceiling.
    #[test]
    fn an_untagged_scenario_ignores_the_destructive_lab_ceiling() {
        assert!(scenario_should_run(
            &tags(&["live"]),
            RuntimeCaps {
                destructive_lab_opted_in: false,
                ..ALL
            },
        ));
    }

    /// The warm-claim gate skips where the claim cannot complete, and runs
    /// where it can.
    ///
    /// Both directions matter. A gate that only ever skips is indistinguishable
    /// from deleting the scenario, and the reason this one exists is that the
    /// claim is expected to work again — the handshake failure is a defect, not
    /// a property of the tier.
    #[test]
    fn warm_claim_scenario_skips_only_where_the_claim_cannot_complete() {
        assert_eq!(
            scenario_gate(
                &tags(&["live", "warm_claim"]),
                RuntimeCaps {
                    warm_claim: false,
                    ..ALL
                },
            ),
            ScenarioGate::NeedsWarmClaim,
            "a host whose forked child never answers the handshake must skip"
        );
        assert!(
            scenario_should_run(&tags(&["live", "warm_claim"]), ALL),
            "a host that can claim a standby must actually run the scenario"
        );
    }

    /// The gate is opt-in, so an untagged scenario is unaffected by it.
    #[test]
    fn an_untagged_scenario_ignores_the_warm_claim_capability() {
        assert!(scenario_should_run(
            &tags(&["live"]),
            RuntimeCaps {
                warm_claim: false,
                ..ALL
            },
        ));
    }

    #[test]
    fn dir_share_scenario_skips_where_the_backend_serves_no_share() {
        let gate = scenario_gate(
            &tags(&["live", "dir_share"]),
            RuntimeCaps {
                dir_share: false,
                ..ALL
            },
        );
        assert_eq!(gate, ScenarioGate::NeedsDirShare);
        assert_eq!(gate.as_str(), "needs-dir-share");
        assert!(gate.reason().is_some(), "a skip must name what is missing");
        assert!(scenario_should_run(&tags(&["live", "dir_share"]), ALL));
    }

    /// The one inverted gate: it skips where the capability is *present*.
    ///
    /// Written as `&& !caps` like every other arm, this scenario would run on a
    /// tier that enforces wall clock and assert a refusal that never comes.
    /// That is not hypothetical — it is what happened on HVF, and it read as
    /// passing for a while because the exit code it asserts (1) was also what a
    /// separate baked-entrypoint bug produced.
    #[test]
    fn the_wall_clock_refusal_skips_where_the_backend_can_enforce_it() {
        let tagged = tags(&["live", "unenforceable_wall_clock"]);

        // Enforcing tier (libkrun, HVF): no refusal to witness, so skip.
        let gate = scenario_gate(&tagged, ALL);
        assert_eq!(gate, ScenarioGate::NeedsUnenforceableWallClock);
        assert_eq!(gate.as_str(), "needs-unenforceable-wall-clock");
        assert!(gate.reason().is_some(), "a skip must name what is missing");

        // Non-enforcing tier (Firecracker, QEMU): the refusal is real, so run.
        assert!(scenario_should_run(
            &tagged,
            RuntimeCaps {
                wall_clock_enforced: false,
                warm_claim: false,
                ..ALL
            }
        ));
    }

    /// The inversion must not leak: an untagged scenario is unaffected by the
    /// capability either way.
    #[test]
    fn the_wall_clock_capability_only_gates_scenarios_that_ask_for_it() {
        for enforced in [true, false] {
            assert!(scenario_should_run(
                &tags(&["live"]),
                RuntimeCaps {
                    wall_clock_enforced: enforced,
                    warm_claim: false,
                    ..ALL
                }
            ));
        }
    }

    /// Inverted like the wall-clock gate: a selected local image checkout
    /// routes the workload kernel through the pair build, so a scenario whose
    /// premise is the *cached* kernel skips — and an untagged scenario is
    /// unaffected either way.
    #[test]
    fn no_local_images_checkout_skips_only_when_a_checkout_is_selected() {
        assert_eq!(
            scenario_gate(
                &tags(&["no_local_images_checkout"]),
                RuntimeCaps {
                    local_images_checkout: true,
                    ..ALL
                },
            ),
            ScenarioGate::NeedsNoLocalImagesCheckout,
            "a selected checkout replaces the cached-kernel path the scenario stages"
        );
        assert!(scenario_should_run(
            &tags(&["no_local_images_checkout"]),
            ALL
        ));
        for selected in [true, false] {
            assert!(scenario_should_run(
                &tags(&["live"]),
                RuntimeCaps {
                    local_images_checkout: selected,
                    ..ALL
                }
            ));
        }
        assert_eq!(
            ScenarioGate::NeedsNoLocalImagesCheckout.as_str(),
            "needs-no-local-images-checkout"
        );
    }

    #[test]
    fn bundle_scenario_skips_without_a_fixture() {
        // Everything else in place, but no `.mvmpkg` to install.
        assert!(!scenario_should_run(
            &tags(&["live", "firecracker", "bundle"]),
            RuntimeCaps {
                bundle_fixture: false,
                ..ALL
            },
        ));
        assert!(scenario_should_run(
            &tags(&["live", "firecracker", "bundle"]),
            ALL
        ));
    }

    /// The gate this exists for: without a resolvable kernel the scenario must
    /// skip, not fail. It failed before — the step read the env var with
    /// `.expect(...)`, so on a KVM host the only outcome it ever had was a
    /// panic that read as a broken volume path.
    #[test]
    fn workload_kernel_scenario_skips_without_a_kernel() {
        assert!(!scenario_should_run(
            &tags(&["live", "firecracker", "workload_kernel"]),
            RuntimeCaps {
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: false,
                ..ALL
            },
        ));
        assert!(scenario_should_run(
            &tags(&["live", "firecracker", "workload_kernel"]),
            ALL
        ));
    }

    #[test]
    fn snapshot_scenario_skips_where_the_backend_cannot_snapshot() {
        // Firecracker reports snapshot tier `unsupported`, so the pause/resume
        // and checkpoint verbs refuse by capability rather than misbehaving.
        // Skipping names that; failing would read as a broken verb.
        assert!(!scenario_should_run(
            &tags(&["live", "snapshot"]),
            RuntimeCaps {
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                ..ALL
            },
        ));
        assert!(scenario_should_run(&tags(&["live", "snapshot"]), ALL));
    }

    #[test]
    fn snapshot_gate_reports_its_own_reason() {
        let gate = scenario_gate(
            &tags(&["live", "snapshot"]),
            RuntimeCaps {
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                ..ALL
            },
        );
        assert_eq!(gate, ScenarioGate::NeedsMemorySnapshot);
        assert!(
            gate.reason()
                .is_some_and(|r| r.contains("MVM_BDD_SNAPSHOT")),
            "the skip reason must name the variable that turns it on"
        );
    }

    #[test]
    fn guest_bins_scenario_skips_without_a_prebuilt_directory() {
        // The variable is named in no recipe, lane or document, so these
        // scenarios panicked on it the moment the live opt-in turned them on.
        // A skip names what is missing; a panic reads as a broken verb.
        assert!(!scenario_should_run(
            &tags(&["live", "firecracker", "guest_bins"]),
            RuntimeCaps {
                guest_bin_dir: false,
                ..ALL
            },
        ));
        assert!(scenario_should_run(
            &tags(&["live", "firecracker", "guest_bins"]),
            ALL
        ));
    }

    #[test]
    fn sdk_sidecar_scenario_skips_without_the_cached_image() {
        // Admission refuses a workload binding an SDK host service when the
        // sidecar is absent, so the scenario cannot pass on a host where the
        // image was never built.
        assert!(!scenario_should_run(
            &tags(&["live", "sdk_sidecar"]),
            RuntimeCaps {
                sdk_sidecar: false,
                ..ALL
            },
        ));
        assert!(scenario_should_run(&tags(&["live", "sdk_sidecar"]), ALL));
    }

    #[test]
    fn perf_budget_scenario_skips_on_an_undeclared_host() {
        // A latency threshold on slow storage measures the disk. The
        // measurement scenarios stay ungated; only the budget claim is.
        assert!(!scenario_should_run(
            &tags(&["live", "perf_budget"]),
            RuntimeCaps {
                perf_budget_host: false,
                ..ALL
            },
        ));
        assert!(scenario_should_run(&tags(&["live", "perf_budget"]), ALL));
    }

    #[test]
    fn tls_tunnel_scenario_skips_without_a_capable_guest_client() {
        // The proxy offers CONNECT and SOCKS5 and refuses the absolute-URI
        // form rather than forward it in cleartext. A guest client that can do
        // neither cannot satisfy the scenario, and that is the image's limit,
        // not the proxy's.
        assert!(!scenario_should_run(
            &tags(&["live", "tls_tunnel_client"]),
            RuntimeCaps {
                tls_tunnel_client: false,
                ..ALL
            },
        ));
        assert!(scenario_should_run(
            &tags(&["live", "tls_tunnel_client"]),
            ALL
        ));
    }

    #[test]
    fn untagged_scenario_always_runs() {
        assert!(scenario_should_run(&tags(&[]), NONE));
    }

    #[test]
    fn pending_scenario_never_runs_even_with_all_caps() {
        assert!(!scenario_should_run(&tags(&["wip"]), ALL));
    }

    #[test]
    fn live_scenario_skips_without_opt_in_but_runs_with_it() {
        assert!(!scenario_should_run(&tags(&["live"]), NONE));
        assert!(scenario_should_run(
            &tags(&["live"]),
            RuntimeCaps {
                live_opted_in: true,
                firecracker_bootable: false,
                bundle_fixture: false,
                node_available: false,
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: false,
                wall_clock_enforced: false,
                warm_claim: false,
                destructive_lab_opted_in: false,
                local_images_checkout: false,
            },
        ));
    }

    #[test]
    fn firecracker_scenario_skips_cleanly_without_kvm_and_binary() {
        assert!(!scenario_should_run(
            &tags(&["live", "firecracker"]),
            RuntimeCaps {
                live_opted_in: true,
                firecracker_bootable: false,
                bundle_fixture: false,
                node_available: false,
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: false,
                wall_clock_enforced: false,
                warm_claim: false,
                destructive_lab_opted_in: false,
                local_images_checkout: false,
            },
        ));
        assert!(scenario_should_run(&tags(&["live", "firecracker"]), ALL));
    }

    #[test]
    fn firecracker_scenario_also_requires_live_opt_in() {
        // KVM + firecracker present but no live opt-in → still skipped.
        assert!(!scenario_should_run(
            &tags(&["firecracker"]),
            RuntimeCaps {
                live_opted_in: false,
                firecracker_bootable: true,
                bundle_fixture: false,
                node_available: false,
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: false,
                wall_clock_enforced: false,
                warm_claim: false,
                destructive_lab_opted_in: false,
                local_images_checkout: false,
            },
        ));
        // Live opt-in but missing capability → skipped.
        assert!(!scenario_should_run(
            &tags(&["firecracker"]),
            RuntimeCaps {
                live_opted_in: true,
                firecracker_bootable: false,
                bundle_fixture: false,
                node_available: false,
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: false,
                wall_clock_enforced: false,
                warm_claim: false,
                destructive_lab_opted_in: false,
                local_images_checkout: false,
            },
        ));
        // Both present → runs.
        assert!(scenario_should_run(&tags(&["firecracker"]), ALL));
    }

    /// The gate and the bool must never disagree about whether a scenario runs
    /// — they are read by the same filter, and a divergence would make the
    /// summary describe a different run than the one that happened.
    #[test]
    fn the_gate_and_the_bool_agree_on_every_shape() {
        let caps = [
            RuntimeCaps {
                live_opted_in: false,
                firecracker_bootable: false,
                bundle_fixture: false,
                node_available: false,
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: false,
                wall_clock_enforced: false,
                warm_claim: false,
                destructive_lab_opted_in: false,
                local_images_checkout: false,
            },
            RuntimeCaps {
                live_opted_in: true,
                firecracker_bootable: false,
                bundle_fixture: false,
                node_available: false,
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: false,
                wall_clock_enforced: false,
                warm_claim: false,
                destructive_lab_opted_in: false,
                local_images_checkout: false,
            },
            RuntimeCaps {
                live_opted_in: true,
                firecracker_bootable: true,
                bundle_fixture: false,
                node_available: false,
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: false,
                wall_clock_enforced: false,
                warm_claim: false,
                destructive_lab_opted_in: false,
                local_images_checkout: false,
            },
            RuntimeCaps {
                live_opted_in: true,
                firecracker_bootable: true,
                bundle_fixture: true,
                node_available: false,
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: true,
                wall_clock_enforced: false,
                warm_claim: false,
                destructive_lab_opted_in: false,
                local_images_checkout: false,
            },
            RuntimeCaps {
                live_opted_in: false,
                firecracker_bootable: true,
                bundle_fixture: true,
                node_available: false,
                guest_bin_dir: false,
                sdk_sidecar: false,
                perf_budget_host: false,
                tls_tunnel_client: false,
                memory_snapshot: false,
                dir_share: false,
                workload_kernel: true,
                wall_clock_enforced: false,
                warm_claim: false,
                destructive_lab_opted_in: false,
                local_images_checkout: false,
            },
        ];
        let shapes = [
            tags(&[]),
            tags(&[PENDING_TAG]),
            tags(&[LIVE_TAG]),
            tags(&[FIRECRACKER_TAG]),
            tags(&[LIVE_TAG, FIRECRACKER_TAG]),
            tags(&[BUNDLE_TAG]),
            tags(&[LIVE_TAG, FIRECRACKER_TAG, BUNDLE_TAG]),
        ];
        for c in caps {
            for t in &shapes {
                assert_eq!(
                    scenario_should_run(t, c),
                    scenario_gate(t, c) == ScenarioGate::Run,
                    "tags {t:?} caps {c:?}"
                );
            }
        }
    }

    /// Each skip reason is distinguishable, because the whole point is to
    /// count them separately. `@live` without the opt-in is the one that
    /// matters most — those are the scenarios that boot a real microVM.
    #[test]
    fn runtime_candidate_scenarios_require_the_signed_candidate_after_live_gates() {
        let tagged = tags(&[LIVE_TAG, RUNTIME_CANDIDATE_TAG]);

        assert_eq!(
            gate_selected_scenario_with_runtime_candidate(&tagged, NONE, None, false),
            ScenarioGate::NeedsLiveOptIn
        );
        assert_eq!(
            gate_selected_scenario_with_runtime_candidate(&tagged, ALL, Some(CI_LIVE_TAG), false),
            ScenarioGate::OutsideSelectedTag
        );
        assert_eq!(
            gate_selected_scenario_with_runtime_candidate(&tagged, ALL, None, false),
            ScenarioGate::NeedsRuntimeCandidate
        );
        assert_eq!(
            gate_selected_scenario_with_runtime_candidate(&tagged, ALL, None, true),
            ScenarioGate::Run
        );
    }

    /// Capability skips are separately countable; a skipped scenario is not a pass.
    #[test]
    fn each_skip_reason_is_reported_distinctly() {
        let none = RuntimeCaps {
            live_opted_in: false,
            firecracker_bootable: false,
            bundle_fixture: false,
            node_available: false,
            guest_bin_dir: false,
            sdk_sidecar: false,
            perf_budget_host: false,
            tls_tunnel_client: false,
            memory_snapshot: false,
            dir_share: false,
            workload_kernel: false,
            wall_clock_enforced: false,
            warm_claim: false,
            destructive_lab_opted_in: false,
            local_images_checkout: false,
        };
        let live_only = RuntimeCaps {
            live_opted_in: true,
            firecracker_bootable: false,
            bundle_fixture: false,
            node_available: false,
            guest_bin_dir: false,
            sdk_sidecar: false,
            perf_budget_host: false,
            tls_tunnel_client: false,
            memory_snapshot: false,
            dir_share: false,
            workload_kernel: false,
            wall_clock_enforced: false,
            warm_claim: false,
            destructive_lab_opted_in: false,
            local_images_checkout: false,
        };
        let bootable = RuntimeCaps {
            live_opted_in: true,
            firecracker_bootable: true,
            bundle_fixture: false,
            node_available: false,
            guest_bin_dir: false,
            sdk_sidecar: false,
            perf_budget_host: false,
            tls_tunnel_client: false,
            memory_snapshot: false,
            dir_share: false,
            workload_kernel: false,
            wall_clock_enforced: false,
            warm_claim: false,
            destructive_lab_opted_in: false,
            local_images_checkout: false,
        };

        assert_eq!(
            scenario_gate(&tags(&[PENDING_TAG]), bootable),
            ScenarioGate::Pending
        );
        assert_eq!(
            scenario_gate(&tags(&[LIVE_TAG]), none),
            ScenarioGate::NeedsLiveOptIn
        );
        // Opted in, but this host cannot boot: a different problem with a
        // different fix, and it must not be reported as "you forgot the flag".
        assert_eq!(
            scenario_gate(&tags(&[FIRECRACKER_TAG]), live_only),
            ScenarioGate::NeedsFirecracker
        );
        assert_eq!(
            scenario_gate(&tags(&[BUNDLE_TAG]), bootable),
            ScenarioGate::NeedsBundleFixture
        );
        assert_eq!(scenario_gate(&tags(&[]), none), ScenarioGate::Run);

        // Every non-Run gate explains itself; Run has nothing to explain.
        assert!(ScenarioGate::Run.reason().is_none());
        for g in [
            ScenarioGate::Pending,
            ScenarioGate::NeedsLiveOptIn,
            ScenarioGate::NeedsFirecracker,
            ScenarioGate::NeedsBundleFixture,
            ScenarioGate::NeedsRuntimeCandidate,
            ScenarioGate::OutsideSelectedTag,
        ] {
            assert!(g.reason().is_some(), "{g:?} must say why");
        }
    }

    #[test]
    fn ci_subset_selection_preserves_live_and_firecracker_gates() {
        let selected = tags(&[LIVE_TAG, FIRECRACKER_TAG, CI_LIVE_TAG]);
        assert_eq!(
            scenario_gate_for_selection(&selected, NONE, Some(CI_LIVE_TAG)),
            ScenarioGate::NeedsLiveOptIn
        );
        assert_eq!(
            scenario_gate_for_selection(
                &selected,
                RuntimeCaps {
                    live_opted_in: true,
                    firecracker_bootable: false,
                    bundle_fixture: false,
                    node_available: false,
                    guest_bin_dir: false,
                    sdk_sidecar: false,
                    perf_budget_host: false,
                    tls_tunnel_client: false,
                    memory_snapshot: false,
                    dir_share: false,
                    workload_kernel: false,
                    wall_clock_enforced: false,
                    warm_claim: false,
                    destructive_lab_opted_in: false,
                    local_images_checkout: false,
                },
                Some(CI_LIVE_TAG),
            ),
            ScenarioGate::NeedsFirecracker
        );
        assert_eq!(
            scenario_gate_for_selection(&selected, ALL, Some(CI_LIVE_TAG)),
            ScenarioGate::Run
        );
        assert_eq!(
            scenario_gate_for_selection(&tags(&[LIVE_TAG]), ALL, Some(CI_LIVE_TAG)),
            ScenarioGate::OutsideSelectedTag
        );
        assert_eq!(
            scenario_gate_for_selection(&tags(&[]), NONE, None),
            ScenarioGate::Run
        );
    }

    #[test]
    fn selecting_the_warm_claim_tag_still_requires_its_opt_in() {
        // The failure this exists for: `--tags @warm_claim` ran the claim with
        // no opt-in, so a lane checking that it ran could never see a skip.
        let warm = tags(&[LIVE_TAG, WARM_CLAIM_TAG]);
        let no_opt_in = RuntimeCaps {
            warm_claim: false,
            ..ALL
        };
        assert_eq!(
            scenario_gate_for_selection(&warm, no_opt_in, Some(WARM_CLAIM_TAG)),
            ScenarioGate::NeedsWarmClaim
        );
        assert_eq!(
            scenario_gate_for_selection(&warm, ALL, Some(WARM_CLAIM_TAG)),
            ScenarioGate::Run
        );
        assert_eq!(
            scenario_gate_for_selection(&tags(&[LIVE_TAG]), ALL, Some(WARM_CLAIM_TAG)),
            ScenarioGate::OutsideSelectedTag
        );
    }

    /// The docs lane tags whole features, so selection has to see a tag that
    /// sits on the `Feature:` line rather than on the scenario.
    #[test]
    fn a_feature_level_tag_selects_every_scenario_under_it() {
        let docs_feature = tags(&[DOCS_TAG]);
        assert_eq!(
            scenario_gate_for_selection(
                &inherited_tags(&docs_feature, &[], &tags(&[])),
                NONE,
                Some(DOCS_TAG)
            ),
            ScenarioGate::Run
        );
        assert_eq!(
            scenario_gate_for_selection(
                &inherited_tags(&[], &docs_feature, &tags(&[])),
                NONE,
                Some(DOCS_TAG)
            ),
            ScenarioGate::Run,
            "a tag on a Rule: is inherited the same way"
        );
        assert_eq!(
            scenario_gate_for_selection(
                &inherited_tags(&tags(&["sdk"]), &[], &tags(&[])),
                NONE,
                Some(DOCS_TAG)
            ),
            ScenarioGate::OutsideSelectedTag
        );
    }

    /// Inheritance narrows as well as selects: a capability tag on the feature
    /// still gates a scenario inside the selected set.
    #[test]
    fn an_inherited_capability_tag_still_gates() {
        assert_eq!(
            scenario_gate_for_selection(
                &inherited_tags(&tags(&[DOCS_TAG, LIVE_TAG]), &[], &tags(&[])),
                NONE,
                Some(DOCS_TAG)
            ),
            ScenarioGate::NeedsLiveOptIn
        );
    }
}

/// Point a command at an isolated `HOME` without orphaning the Rust toolchain.
///
/// Scenarios replace `HOME` so a run cannot touch the developer's real
/// `~/.mvm`. But `rustup` locates its toolchains through `$HOME/.rustup` unless
/// `RUSTUP_HOME` says otherwise, so replacing `HOME` alone also hides every
/// installed toolchain and target from any command that compiles something.
///
/// On a source checkout that is not a subtle degradation. `mvmctl` cross-compiles
/// the embedded host-vm binaries to musl, and under a bare isolated `HOME` that
/// build either fails with
///
/// ```text
/// error[E0463]: can't find crate for `core`
///   = note: the `x86_64-unknown-linux-musl` target may not be installed
/// ```
///
/// — which reads as a missing target on a host where the target *is* installed —
/// or silently downloads a fresh toolchain into the throwaway directory, once per
/// scenario, for as long as the suite runs.
///
/// So the state isolation is kept and the toolchain locators are passed through.
/// `MVM_HOME` still points at the temporary directory; only rustup's and cargo's
/// own roots survive, and neither is state the suite is trying to isolate.
pub trait IsolatedHome {
    /// Point this command at `home` for state, keeping the toolchain visible.
    fn isolated_home(&mut self, home: impl AsRef<std::path::Path>) -> &mut Self;
}

impl IsolatedHome for std::process::Command {
    fn isolated_home(&mut self, home: impl AsRef<std::path::Path>) -> &mut Self {
        let home = home.as_ref();
        self.env("HOME", home).env("MVM_HOME", home);
        for (var, dir) in [("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")] {
            if let Some(value) = toolchain_root(var, dir) {
                self.env(var, value);
            }
        }
        self
    }
}

/// Resolve a toolchain root: an explicit override wins, otherwise the directory
/// under the *real* home, and only when it actually exists — passing a path that
/// is not there would replace one confusing failure with another.
fn toolchain_root(var: &str, dir: &str) -> Option<std::path::PathBuf> {
    if let Some(explicit) = std::env::var_os(var) {
        let path = std::path::PathBuf::from(explicit);
        return path.is_dir().then_some(path);
    }
    let real_home = std::env::var_os("HOME")?;
    let path = std::path::PathBuf::from(real_home).join(dir);
    path.is_dir().then_some(path)
}

#[cfg(test)]
mod isolate_home_tests {
    use super::*;

    /// The isolation itself must survive the fix: both state vars still point at
    /// the scenario's directory, or the suite starts writing to the real `~/.mvm`.
    #[test]
    fn isolates_both_state_variables() {
        let dir = std::env::temp_dir().join("mvm-isolate-home-test");
        let mut command = std::process::Command::new("true");
        command.isolated_home(&dir);

        let vars: std::collections::BTreeMap<_, _> = command
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
            .collect();

        assert_eq!(vars.get("HOME").map(String::as_str), dir.to_str());
        assert_eq!(vars.get("MVM_HOME").map(String::as_str), dir.to_str());
    }

    /// The point of the change: a toolchain root that exists is handed through,
    /// so a compiling command can still find the installed targets.
    #[test]
    fn passes_an_existing_toolchain_root_through() {
        let real = std::env::temp_dir().join("mvm-isolate-home-rustup");
        std::fs::create_dir_all(&real).expect("create fake RUSTUP_HOME");
        // Safety: single-threaded test process; the var is restored below.
        let previous = std::env::var_os("RUSTUP_HOME");
        // SAFETY: nextest runs each test in its own process, so no other thread touches the
        //         environment; the previous value is restored below.
        unsafe { std::env::set_var("RUSTUP_HOME", &real) };

        let mut command = std::process::Command::new("true");
        command.isolated_home(std::env::temp_dir());
        let passed = command
            .get_envs()
            .any(|(k, v)| k == "RUSTUP_HOME" && v.map(|v| v == real.as_os_str()) == Some(true));

        match previous {
            // SAFETY: same single-threaded test process as the set above.
            Some(value) => unsafe { std::env::set_var("RUSTUP_HOME", value) },
            // SAFETY: same single-threaded test process as the set above.
            None => unsafe { std::env::remove_var("RUSTUP_HOME") },
        }
        assert!(passed, "an existing RUSTUP_HOME must reach the child");
    }

    /// A root that does not exist is not forwarded: pointing rustup at a missing
    /// directory trades one misleading failure for another.
    #[test]
    fn does_not_forward_a_missing_root() {
        let previous = std::env::var_os("RUSTUP_HOME");
        // SAFETY: nextest runs each test in its own process, so no other thread touches the
        //         environment; the previous value is restored below.
        unsafe { std::env::set_var("RUSTUP_HOME", "/definitely/not/a/real/rustup/root") };

        let mut command = std::process::Command::new("true");
        command.isolated_home(std::env::temp_dir());
        let forwarded = command.get_envs().any(|(k, _)| k == "RUSTUP_HOME");

        match previous {
            // SAFETY: same single-threaded test process as the set above.
            Some(value) => unsafe { std::env::set_var("RUSTUP_HOME", value) },
            // SAFETY: same single-threaded test process as the set above.
            None => unsafe { std::env::remove_var("RUSTUP_HOME") },
        }
        assert!(!forwarded, "a missing root must not be forwarded");
    }

    /// No step may replace `HOME` by hand.
    ///
    /// `IsolatedHome::isolated_home` exists because replacing `HOME` alone hides
    /// the Rust toolchain from any command that compiles something — on a source
    /// checkout the embedded host-vm binaries then fail to cross-compile with
    /// "the `x86_64-unknown-linux-musl` target may not be installed", on a host
    /// where it is installed. That failure reads as a broken product, and it cost
    /// a ninety-minute live run to find. A raw `.env("HOME", …)` reintroduces it
    /// silently, so the rule is mechanical rather than remembered.
    #[test]
    fn no_step_sets_home_without_the_isolation_helper() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        let mut offenders = Vec::new();
        let mut scanned = 0usize;

        let mut stack = vec![dir.clone()];
        while let Some(current) = stack.pop() {
            for entry in std::fs::read_dir(&current).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_some_and(|e| e == "rs") {
                    scanned += 1;
                    let text = std::fs::read_to_string(&path).unwrap_or_default();
                    for (number, line) in text.lines().enumerate() {
                        if line.contains(r#".env("HOME""#) {
                            offenders.push(format!(
                                "  {}:{}",
                                path.file_name().unwrap_or_default().to_string_lossy(),
                                number + 1
                            ));
                        }
                    }
                }
            }
        }

        assert!(
            scanned > 5,
            "scanned only {scanned} step file(s) — the walk went blind, so this \
             test would pass without checking anything"
        );
        assert!(
            offenders.is_empty(),
            "{} site(s) set HOME directly; use `command.isolated_home(path)` so the \
             Rust toolchain stays visible to the child:\n{}",
            offenders.len(),
            offenders.join("\n")
        );
    }
}
