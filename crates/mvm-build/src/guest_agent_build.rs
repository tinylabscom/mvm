//! Host-side source of the guest runtime binaries baked into an OCI rootfs
//! ([`crate::oci_runtime_inject`]).
//!
//! An mkGuest rootfs gets the agent from a nix build inside the builder
//! VM. An arbitrary OCI image has no nix build of its own, so for the
//! `run --image` path the host produces the binaries directly and bakes
//! them in. This module builds static musl executables with pinned Cargo and
//! rust-lld and caches the result under
//! `~/.mvm/cache/guest-agent/<version>/<arch>/`.
//! Guest shared objects continue to use cargo-zigbuild.
//!
//! The static guest executable dependency graph currently has no C compiler
//! dependency; the pinned Rust toolchain provides the musl std and rust-lld. The
//! source-checkout build ([`resolve_or_build_guest_binaries`]) is only
//! reachable with the workspace and pinned toolchain. Installed binaries use the universal
//! initramfs and runtime overlay; the host CLI never embeds these workload
//! bytes.

use mvm_core::arch::GuestArch;
use sha2::{Digest, Sha256};

/// Internal CLI-to-builder switch: raw Cargo progress is opt-in with `-v`.
pub const GUEST_BUILD_VERBOSE_ENV: &str = "MVM_GUEST_BUILD_VERBOSE";

/// Static guest binaries required while materializing and booting an OCI root.
/// Release packaging and download verification share this canonical set.
pub const OCI_GUEST_RUNTIME_BINARY_NAMES: [&str; 4] = [
    "mvm-guest-agent",
    "mvm-guest-netinit",
    "mvm-egress-client",
    "mvm-oci-entrypoint",
];
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::oci_runtime_inject::MvmRuntimeBinaries;
use crate::process_memo::ProcessMemo;

#[derive(Debug, Error)]
pub enum GuestAgentBuildError {
    #[error("guest cargo build failed: {reason}")]
    BuildFailed { reason: String },

    #[error("built guest binary missing after cargo build: {0}")]
    OutputMissing(PathBuf),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    CliSpawnRefused(#[from] mvm_vmm::host::aux_bin::CliSpawnRefused),
}

/// On-disk cache layout for one `(version, arch)` of the guest binaries.
/// Pure path construction — no I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestAgentLayout {
    pub dir: PathBuf,
    pub agent: PathBuf,
    pub netinit: PathBuf,
    pub egress_client: PathBuf,
    pub entrypoint_runner: PathBuf,
}

/// Built guest runtime binary paths ready to install into the cache.
#[derive(Debug, Clone, Copy)]
pub struct GuestRuntimeBinaryPaths<'a> {
    pub agent: &'a Path,
    pub netinit: &'a Path,
    pub egress_client: &'a Path,
    pub entrypoint_runner: &'a Path,
}

/// Bump when a previously populated source-keyed guest cache may contain
/// outputs produced through an incompatible build-cache contract.
const GUEST_SOURCE_CACHE_EPOCH: u32 = 5;

/// Output directory and profile for static-musl guest executables only.
pub(crate) const GUEST_EXECUTABLE_PROFILE: &str = "guest_executable";

impl GuestAgentLayout {
    /// `cache_key` names the cache generation: an mvmctl `version` for a
    /// compatibility cache, or a guest source fingerprint (`source_cache_key`)
    /// for a contributor checkout so a local edit lands in its own cache dir
    /// and never reuses a stale agent.
    pub fn under(cache_root: &Path, cache_key: &str, arch: GuestArch) -> Self {
        let dir = cache_root
            .join("guest-agent")
            .join(cache_key)
            .join(arch.to_string());
        Self {
            agent: dir.join("mvm-guest-agent"),
            netinit: dir.join("mvm-guest-netinit"),
            egress_client: dir.join("mvm-egress-client"),
            entrypoint_runner: dir.join("mvm-oci-entrypoint"),
            dir,
        }
    }

    pub fn is_complete(&self) -> bool {
        self.agent.is_file()
            && self.netinit.is_file()
            && self.egress_client.is_file()
            && self.entrypoint_runner.is_file()
    }

    pub fn binaries(&self) -> MvmRuntimeBinaries {
        MvmRuntimeBinaries {
            agent: self.agent.clone(),
            netinit: self.netinit.clone(),
            egress_client: self.egress_client.clone(),
            entrypoint_runner: self.entrypoint_runner.clone(),
        }
    }
}

/// Full guest-binary set that the read-only runtime overlay carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeOverlayGuestBinaries {
    pub agent: PathBuf,
    pub netinit: PathBuf,
    pub seccomp_apply: PathBuf,
    pub display_bridge: PathBuf,
    pub runner: PathBuf,
    pub egress_client: PathBuf,
    pub addon_dns: PathBuf,
    pub exit_report: PathBuf,
    pub mailbox_client: PathBuf,
    pub ping: PathBuf,
}

impl RuntimeOverlayGuestBinaries {
    /// Every binary in the set, named by the Cargo `[[bin]]` that produced it.
    ///
    /// The overlay itself stages these under short names (`agent`,
    /// `netinit`, …); a consumer that builds images from the binaries knows
    /// them by their Cargo names, so that is the name an exported set uses.
    pub fn artifacts(&self) -> [(&'static str, &Path); 10] {
        [
            ("mvm-guest-agent", self.agent.as_path()),
            ("mvm-guest-netinit", self.netinit.as_path()),
            ("mvm-seccomp-apply", self.seccomp_apply.as_path()),
            ("mvm-display-bridge", self.display_bridge.as_path()),
            ("mvm-runner", self.runner.as_path()),
            ("mvm-egress-client", self.egress_client.as_path()),
            ("mvm-addon-dns", self.addon_dns.as_path()),
            ("mvm-exit-report", self.exit_report.as_path()),
            ("mvm-mailbox-client", self.mailbox_client.as_path()),
            ("mvm-ping", self.ping.as_path()),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeOverlayGuestLayout {
    pub dir: PathBuf,
    pub agent: PathBuf,
    pub netinit: PathBuf,
    pub seccomp_apply: PathBuf,
    pub display_bridge: PathBuf,
    pub runner: PathBuf,
    pub egress_client: PathBuf,
    pub addon_dns: PathBuf,
    pub exit_report: PathBuf,
    pub mailbox_client: PathBuf,
    pub ping: PathBuf,
}

impl RuntimeOverlayGuestLayout {
    pub fn under(cache_root: &Path, version: &str, arch: GuestArch, fingerprint: &str) -> Self {
        let dir = cache_root
            .join("runtime-overlay-bins")
            .join(version)
            .join(arch.to_string())
            .join(fingerprint);
        Self {
            agent: dir.join("agent"),
            netinit: dir.join("netinit"),
            seccomp_apply: dir.join("seccomp-apply"),
            display_bridge: dir.join("display-bridge"),
            runner: dir.join("runner"),
            egress_client: dir.join("egress-client"),
            addon_dns: dir.join("addon-dns"),
            exit_report: dir.join("exit-report"),
            mailbox_client: dir.join("mailbox-client"),
            ping: dir.join("ping"),
            dir,
        }
    }

    fn is_complete(&self) -> bool {
        self.agent.is_file()
            && self.netinit.is_file()
            && self.seccomp_apply.is_file()
            && self.display_bridge.is_file()
            && self.runner.is_file()
            && self.egress_client.is_file()
            && self.addon_dns.is_file()
            && self.exit_report.is_file()
            && self.mailbox_client.is_file()
            && self.ping.is_file()
    }

    fn binaries(&self) -> RuntimeOverlayGuestBinaries {
        RuntimeOverlayGuestBinaries {
            agent: self.agent.clone(),
            netinit: self.netinit.clone(),
            seccomp_apply: self.seccomp_apply.clone(),
            display_bridge: self.display_bridge.clone(),
            runner: self.runner.clone(),
            egress_client: self.egress_client.clone(),
            addon_dns: self.addon_dns.clone(),
            exit_report: self.exit_report.clone(),
            mailbox_client: self.mailbox_client.clone(),
            ping: self.ping.clone(),
        }
    }
}

/// The musl target triple the guest executable builds target for `arch`.
/// Static musl so the binary runs in any guest userspace (no loader).
pub fn musl_target_triple(arch: GuestArch) -> &'static str {
    match arch {
        GuestArch::Aarch64 => "aarch64-unknown-linux-musl",
        GuestArch::X86_64 => "x86_64-unknown-linux-musl",
    }
}

/// The glibc target triple the guest shared objects are cross-compiled to for
/// `arch`. A shared object is loaded by the guest's own dynamic loader, so it
/// is built against the libc the guest userland runs rather than statically.
pub fn gnu_target_triple(arch: GuestArch) -> &'static str {
    match arch {
        GuestArch::Aarch64 => "aarch64-unknown-linux-gnu",
        GuestArch::X86_64 => "x86_64-unknown-linux-gnu",
    }
}

/// Every Rust std target the guest builds compile against: musl and glibc for
/// both guest architectures.
pub fn guest_rust_targets() -> [&'static str; 4] {
    [
        musl_target_triple(GuestArch::Aarch64),
        musl_target_triple(GuestArch::X86_64),
        gnu_target_triple(GuestArch::Aarch64),
        gnu_target_triple(GuestArch::X86_64),
    ]
}

/// Spec for the `cargo build` invocation that produces the guest
/// binaries. Pure data; [`build_guest_binaries`] runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestAgentBuildSpec {
    /// Workspace root (dir containing `Cargo.toml`, `crates/`).
    pub workspace_root: PathBuf,
    pub arch: GuestArch,
    /// Cargo target dir for the cross-compile. Cache-scoped, deliberately NOT
    /// `<workspace_root>/target`: a source-checkout guest build must never write
    /// into the invoking source tree (mirrors `mvm-cli/build.rs`'s OUT_DIR
    /// target). Set as `CARGO_TARGET_DIR` for the guest Cargo process.
    pub target_dir: PathBuf,
    /// Override the cargo binary (tests). `None` ⇒ `cargo` on `$PATH`.
    pub cargo: Option<PathBuf>,
}

impl GuestAgentBuildSpec {
    pub fn new(workspace_root: PathBuf, arch: GuestArch, target_dir: PathBuf) -> Self {
        Self {
            workspace_root,
            arch,
            target_dir,
            cargo: None,
        }
    }

    pub fn target_triple(&self) -> &'static str {
        musl_target_triple(self.arch)
    }

    fn argv_base(&self) -> Vec<String> {
        let cargo = self
            .cargo
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "cargo".to_string());
        vec![
            cargo,
            "build".to_string(),
            "--profile".to_string(),
            GUEST_EXECUTABLE_PROFILE.to_string(),
            "--target".to_string(),
            self.target_triple().to_string(),
            "-p".to_string(),
            "mvm-agentd".to_string(),
        ]
    }

    /// The OCI sealed bins; the egress helper needs a separate addons build.
    pub fn argv(&self) -> Vec<String> {
        let mut argv = self.argv_base();
        argv.extend([
            "--bin".to_string(),
            "mvm-guest-agent".to_string(),
            "--bin".to_string(),
            "mvm-guest-netinit".to_string(),
            "--bin".to_string(),
            "mvm-oci-entrypoint".to_string(),
        ]);
        argv
    }

    fn addons_argv(&self) -> Vec<String> {
        let mut argv = self.argv_base();
        argv.extend([
            "--bin".to_string(),
            "mvm-egress-client".to_string(),
            "--features".to_string(),
            MVM_AGENTD_ADDONS_FEATURE.to_string(),
        ]);
        argv
    }

    /// Paths the build drops the binaries at, under the cache-scoped
    /// `target_dir` (never the source tree's `target/`). Independent of any
    /// ambient `CARGO_TARGET_DIR` — [`build_guest_binaries`] pins the env to
    /// `target_dir`.
    pub fn output_dir(&self) -> PathBuf {
        self.target_dir
            .join(self.target_triple())
            .join(GUEST_EXECUTABLE_PROFILE)
    }
}

/// Directory, inside a source checkout's own `target/`, where the guest
/// cross-compiles keep their Cargo output.
const CHECKOUT_GUEST_TARGET_DIR: &str = "mvm-guest-build";

/// Whether the checkout's `target/` is, or can become, a writable directory.
/// Looks only; resolving a path creates nothing, Cargo makes the directory when
/// the build runs.
fn checkout_can_hold_a_target_dir(workspace_root: &Path) -> bool {
    let target = workspace_root.join("target");
    let probe = if target.exists() {
        target
    } else {
        workspace_root.to_path_buf()
    };
    probe.is_dir()
        && probe
            .metadata()
            .is_ok_and(|meta| !meta.permissions().readonly())
}

/// The Cargo target dir for guest cross-compiles.
///
/// The compiled dependency output (hundreds of crates, an hour on a busy
/// host) belongs to the checkout, not to the `MVM_HOME` that happened to ask
/// for it, so it lives in the checkout's own `target/`: a new home, a temp home
/// from a script or a test, or a second `mvmctl` against the same tree reuses it
/// instead of compiling everything again. Different worktrees have different
/// `target/` directories, so they cannot serve each other stale workspace
/// artifacts, and `cargo clean` removes it. Final guest binaries stay keyed by
/// their content in each home's cache.
///
/// A checkout whose `target/` cannot be written (read-only, or not a
/// directory) falls back to the per-home location keyed by the workspace path,
/// which is where this output lived before.
pub fn guest_build_target_dir(cache_root: &Path, workspace_root: &Path) -> PathBuf {
    if checkout_can_hold_a_target_dir(workspace_root) {
        return workspace_root
            .join("target")
            .join(CHECKOUT_GUEST_TARGET_DIR);
    }
    let stable_root =
        std::fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let digest = Sha256::digest(stable_root.to_string_lossy().as_bytes());
    cache_root
        .join("guest-agent-build")
        .join("targets")
        .join(&hex::encode(digest)[..16])
}

/// True when `dir` is the root of an mvm source checkout: it carries a top-level
/// `Cargo.toml` and the `crates/mvm-agentd/` crate. That pair uniquely names the
/// workspace root — the guest crate exists nowhere else in the tree.
pub fn is_source_workspace_root(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file() && dir.join("crates/mvm-agentd").is_dir()
}

/// Walk up from `start`, returning the first ancestor that is a source
/// workspace root, else `None`. Pure — no ambient state.
pub fn source_workspace_from(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|d| is_source_workspace_root(d))
        .map(Path::to_path_buf)
}

/// The mvm source workspace every guest artifact is built from, or `None` for a
/// release binary.
///
/// This is [`crate::image_source::guest_runtime_source_checkout`] — the
/// override when it names a checkout, otherwise the checkout this binary was
/// compiled from — and deliberately nothing else. The OCI guest set, the
/// guest-runtime archive and everything assembled from it must come from one
/// tree; a second resolver that preferred the shell's current checkout let a
/// worktree binary run from another checkout build two archives from two trees
/// in a single bootstrap.
pub fn detect_source_workspace() -> Option<PathBuf> {
    crate::image_source::guest_runtime_source_checkout()
}

/// Cache-key segment for a source-checkout guest build: a `src-` prefixed
/// fingerprint of the guest crate sources. A changed guest source ⇒ a changed
/// key ⇒ a fresh build, so a contributor's local edit is never served a stale
/// version+arch-cached agent. The `src-` prefix keeps it from ever colliding
/// with a version-keyed (shipped-binary) cache entry.
pub fn source_cache_key(workspace_root: &Path) -> Result<String, GuestAgentBuildError> {
    Ok(format!(
        "src-v{GUEST_SOURCE_CACHE_EPOCH}-{}",
        guest_source_fingerprint(workspace_root)?
    ))
}

/// Where the guest binaries come from on this host, and the cache key that
/// goes with it.
///
/// The two arms key differently — a source checkout on a fingerprint of the
/// guest sources, a shipped binary on the crate version — and which arm
/// applies is a property of the host, not of the caller. Returning both
/// together is what stops a caller from pairing one arm's key with the
/// other's assumption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestBinarySource {
    /// An mvm source checkout: cross-compile from `workspace_root` on a miss.
    SourceCheckout {
        workspace_root: PathBuf,
        cache_key: String,
    },
    /// No checkout — the shipped binary's embedded bytes, keyed by version.
    EmbeddedVersion { cache_key: String },
}

impl GuestBinarySource {
    /// The cache-key segment [`GuestAgentLayout::under`] is addressed with.
    pub fn cache_key(&self) -> &str {
        match self {
            Self::SourceCheckout { cache_key, .. } | Self::EmbeddedVersion { cache_key } => {
                cache_key
            }
        }
    }
}

/// Resolve [`GuestBinarySource`] for this host.
///
/// Public because seeding the guest-binary cache and reading it must agree
/// on the key, and the only way to guarantee that is for both to derive it
/// here. A test that seeds the version key while the resolver reads the
/// source-fingerprint key does not fail — it silently misses and performs
/// a real cross-compile, which is how three `pull_core` unit tests came to
/// spend fifty-five seconds each building the guest agent.
pub fn guest_binary_source() -> Result<GuestBinarySource, GuestAgentBuildError> {
    if !crate::artifact_acquisition::local_guest_runtime_build_requested() {
        return Ok(GuestBinarySource::EmbeddedVersion {
            cache_key: env!("CARGO_PKG_VERSION").to_string(),
        });
    }
    match detect_source_workspace() {
        Some(workspace_root) => {
            let cache_key = source_cache_key(&workspace_root)?;
            Ok(GuestBinarySource::SourceCheckout {
                workspace_root,
                cache_key,
            })
        }
        None => Ok(GuestBinarySource::EmbeddedVersion {
            cache_key: env!("CARGO_PKG_VERSION").to_string(),
        }),
    }
}

/// The workspace inputs [`guest_source_fingerprint`] hashes.
pub(crate) const GUEST_SOURCE_INPUTS: &[&str] = &[
    "Cargo.lock",
    "Cargo.toml",
    "crates/mvm-contract/Cargo.toml",
    "crates/mvm-contract/src",
    "crates/mvm-core/Cargo.toml",
    "crates/mvm-core/src",
    "crates/mvm-agentd/Cargo.toml",
    "crates/mvm-agentd/src",
    "crates/mvm-setpriv/Cargo.toml",
    "crates/mvm-setpriv/src",
    "crates/mvm-build/src/guest_agent_build.rs",
];

/// The workspace inputs [`sdk_cdylib_source_fingerprint`] hashes.
pub(crate) const SDK_CDYLIB_SOURCE_INPUTS: &[&str] = &[
    "Cargo.lock",
    "Cargo.toml",
    "crates/mvm-contract/Cargo.toml",
    "crates/mvm-contract/src",
    "crates/mvm-core/Cargo.toml",
    "crates/mvm-core/src",
    "crates/mvm-agentd/Cargo.toml",
    "crates/mvm-agentd/src",
    "crates/mvm-host-services/Cargo.toml",
    "crates/mvm-host-services/src",
    "crates/mvm-setpriv/Cargo.toml",
    "crates/mvm-setpriv/src",
];

/// Fingerprints already computed in this process, by workspace root.
static GUEST_SOURCE_FINGERPRINTS: ProcessMemo<PathBuf, String> = ProcessMemo::new();
/// [`sdk_cdylib_source_fingerprint`] answers, by workspace root.
static SDK_CDYLIB_SOURCE_FINGERPRINTS: ProcessMemo<PathBuf, String> = ProcessMemo::new();

/// Whether a source fingerprint may be answered from this process's memo, or
/// must walk its inputs again.
///
/// Lookups use the memo. A check that exists to notice the tree changing — a
/// build comparing the fingerprint it started from with the one it finished
/// against — must walk again, or it compares the memo with itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Memoized,
    Rewalk,
}

/// Answer `compute(workspace_root)` from `memo` unless `freshness` asks for a
/// new walk. A new walk does not replace the memoized answer: the memo is what
/// every other call site of this command has already acted on.
///
/// A memoized lookup that misses in this process may still be answered from
/// a record an earlier process left for exactly this state of the guest
/// inputs ([`crate::source_stamp`]); `fingerprint` names which one it is and
/// what it reads.
pub(crate) fn memoized_fingerprint<E>(
    memo: &ProcessMemo<PathBuf, String>,
    fingerprint: &crate::source_stamp::Fingerprint<'_>,
    workspace_root: &Path,
    freshness: Freshness,
    compute: impl FnOnce(&Path) -> Result<String, E>,
) -> Result<String, E> {
    match freshness {
        Freshness::Memoized => memo.get_or_try_insert(workspace_root.to_path_buf(), || {
            crate::source_stamp::stamped_fingerprint(fingerprint, workspace_root, || {
                compute(workspace_root)
            })
        }),
        Freshness::Rewalk => compute(workspace_root),
    }
}

/// A stable content fingerprint over every workspace input that can change the
/// OCI guest binaries: dependency lock, workspace manifest, shared core code,
/// guest code, and this build recipe. Host-only CLI edits are excluded.
///
/// Memoized for the lifetime of the process. Nine call sites across the boot
/// path ask for this, and a single `machine run` on a source checkout was
/// answering it **six times** — six walks over 416 files and ~7.2 MB, ~2500
/// file opens, for a value that cannot differ between them.
///
/// Process lifetime is the right scope because `mvmctl` is one-shot: every
/// caller runs inside a single command, within a few hundred milliseconds of
/// the others. A source tree edited inside that window would already produce
/// disagreeing answers at different call sites today, and disagreement is
/// worse than staleness — one leg would rebuild against a fingerprint another
/// leg had already recorded. The memo makes the answer consistent as well as
/// cheap. Anything long-running that later wants change detection needs a
/// watcher, not a repeated full-tree hash.
pub fn guest_source_fingerprint(workspace_root: &Path) -> Result<String, GuestAgentBuildError> {
    guest_source_fingerprint_with(workspace_root, Freshness::Memoized)
}

/// [`guest_source_fingerprint`], or a new walk when `freshness` asks for one.
pub fn guest_source_fingerprint_with(
    workspace_root: &Path,
    freshness: Freshness,
) -> Result<String, GuestAgentBuildError> {
    memoized_fingerprint(
        &GUEST_SOURCE_FINGERPRINTS,
        &crate::source_stamp::Fingerprint {
            kind: "guest-source",
            roots: GUEST_SOURCE_INPUTS,
        },
        workspace_root,
        freshness,
        compute_guest_source_fingerprint,
    )
}

/// A content fingerprint over the inputs to `libmvm_host_services.so` — the
/// SDK sidecar's cdylib, and the one file in that image a source change can
/// alter.
///
/// Separate from [`guest_source_fingerprint`] because the input sets differ:
/// the cdylib is `mvm-sdk`'s `[lib]` target, which the guest-binary set does
/// not build, while the shared crates underneath it are common to both. Folding
/// `mvm-sdk` into the guest fingerprint instead would invalidate every cached
/// guest binary on an SDK-only edit, which is a rebuild nobody asked for.
///
/// The sidecar's other members — the glibc loader, `libc.so.6`, `libgcc_s.so.1`
/// — come from nixpkgs and cannot change without the version changing, so they
/// are deliberately not inputs here.
///
/// Memoized for the lifetime of the process, for the reasons
/// [`guest_source_fingerprint`] gives.
pub fn sdk_cdylib_source_fingerprint(
    workspace_root: &Path,
) -> Result<String, GuestAgentBuildError> {
    sdk_cdylib_source_fingerprint_with(workspace_root, Freshness::Memoized)
}

/// [`sdk_cdylib_source_fingerprint`], or a new walk when `freshness` asks for
/// one.
pub fn sdk_cdylib_source_fingerprint_with(
    workspace_root: &Path,
    freshness: Freshness,
) -> Result<String, GuestAgentBuildError> {
    memoized_fingerprint(
        &SDK_CDYLIB_SOURCE_FINGERPRINTS,
        &crate::source_stamp::Fingerprint {
            kind: "sdk-cdylib-source",
            roots: SDK_CDYLIB_SOURCE_INPUTS,
        },
        workspace_root,
        freshness,
        compute_sdk_cdylib_source_fingerprint,
    )
}

fn compute_sdk_cdylib_source_fingerprint(
    workspace_root: &Path,
) -> Result<String, GuestAgentBuildError> {
    let mut hasher = Sha256::new();
    hasher.update(b"mvm-host-services-cdylib-input-v1\0");
    hash_inputs(&mut hasher, workspace_root, SDK_CDYLIB_SOURCE_INPUTS)?;
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
thread_local! {
    static SOURCE_INPUT_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many times this thread has walked a set of fingerprint inputs. Thread
/// scoped so concurrently running tests cannot disturb each other's count.
#[cfg(test)]
pub(crate) fn source_input_walks_on_this_thread() -> usize {
    SOURCE_INPUT_WALKS.with(std::cell::Cell::get)
}

/// Fold each declared input into `hasher`, failing closed on one that is
/// missing. A fingerprint that quietly skipped an absent input would collide
/// with the tree that still has it.
pub(crate) fn hash_inputs(
    hasher: &mut Sha256,
    workspace_root: &Path,
    inputs: &[&str],
) -> Result<(), GuestAgentBuildError> {
    #[cfg(test)]
    SOURCE_INPUT_WALKS.with(|walks| walks.set(walks.get() + 1));
    for rel in inputs {
        let path = workspace_root.join(rel);
        if path.is_dir() {
            hash_dir_recursive(hasher, rel, &path)?;
        } else if path.is_file() {
            hash_file(hasher, rel, &path)?;
        } else {
            return Err(GuestAgentBuildError::OutputMissing(path));
        }
    }
    Ok(())
}

/// The walk itself, split out so the memo above has something to wrap and a
/// test can measure the uncached cost directly.
fn compute_guest_source_fingerprint(workspace_root: &Path) -> Result<String, GuestAgentBuildError> {
    let mut hasher = Sha256::new();
    hasher.update(b"mvm-oci-guest-build-input-v1\0");
    hash_inputs(&mut hasher, workspace_root, GUEST_SOURCE_INPUTS)?;
    Ok(hex::encode(hasher.finalize()))
}

/// Resolve the guest binaries for `(cache_key, arch)`, building + caching them
/// from `workspace_root` on a cache miss. For a source checkout the caller
/// passes a [`source_cache_key`], so a changed guest source misses the cache and
/// rebuilds instead of serving a stale agent. The cross-compile writes to a
/// cache-scoped target dir, never into `workspace_root/target`.
pub fn resolve_or_build_guest_binaries(
    cache_root: &Path,
    cache_key: &str,
    arch: GuestArch,
    workspace_root: &Path,
) -> Result<MvmRuntimeBinaries, GuestAgentBuildError> {
    let layout = GuestAgentLayout::under(cache_root, cache_key, arch);
    if layout.is_complete() {
        return Ok(layout.binaries());
    }
    let _build_lock = acquire_guest_build_lock(&layout.dir, "the guest runtime build")?;
    if layout.is_complete() {
        return Ok(layout.binaries());
    }
    let spec = GuestAgentBuildSpec::new(
        workspace_root.to_path_buf(),
        arch,
        guest_build_target_dir(cache_root, workspace_root),
    );
    let built = build_guest_binaries(&spec)?;
    install_into_cache(
        GuestRuntimeBinaryPaths {
            agent: &built.0,
            netinit: &built.1,
            egress_client: &built.2,
            entrypoint_runner: &built.3,
        },
        cache_root,
        cache_key,
        arch,
    )
}

/// Copy already-built guest binaries into the cache and return the
/// cached paths. Lets a caller that already has the binaries (e.g. a
/// prior guest Cargo build) pre-warm the cache without rebuilding.
pub fn install_into_cache(
    src: GuestRuntimeBinaryPaths<'_>,
    cache_root: &Path,
    cache_key: &str,
    arch: GuestArch,
) -> Result<MvmRuntimeBinaries, GuestAgentBuildError> {
    let layout = GuestAgentLayout::under(cache_root, cache_key, arch);
    let _owner = crate::cache_install::lock_artifact_dir(&layout.dir)?;
    std::fs::create_dir_all(&layout.dir)?;
    let staging = tempfile::tempdir_in(&layout.dir)?;
    let candidates = [
        (src.agent, &layout.agent),
        (src.netinit, &layout.netinit),
        (src.egress_client, &layout.egress_client),
        (src.entrypoint_runner, &layout.entrypoint_runner),
    ];

    // Prepare and verify the whole candidate before touching a valid cached set.
    for (source, target) in candidates {
        let name = target.file_name().expect("cache binary has a filename");
        let staged = staging.path().join(name);
        install_one(source, &staged)?;
        let bytes = std::fs::read(&staged)?;
        crate::guest_elf::validate_static_guest_elf(&bytes, &staged, arch).map_err(|e| {
            GuestAgentBuildError::BuildFailed {
                reason: format!("{}: {e}", target.display()),
            }
        })?;
    }
    for (_, target) in candidates {
        let staged = staging
            .path()
            .join(target.file_name().expect("cache binary has a filename"));
        let bytes = std::fs::read(&staged)?;
        if std::fs::symlink_metadata(target).is_ok_and(|meta| meta.file_type().is_file())
            && std::fs::read(target).is_ok_and(|cached| cached == bytes)
        {
            set_exec(target)?;
        } else {
            // Keep readers' paths present even during an explicit replacement.
            std::fs::rename(staged, target)?;
        }
    }
    Ok(layout.binaries())
}

/// The cached guest binaries if a complete set is already present, else `None`.
/// Lets a caller check the cache without triggering a source-checkout build.
pub fn cached_guest_binaries(
    cache_root: &Path,
    cache_key: &str,
    arch: GuestArch,
) -> Option<MvmRuntimeBinaries> {
    let layout = GuestAgentLayout::under(cache_root, cache_key, arch);
    layout.is_complete().then(|| layout.binaries())
}

/// Resolve the full runtime-overlay guest-binary set for `(version, arch)`,
/// building + caching it from `workspace_root` on a cache miss.
///
/// Crate-private: this is one compile step of the guest-runtime archive
/// (`guest_bins::build_guest_bins`). Every consumer of these binaries reads
/// them from that verified archive instead, so none can drift from it.
pub(crate) fn resolve_or_build_runtime_overlay_guest_binaries(
    cache_root: &Path,
    version: &str,
    arch: GuestArch,
    workspace_root: &Path,
) -> Result<RuntimeOverlayGuestBinaries, GuestAgentBuildError> {
    let fingerprint = runtime_overlay_source_checkout_fingerprint(workspace_root)?;
    let layout = RuntimeOverlayGuestLayout::under(cache_root, version, arch, &fingerprint);
    if layout.is_complete() {
        return Ok(layout.binaries());
    }
    let _build_lock = acquire_guest_build_lock(&layout.dir, "the runtime overlay guest build")?;
    if layout.is_complete() {
        return Ok(layout.binaries());
    }
    build_runtime_overlay_guest_binaries_into_cache(cache_root, &layout, workspace_root, arch)
}

pub fn runtime_overlay_source_checkout_fingerprint(
    workspace_root: &Path,
) -> Result<String, GuestAgentBuildError> {
    guest_source_fingerprint(workspace_root)
}

/// Runtime-overlay binaries built without `mvm-agentd/addons`: the sealed
/// agent and the helpers it launches, none of which may link an async runtime.
pub const RUNTIME_OVERLAY_SEALED_BINS: [&str; 8] = [
    "mvm-guest-agent",
    "mvm-guest-netinit",
    "mvm-seccomp-apply",
    "mvm-display-bridge",
    "mvm-ping",
    "mvm-runner",
    "mvm-exit-report",
    "mvm-mailbox-client",
];

/// Runtime-overlay binaries that need `mvm-agentd/addons`: the async loopback
/// helpers, which are separate processes and never part of the agent.
pub const RUNTIME_OVERLAY_ADDON_BINS: [&str; 2] = ["mvm-egress-client", "mvm-addon-dns"];

/// The feature that gates `mvm-agentd`'s async helper binaries.
pub const MVM_AGENTD_ADDONS_FEATURE: &str = "mvm-agentd/addons";

/// `-p <package>` followed by a `--bin` per name.
pub(crate) fn package_bin_args(package: &str, bins: &[&str]) -> Vec<String> {
    let mut args = vec!["-p".to_string(), package.to_string()];
    for bin in bins {
        args.push("--bin".to_string());
        args.push((*bin).to_string());
    }
    args
}

/// The overlay's two `cargo build` argument lists, sealed bins first.
///
/// Two invocations rather than one because cargo unifies features across
/// everything a single invocation builds: naming an addon bin beside the agent
/// would compile the agent with `addons` too, pulling tokio into the sealed
/// agent's closure. The image recipes build the same way.
fn runtime_overlay_build_args(triple: &str) -> [Vec<String>; 2] {
    let static_build = |selection: Vec<String>| {
        let mut args = vec![
            "build".to_string(),
            "--profile".to_string(),
            GUEST_EXECUTABLE_PROFILE.to_string(),
            "--target".to_string(),
            triple.to_string(),
        ];
        args.extend(selection);
        args
    };
    let mut addons = package_bin_args("mvm-agentd", &RUNTIME_OVERLAY_ADDON_BINS);
    addons.push("--features".to_string());
    addons.push(MVM_AGENTD_ADDONS_FEATURE.to_string());
    [
        static_build(package_bin_args("mvm-agentd", &RUNTIME_OVERLAY_SEALED_BINS)),
        static_build(addons),
    ]
}

fn build_runtime_overlay_guest_binaries_into_cache(
    cache_root: &Path,
    layout: &RuntimeOverlayGuestLayout,
    workspace_root: &Path,
    arch: GuestArch,
) -> Result<RuntimeOverlayGuestBinaries, GuestAgentBuildError> {
    std::fs::create_dir_all(&layout.dir)?;
    let spec = GuestAgentBuildSpec::new(
        workspace_root.to_path_buf(),
        arch,
        guest_build_target_dir(cache_root, workspace_root),
    );
    // Held across both builds and the copies out of the shared output
    // directory, so another guest build cannot replace a binary in between.
    let build_lock = acquire_guest_zigbuild_lock(&spec.target_dir)?;
    for args in runtime_overlay_build_args(spec.target_triple()) {
        run_guest_cargo(&build_lock, &spec, &args, &[])?;
    }
    let output_dir = spec.output_dir();
    install_one(&output_dir.join("mvm-guest-agent"), &layout.agent)?;
    install_one(&output_dir.join("mvm-guest-netinit"), &layout.netinit)?;
    install_one(&output_dir.join("mvm-seccomp-apply"), &layout.seccomp_apply)?;
    install_one(
        &output_dir.join("mvm-display-bridge"),
        &layout.display_bridge,
    )?;
    install_one(&output_dir.join("mvm-ping"), &layout.ping)?;
    install_one(&output_dir.join("mvm-runner"), &layout.runner)?;
    install_one(&output_dir.join("mvm-egress-client"), &layout.egress_client)?;
    install_one(&output_dir.join("mvm-addon-dns"), &layout.addon_dns)?;
    install_one(&output_dir.join("mvm-exit-report"), &layout.exit_report)?;
    install_one(
        &output_dir.join("mvm-mailbox-client"),
        &layout.mailbox_client,
    )?;

    Ok(layout.binaries())
}

/// Run one guest Cargo build with `args`, adding `env` on top of the pinned
/// guest-build environment. The caller holds the shared target-directory lock — the borrow
/// is the proof — for as long as it needs the outputs to stay put.
pub(crate) fn run_guest_cargo(
    _held: &mvm_core::util::atomic_io::FileLock,
    spec: &GuestAgentBuildSpec,
    args: &[String],
    env: &[(String, String)],
) -> Result<(), GuestAgentBuildError> {
    let started = std::time::Instant::now();
    let (cargo, rustc) = zigbuild_tools(spec)?;
    tracing::info!(
        ?args,
        workspace = %spec.workspace_root.display(),
        "cross-compiling guest runtime (first build for this source checkout)"
    );
    let mut cmd = mvm_core::env_hygiene::helper_command(&cargo);
    cmd.args(zigbuild_args_for_output(args))
        .current_dir(&spec.workspace_root);
    apply_zigbuild_env(&mut cmd, spec, rustc.as_deref(), env)?;
    if args.first().is_some_and(|arg| arg == "build") {
        apply_static_musl_linker(&mut cmd, rustc.as_deref(), spec.target_triple())?;
    } else {
        apply_pinned_zig(&mut cmd, spec)?;
    }
    // Cargo inherits stdio. Quiet mode suppresses routine progress while still
    // surfacing compiler errors; the CLI's verbose mode preserves raw output.
    let status = cmd
        .status()
        .map_err(|e| GuestAgentBuildError::BuildFailed {
            reason: format!("spawn `{}`: {e}", cargo.display()),
        })?;
    if status.success() {
        tracing::info!(
            elapsed_ms = started.elapsed().as_millis(),
            "guest runtime build complete"
        );
        return Ok(());
    }
    Err(GuestAgentBuildError::BuildFailed {
        reason: format!(
            "`cargo` args {args:?} exited {:?} (see the streamed build output above)",
            status.code()
        ),
    })
}

#[cfg(test)]
fn write_exec(dst: &Path, bytes: &[u8]) -> Result<(), GuestAgentBuildError> {
    let _ = std::fs::remove_file(dst);
    std::fs::write(dst, bytes)?;
    set_exec(dst)
}

pub(crate) fn install_one(src: &Path, dst: &Path) -> Result<(), GuestAgentBuildError> {
    if !src.is_file() {
        return Err(GuestAgentBuildError::OutputMissing(src.to_path_buf()));
    }
    let _ = std::fs::remove_file(dst);
    std::fs::copy(src, dst)?;
    set_exec(dst)?;
    Ok(())
}

/// The four built guest binary paths, in the order `agent, netinit,
/// egress_client, entrypoint_runner`.
type BuiltGuestBinaries = (PathBuf, PathBuf, PathBuf, PathBuf);

/// Run `cargo build` for the spec, returning the built binary paths.
pub fn build_guest_binaries(
    spec: &GuestAgentBuildSpec,
) -> Result<BuiltGuestBinaries, GuestAgentBuildError> {
    // Reaching here means a guest cross-compile is about to run. A launch
    // measurement that hides a multi-minute build behind a "prepared" label is
    // worthless, so it is recorded at the one site that starts one.
    refuse_toolchain_spawn()?;
    mvm_core::launch_trace::record_image_build();
    let started = std::time::Instant::now();
    let build_lock = acquire_guest_zigbuild_lock(&spec.target_dir)?;
    for argv in [spec.argv(), spec.addons_argv()] {
        run_guest_cargo(&build_lock, spec, &argv[1..], &[])?;
    }
    tracing::info!(
        elapsed_ms = started.elapsed().as_millis(),
        "guest runtime build complete"
    );
    let dir = spec.output_dir();
    let agent = dir.join("mvm-guest-agent");
    let netinit = dir.join("mvm-guest-netinit");
    let egress_client = dir.join("mvm-egress-client");
    let entrypoint_runner = dir.join("mvm-oci-entrypoint");
    for p in [&agent, &netinit, &egress_client, &entrypoint_runner] {
        if !p.is_file() {
            return Err(GuestAgentBuildError::OutputMissing(p.clone()));
        }
    }
    Ok((agent, netinit, egress_client, entrypoint_runner))
}

fn zigbuild_args_for_output(args: &[String]) -> Vec<String> {
    if std::env::var_os(GUEST_BUILD_VERBOSE_ENV).is_some() || args.is_empty() {
        return args.to_vec();
    }
    let mut quiet = Vec::with_capacity(args.len() + 1);
    quiet.push(args[0].clone());
    quiet.push("--quiet".to_string());
    quiet.extend_from_slice(&args[1..]);
    quiet
}

/// The lint allowance every guest build carries. rustc asks the linker for
/// `-Wl,-O1` on an optimized build, and zig's linker answers every link with
/// "ignoring deprecated linker optimization setting '1'", which rustc's
/// `linker_messages` lint reprints as a warning under each of the dozens of
/// guest binaries. That message is zig's, not a problem in the code, so it is
/// allowed here; the workspace's own builds keep the lint on.
///
/// Cargo reads exactly one rustflags source and never merges them, so this
/// allowance cannot ride a separate global source: it is combined with each
/// recipe's own per-target flags into the single encoded source
/// `apply_zigbuild_env` assembles, where nothing can shadow them.
const ZIGBUILD_RUSTFLAGS: &str = "-Alinker-messages";

fn apply_zigbuild_env(
    cmd: &mut std::process::Command,
    spec: &GuestAgentBuildSpec,
    rustc: Option<&Path>,
    env: &[(String, String)],
) -> Result<(), GuestAgentBuildError> {
    if let Some(rustc) = rustc {
        cmd.env("RUSTC", rustc);
    }
    cmd.env("CARGO_TARGET_DIR", &spec.target_dir)
        // These builds are reproducible guest artifacts, not part of the
        // contributor's outer compilation session. Do not inherit a nightly
        // frontend flag or host-global compiler wrapper.
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env_remove("RUSTUP_TOOLCHAIN")
        // Cargo reads exactly one rustflags source and never merges them, so
        // every global source the outer session may have set must be scrubbed
        // here; the single encoded source below is assembled from the lint
        // allowance and the recipe's own per-target flags, where neither can
        // shadow the other.
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");

    cmd.envs(env.iter().map(|(key, value)| (key, value)));
    let mut rustflags = if cmd.get_args().next().is_some_and(|arg| arg == "build") {
        String::new()
    } else {
        ZIGBUILD_RUSTFLAGS.to_string()
    };
    for (key, value) in env {
        if key.starts_with("CARGO_TARGET_") && key.ends_with("_RUSTFLAGS") {
            for flag in value.split_whitespace() {
                if !rustflags.is_empty() {
                    rustflags.push('\x1f');
                }
                rustflags.push_str(flag);
            }
        }
    }
    // An explicit empty value still overrides target rustflags in user Cargo
    // configuration. Leaving this unset would let an unkeyed target-cpu or
    // linker flag change guest bytes while the source cache key stays fixed.
    cmd.env("CARGO_ENCODED_RUSTFLAGS", rustflags);

    // Keep cargo-zigbuild's caches under the guest build root, not a
    // platform-global directory. Plain Cargo ignores these variables.
    let zigbuild_cache_dir = zigbuild_cache_dir(&spec.target_dir);
    let zig_global_cache_dir = zig_global_cache_dir(&spec.target_dir);
    std::fs::create_dir_all(&zigbuild_cache_dir)?;
    std::fs::create_dir_all(&zig_global_cache_dir)?;
    cmd.env("CARGO_ZIGBUILD_CACHE_DIR", zigbuild_cache_dir);
    cmd.env("ZIG_GLOBAL_CACHE_DIR", zig_global_cache_dir);
    Ok(())
}

/// Resolve lld from the same pinned rustc as the guest std, not from PATH.
/// A Cargo target-specific linker does not affect host build scripts or proc macros.
fn apply_static_musl_linker(
    cmd: &mut std::process::Command,
    rustc: Option<&Path>,
    triple: &str,
) -> Result<(), GuestAgentBuildError> {
    let Some(rustc) = rustc else {
        // Explicit cargo is used by command-capture tests.
        return Ok(());
    };
    let output = mvm_core::env_hygiene::helper_command(rustc)
        .args(["--print", "target-libdir"])
        .output()?;
    if !output.status.success() {
        return Err(GuestAgentBuildError::BuildFailed {
            reason: format!("query pinned rustc target-libdir: {:?}", output.status),
        });
    }
    let libdir =
        String::from_utf8(output.stdout).map_err(|e| GuestAgentBuildError::BuildFailed {
            reason: format!("pinned rustc target-libdir is not UTF-8: {e}"),
        })?;
    let linker = Path::new(libdir.trim())
        .parent()
        .ok_or_else(|| GuestAgentBuildError::BuildFailed {
            reason: format!("invalid pinned rustc target-libdir: {libdir:?}"),
        })?
        .join("bin/rust-lld");
    if !linker.is_file() {
        return Err(GuestAgentBuildError::BuildFailed {
            reason: format!("pinned rust-lld missing at {}", linker.display()),
        });
    }
    cmd.env(
        format!(
            "CARGO_TARGET_{}_LINKER",
            triple.to_ascii_uppercase().replace('-', "_")
        ),
        linker,
    );
    Ok(())
}

/// Point cargo-zigbuild at the pinned zig, the way the host-binary payload
/// build does. A spec with an explicit cargo (tests) keeps whatever zig it has.
fn apply_pinned_zig(
    cmd: &mut std::process::Command,
    spec: &GuestAgentBuildSpec,
) -> Result<(), GuestAgentBuildError> {
    if spec.cargo.is_some() {
        return Ok(());
    }
    let build_failed = |reason| GuestAgentBuildError::BuildFailed { reason };
    let pin =
        crate::embed_toolchain::try_read_pinned_zig(&spec.workspace_root).map_err(build_failed)?;
    if let Some(zig) = crate::embed_toolchain::resolve_pinned_zig(&pin).map_err(build_failed)? {
        cmd.env("CARGO_ZIGBUILD_ZIG_PATH", zig);
    }
    Ok(())
}

fn zigbuild_cache_dir(target_dir: &Path) -> PathBuf {
    scoped_tool_cache_dir("cargo-zigbuild", target_dir)
}

fn zig_global_cache_dir(target_dir: &Path) -> PathBuf {
    scoped_tool_cache_dir("zig", target_dir)
}

/// Serialize builds of one cache entry across processes. Another `mvmctl`
/// compiling the same entry is producing exactly what this one needs, so the
/// caller queues behind it with a status line naming it, then re-checks the
/// entry before building anything itself.
pub(crate) fn acquire_guest_build_lock(
    layout_dir: &Path,
    what: &str,
) -> Result<std::fs::File, GuestAgentBuildError> {
    let subject = crate::builder_vm_runtime::LockSubject {
        what,
        remedy: "or stop the process holding it if it is stuck",
    };
    crate::builder_vm_runtime::acquire_lock_waiting(
        &layout_dir.join("build.lock"),
        &subject,
        crate::builder_vm_runtime::LockWait::from_env(),
    )
    .map_err(|e| GuestAgentBuildError::BuildFailed {
        reason: format!("acquire {what} lock: {e}"),
    })
}

fn scoped_tool_cache_dir(tool: &str, target_dir: &Path) -> PathBuf {
    target_dir
        .parent()
        .unwrap_or(target_dir)
        .join("tool-cache")
        .join(tool)
}

pub(crate) fn acquire_guest_zigbuild_lock(
    target_dir: &Path,
) -> Result<mvm_core::util::atomic_io::FileLock, GuestAgentBuildError> {
    mvm_core::util::atomic_io::FileLock::acquire(&scoped_tool_cache_dir(
        "zigbuild-lock",
        target_dir,
    ))
    .map_err(|e| GuestAgentBuildError::BuildFailed {
        reason: format!("acquire guest zigbuild lock: {e:#}"),
    })
}

fn hash_dir_recursive(
    hasher: &mut Sha256,
    prefix: &str,
    dir: &Path,
) -> Result<(), GuestAgentBuildError> {
    let mut entries = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let rel = format!("{prefix}/{name}");
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            hash_dir_recursive(hasher, &rel, &path)?;
        } else if file_type.is_file() {
            hash_file(hasher, &rel, &path)?;
        }
    }
    Ok(())
}

fn hash_file(hasher: &mut Sha256, rel: &str, path: &Path) -> Result<(), GuestAgentBuildError> {
    let bytes = std::fs::read(path)?;
    hasher.update(rel.as_bytes());
    hasher.update(b"\0");
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(b"\0");
    hasher.update(bytes);
    hasher.update(b"\0");
    Ok(())
}

/// Refuse, for a library embedder, any step that runs the Rust toolchain or
/// `curl`. The one choke point every guest-runtime spawn in this crate passes.
pub(crate) fn refuse_toolchain_spawn() -> Result<(), mvm_vmm::host::aux_bin::CliSpawnRefused> {
    mvm_vmm::host::aux_bin::HostProcess::current()
        .refuse_cli_spawn(mvm_vmm::host::aux_bin::CliSpawn::GuestRuntimeToolchain)
}

fn zigbuild_tools(
    spec: &GuestAgentBuildSpec,
) -> Result<(PathBuf, Option<PathBuf>), GuestAgentBuildError> {
    refuse_toolchain_spawn()?;
    if let Some(cargo) = &spec.cargo {
        return Ok((cargo.clone(), None));
    }
    let toolchain = pinned_rust_toolchain(&spec.workspace_root)?;
    let cargo = rustup_tool(&toolchain, "cargo")?;
    let rustc = rustup_tool(&toolchain, "rustc")?;
    Ok((cargo, Some(rustc)))
}

/// Fail fast, naming the fix, when the pinned toolchain lacks a std target the
/// build needs; otherwise cargo reports it minutes later as a missing `core`.
/// A spec with an explicit cargo (tests) has no pinned rustc to ask.
pub(crate) fn ensure_rust_targets(
    spec: &GuestAgentBuildSpec,
    targets: &[&str],
) -> Result<(), GuestAgentBuildError> {
    let (_, Some(rustc)) = zigbuild_tools(spec)? else {
        return Ok(());
    };
    let rustc = rustc.display().to_string();
    let missing: Vec<&str> = targets
        .iter()
        .copied()
        .filter(|target| !crate::embed_toolchain::rustc_has_target(&rustc, target))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let toolchain = pinned_rust_toolchain(&spec.workspace_root)?;
    Err(GuestAgentBuildError::BuildFailed {
        reason: format!(
            "Rust {toolchain} has no std for {}; install the guest targets with \
             `just setup toolchain`, or with `rustup target add {} --toolchain {toolchain}`",
            missing.join(", "),
            guest_rust_targets().join(" "),
        ),
    })
}

fn pinned_rust_toolchain(workspace_root: &Path) -> Result<String, GuestAgentBuildError> {
    let manifest = workspace_root.join("Cargo.toml");
    let contents = std::fs::read_to_string(&manifest)?;
    let value = contents
        .parse::<toml::Value>()
        .map_err(|e| GuestAgentBuildError::BuildFailed {
            reason: format!("parse {}: {e}", manifest.display()),
        })?;
    value
        .get("workspace")
        .and_then(|item| item.get("metadata"))
        .and_then(|item| item.get("mvm"))
        .and_then(|item| item.get("toolchain"))
        .and_then(|item| item.get("rust"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| GuestAgentBuildError::BuildFailed {
            reason: format!(
                "{} is missing workspace.metadata.mvm.toolchain.rust",
                manifest.display()
            ),
        })
}

fn rustup_tool(toolchain: &str, tool: &str) -> Result<PathBuf, GuestAgentBuildError> {
    let output = mvm_core::env_hygiene::helper_command("rustup")
        .args(["which", tool, "--toolchain", toolchain])
        .output()
        .map_err(|e| GuestAgentBuildError::BuildFailed {
            reason: format!("resolve {tool} from Rust {toolchain}: {e}"),
        })?;
    if !output.status.success() {
        let targets = guest_rust_targets().join(" ");
        return Err(GuestAgentBuildError::BuildFailed {
            reason: format!(
                "Rust {toolchain} is required for guest binaries; install it with \
                 `just setup toolchain`, or with `rustup toolchain install {toolchain} \
                 --profile minimal` followed by `rustup target add {targets} \
                 --toolchain {toolchain}`"
            ),
        });
    }
    let path = String::from_utf8(output.stdout)
        .map_err(|e| GuestAgentBuildError::BuildFailed {
            reason: format!("rustup returned a non-UTF-8 {tool} path: {e}"),
        })?
        .trim()
        .to_owned();
    if path.is_empty() {
        return Err(GuestAgentBuildError::BuildFailed {
            reason: format!("rustup returned an empty {tool} path for Rust {toolchain}"),
        });
    }
    Ok(PathBuf::from(path))
}

#[cfg(unix)]
fn set_exec(path: &Path) -> Result<(), GuestAgentBuildError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_exec(_path: &Path) -> Result<(), GuestAgentBuildError> {
    Ok(())
}

/// A minimal static ELF64-LE fixture accepted by the production validator.
#[cfg(any(test, feature = "test-support"))]
pub fn fake_static_elf(arch: GuestArch, tag: &[u8]) -> Vec<u8> {
    let machine: u16 = match arch {
        GuestArch::X86_64 => 0x3E,
        GuestArch::Aarch64 => 0xB7,
    };
    let mut bytes = vec![0u8; 64];
    bytes[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[18..20].copy_from_slice(&machine.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes.extend_from_slice(tag);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_core::util::test_env::TestEnv;

    fn seed_complete_guest_cache(
        cache_root: &Path,
        cache_key: &str,
        arch: GuestArch,
        bytes: &[u8],
    ) {
        let layout = GuestAgentLayout::under(cache_root, cache_key, arch);
        std::fs::create_dir_all(&layout.dir).expect("create guest cache dir");
        for path in [
            &layout.agent,
            &layout.netinit,
            &layout.egress_client,
            &layout.entrypoint_runner,
        ] {
            write_exec(path, bytes).expect("seed guest cache binary");
        }
    }

    /// The cache must not accept an artifact the guest could not execute.
    /// Without this, a wrong-architecture cross-compile is cached under a
    /// key that looks valid and surfaces as a guest that never reaches the
    /// agent.
    #[test]
    fn install_refuses_an_artifact_the_guest_could_not_run() {
        let cache = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        let arch = GuestArch::Aarch64;

        let paths: Vec<std::path::PathBuf> = [
            "mvm-guest-agent",
            "mvm-guest-netinit",
            "mvm-egress-client",
            "mvm-oci-entrypoint",
        ]
        .iter()
        .map(|n| {
            let p = source.path().join(n);
            std::fs::write(&p, fake_static_elf(arch, n.as_bytes())).unwrap();
            p
        })
        .collect();

        let install = |cache_root: &Path| {
            install_into_cache(
                GuestRuntimeBinaryPaths {
                    agent: &paths[0],
                    netinit: &paths[1],
                    egress_client: &paths[2],
                    entrypoint_runner: &paths[3],
                },
                cache_root,
                "test-key",
                arch,
            )
        };

        let installed = install(cache.path()).expect("a valid static set must install");
        let original = std::fs::read(&installed.netinit).unwrap();

        // Now make one artifact the wrong architecture.
        std::fs::write(
            &paths[1],
            fake_static_elf(GuestArch::X86_64, b"mvm-guest-agent"),
        )
        .unwrap();
        let cache2 = tempfile::tempdir().unwrap();
        let err = install(cache2.path()).expect_err("a wrong-arch artifact must be refused");
        assert!(
            err.to_string().contains("agent"),
            "the refusal should name the artifact: {err}"
        );
        assert!(install(cache.path()).is_err());
        assert_eq!(
            std::fs::read(&installed.netinit).unwrap(),
            original,
            "a refused candidate must preserve the previous valid set",
        );

        // And a plain script is not an ELF at all.
        std::fs::write(&paths[1], b"#!/bin/sh\necho hi\n").unwrap();
        let cache3 = tempfile::tempdir().unwrap();
        assert!(
            install(cache3.path()).is_err(),
            "a non-ELF artifact must be refused"
        );
    }

    #[test]
    fn install_paths_then_cached_round_trips() {
        let cache = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        let arch = GuestArch::Aarch64;
        let version = env!("CARGO_PKG_VERSION");

        // Nothing cached yet.
        assert!(cached_guest_binaries(cache.path(), version, arch).is_none());

        let agent = source.path().join("mvm-guest-agent");
        let netinit = source.path().join("mvm-guest-netinit");
        let egress_client = source.path().join("mvm-egress-client");
        let entrypoint_runner = source.path().join("mvm-oci-entrypoint");
        for (path, tag) in [
            (&agent, b"agent".as_slice()),
            (&netinit, b"netinit".as_slice()),
            (&egress_client, b"egress-client".as_slice()),
            (&entrypoint_runner, b"entrypoint-runner".as_slice()),
        ] {
            std::fs::write(path, fake_static_elf(arch, tag)).unwrap();
        }

        // Install artifact paths, then the cache lookup finds them.
        let bins = install_into_cache(
            GuestRuntimeBinaryPaths {
                agent: &agent,
                netinit: &netinit,
                egress_client: &egress_client,
                entrypoint_runner: &entrypoint_runner,
            },
            cache.path(),
            version,
            arch,
        )
        .expect("install artifact paths");
        assert!(bins.agent.is_file());
        assert!(bins.netinit.is_file());
        assert!(bins.egress_client.is_file());
        let layout = GuestAgentLayout::under(cache.path(), version, arch);
        assert!(layout.entrypoint_runner.is_file());
        assert_eq!(
            std::fs::read(&bins.agent).unwrap(),
            fake_static_elf(arch, b"agent")
        );
        assert_eq!(
            std::fs::read(&bins.egress_client).unwrap(),
            fake_static_elf(arch, b"egress-client")
        );
        assert_eq!(
            std::fs::read(&layout.entrypoint_runner).unwrap(),
            fake_static_elf(arch, b"entrypoint-runner")
        );

        let cached = cached_guest_binaries(cache.path(), version, arch).expect("now cached");
        assert_eq!(cached.agent, bins.agent);
        // Executable bit is set on the installed binary.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cached.agent)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0o111, "installed agent must be executable");
        }
    }

    #[test]
    fn musl_triple_per_arch() {
        assert_eq!(
            musl_target_triple(GuestArch::Aarch64),
            "aarch64-unknown-linux-musl"
        );
        assert_eq!(
            musl_target_triple(GuestArch::X86_64),
            "x86_64-unknown-linux-musl"
        );
    }

    #[test]
    fn layout_is_versioned_and_arched() {
        let version = env!("CARGO_PKG_VERSION");
        let l = GuestAgentLayout::under(Path::new("/c"), version, GuestArch::Aarch64);
        let expected_dir = PathBuf::from("/c")
            .join("guest-agent")
            .join(version)
            .join("aarch64");
        assert_eq!(l.dir, expected_dir);
        assert_eq!(l.agent, l.dir.join("mvm-guest-agent"));
        assert_eq!(l.netinit, l.dir.join("mvm-guest-netinit"));
        assert_eq!(l.egress_client, l.dir.join("mvm-egress-client"));
        assert_eq!(l.entrypoint_runner, l.dir.join("mvm-oci-entrypoint"));
    }

    #[test]
    fn build_argv_targets_musl_and_guest_bins() {
        let spec = GuestAgentBuildSpec::new(
            PathBuf::from("/ws"),
            GuestArch::Aarch64,
            PathBuf::from("/cache/guest-agent-build/target"),
        );
        let argv = spec.argv();
        assert_eq!(argv[0], "cargo");
        assert_eq!(argv[1], "build");
        assert!(
            argv.windows(2)
                .any(|pair| pair == ["--profile", GUEST_EXECUTABLE_PROFILE])
        );
        assert_eq!(
            spec.output_dir(),
            spec.target_dir
                .join(spec.target_triple())
                .join(GUEST_EXECUTABLE_PROFILE)
        );
        assert!(argv.contains(&"aarch64-unknown-linux-musl".to_string()));
        let binaries: Vec<&str> = argv
            .windows(2)
            .filter_map(|pair| (pair[0] == "--bin").then_some(pair[1].as_str()))
            .collect();
        assert_eq!(
            binaries,
            vec!["mvm-guest-agent", "mvm-guest-netinit", "mvm-oci-entrypoint",]
        );
        assert!(argv.contains(&"mvm-agentd".to_string()));
        assert!(!argv.contains(&MVM_AGENTD_ADDONS_FEATURE.to_string()));
        let addons = spec.addons_argv();
        assert_eq!(bins_of(&addons), ["mvm-egress-client"]);
        assert_eq!(features_of(&addons), [MVM_AGENTD_ADDONS_FEATURE]);
    }

    #[cfg(unix)]
    #[test]
    fn static_linker_comes_from_pinned_rustc_and_only_sets_the_guest_target() {
        let root = tempfile::tempdir().unwrap();
        let libdir = root.path().join("lib/rustlib/test-host/lib");
        let linker = root.path().join("lib/rustlib/test-host/bin/rust-lld");
        std::fs::create_dir_all(&libdir).unwrap();
        std::fs::create_dir_all(linker.parent().unwrap()).unwrap();
        std::fs::write(&linker, "").unwrap();
        let rustc = root.path().join("rustc");
        write_exec(
            &rustc,
            format!("#!/bin/sh\nprintf '%s\\n' '{}'\n", libdir.display()).as_bytes(),
        )
        .unwrap();
        let mut cmd = std::process::Command::new("cargo");
        cmd.arg("build");
        apply_static_musl_linker(&mut cmd, Some(&rustc), "aarch64-unknown-linux-musl").unwrap();
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(std::ffi::OsStr::new(
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"
            )),
            Some(&Some(linker.as_os_str()))
        );
        assert_eq!(envs.len(), 1, "host and other targets must be untouched");
        std::fs::remove_file(&linker).unwrap();
        let error = apply_static_musl_linker(&mut cmd, Some(&rustc), "aarch64-unknown-linux-musl")
            .unwrap_err();
        assert!(
            error.to_string().contains("pinned rust-lld missing"),
            "{error}"
        );
    }

    fn bins_of(args: &[String]) -> Vec<&str> {
        args.windows(2)
            .filter_map(|pair| (pair[0] == "--bin").then_some(pair[1].as_str()))
            .collect()
    }

    fn features_of(args: &[String]) -> Vec<&str> {
        args.windows(2)
            .filter_map(|pair| (pair[0] == "--features").then_some(pair[1].as_str()))
            .collect()
    }

    /// Cargo unifies features across one invocation, so the sealed agent stays
    /// free of the async runtime only if no invocation that builds it also
    /// enables `addons`. Only the two loopback helpers may get the feature.
    #[test]
    fn only_the_addon_helpers_are_built_with_addons() {
        let [sealed, addons] = runtime_overlay_build_args("x86_64-unknown-linux-musl");
        assert_eq!(
            bins_of(&sealed),
            [
                "mvm-guest-agent",
                "mvm-guest-netinit",
                "mvm-seccomp-apply",
                "mvm-display-bridge",
                "mvm-ping",
                "mvm-runner",
                "mvm-exit-report",
                "mvm-mailbox-client",
            ]
        );
        assert!(features_of(&sealed).is_empty(), "{sealed:?}");
        assert_eq!(bins_of(&addons), ["mvm-egress-client", "mvm-addon-dns"]);
        assert_eq!(features_of(&addons), ["mvm-agentd/addons"]);
        for args in [&sealed, &addons] {
            assert_eq!(
                &args[..5],
                [
                    "build",
                    "--profile",
                    GUEST_EXECUTABLE_PROFILE,
                    "--target",
                    "x86_64-unknown-linux-musl"
                ]
            );
        }
    }

    #[test]
    fn shipped_guest_executable_profile_traps_overflow_and_unwinds() {
        let manifest: toml::Value = include_str!("../../../Cargo.toml").parse().unwrap();
        let profile = &manifest["profile"][GUEST_EXECUTABLE_PROFILE];
        assert_eq!(profile["inherits"].as_str(), Some("release"));
        assert_eq!(profile["opt-level"].as_str(), Some("z"));
        assert_eq!(profile["lto"].as_str(), Some("fat"));
        assert_eq!(profile["codegen-units"].as_integer(), Some(1));
        assert_eq!(profile["overflow-checks"].as_bool(), Some(true));
        assert_eq!(profile["panic"].as_str(), Some("unwind"));
        assert_eq!(
            manifest["profile"]["release"]["overflow-checks"].as_bool(),
            Some(true)
        );
        assert_eq!(
            manifest["profile"]["release-min"]["panic"].as_str(),
            Some("abort")
        );
        let setpriv_recipe = include_str!("../../../nix/packages/mvm-setpriv.nix");
        assert!(
            setpriv_recipe.contains(&format!("buildType = \"{GUEST_EXECUTABLE_PROFILE}\";")),
            "Nix setpriv must select the same static executable profile"
        );
        let initramfs_recipe = include_str!("../../../nix/packages/mvm-guest-agent-static.nix");
        assert!(
            initramfs_recipe.contains("CARGO_PROFILE_RELEASE_PANIC = \"abort\";"),
            "PID 1 must retain its deliberate abort policy"
        );
    }

    #[test]
    fn guest_rust_targets_cover_both_libcs_for_both_arches() {
        assert_eq!(
            guest_rust_targets(),
            [
                "aarch64-unknown-linux-musl",
                "x86_64-unknown-linux-musl",
                "aarch64-unknown-linux-gnu",
                "x86_64-unknown-linux-gnu",
            ]
        );
    }

    #[test]
    fn output_dir_is_cache_scoped_never_the_source_tree() {
        let mut env = TestEnv::new();
        env.set("CARGO_TARGET_DIR", "/tmp/ambient-should-be-ignored");
        let spec = GuestAgentBuildSpec::new(
            PathBuf::from("/ws"),
            GuestArch::Aarch64,
            PathBuf::from("/cache/guest-agent-build/target"),
        );
        assert_eq!(
            spec.output_dir(),
            PathBuf::from(
                "/cache/guest-agent-build/target/aarch64-unknown-linux-musl/guest_executable"
            )
        );
        assert!(!spec.output_dir().starts_with("/ws/target"));
    }

    #[test]
    fn guest_build_output_belongs_to_the_checkout_not_the_home() {
        let checkout = tempfile::tempdir().unwrap();
        let first = guest_build_target_dir(Path::new("/home-a/cache"), checkout.path());
        assert_eq!(
            first,
            checkout.path().join("target").join("mvm-guest-build"),
            "the output lives in the checkout's own target directory"
        );
        assert_eq!(
            first,
            guest_build_target_dir(Path::new("/home-b/cache"), checkout.path()),
            "a second home reuses the same dependency output"
        );
    }

    #[test]
    fn different_worktrees_keep_their_guest_build_output_apart() {
        let one = tempfile::tempdir().unwrap();
        let two = tempfile::tempdir().unwrap();
        assert_ne!(
            guest_build_target_dir(Path::new("/c"), one.path()),
            guest_build_target_dir(Path::new("/c"), two.path())
        );
    }

    #[test]
    fn a_checkout_that_cannot_hold_a_target_dir_falls_back_to_the_per_home_location() {
        let checkout = tempfile::tempdir().unwrap();
        // `target` is a file, so a directory cannot be created beneath it.
        std::fs::write(checkout.path().join("target"), b"not a directory").unwrap();
        let fallback = guest_build_target_dir(Path::new("/c"), checkout.path());
        assert!(
            fallback.starts_with("/c/guest-agent-build/targets"),
            "{fallback:?}"
        );
        assert_eq!(
            fallback,
            guest_build_target_dir(Path::new("/c"), checkout.path()),
            "the fallback is stable across calls"
        );
        assert_ne!(
            fallback,
            guest_build_target_dir(Path::new("/other-home"), checkout.path()),
            "the fallback is per home"
        );
    }

    #[test]
    fn quiet_is_default_and_verbose_preserves_raw_cargo_output() {
        let mut env = TestEnv::new();
        env.remove(GUEST_BUILD_VERBOSE_ENV);
        let args = vec!["zigbuild".to_string(), "--release".to_string()];
        assert_eq!(
            zigbuild_args_for_output(&args),
            ["zigbuild", "--quiet", "--release"]
        );

        env.set(GUEST_BUILD_VERBOSE_ENV, "1");
        assert_eq!(zigbuild_args_for_output(&args), args);
    }

    #[test]
    fn zigbuild_cache_dir_lives_under_guest_build_root() {
        let target_dir = Path::new("/tmp/mvm-cache-root/guest-agent-build/target");
        assert_eq!(
            zigbuild_cache_dir(target_dir),
            scoped_tool_cache_dir("cargo-zigbuild", target_dir)
        );
        assert_eq!(
            zig_global_cache_dir(target_dir),
            scoped_tool_cache_dir("zig", target_dir)
        );
    }

    /// Cargo reads one rustflags source and never merges them, so a global
    /// override would hide the `-crt-static` a musl shared object sets for
    /// itself and cargo would drop the cdylib.
    #[test]
    fn a_musl_cdylib_keeps_its_target_flags_under_the_zigbuild_env() {
        for (arch, so) in [
            (GuestArch::X86_64, "x86_64/lib/musl/libmvm_host_services.so"),
            (
                GuestArch::Aarch64,
                "aarch64/lib/musl/libmvm_host_services.so",
            ),
        ] {
            let build = crate::guest_bins::extras::extra_builds(arch)
                .unwrap()
                .into_iter()
                .find(|b| b.member.path() == so)
                .unwrap_or_else(|| panic!("no build produces {so}"));
            let spec = GuestAgentBuildSpec::new(
                PathBuf::from("/ws"),
                arch,
                std::env::temp_dir().join("mvm-rustflags-precedence-target"),
            );
            let mut cmd = std::process::Command::new("cargo");
            cmd.env("RUSTFLAGS", "-Zthreads=8")
                .env("CARGO_ENCODED_RUSTFLAGS", "-Zthreads=8");
            apply_zigbuild_env(&mut cmd, &spec, None, &build.env).expect("configure zigbuild env");

            let value = |name: &str| {
                cmd.get_envs()
                    .find(|(k, _)| *k == std::ffi::OsStr::new(name))
                    .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
            };
            let target_var = format!(
                "CARGO_TARGET_{}_RUSTFLAGS",
                build.target.to_uppercase().replace('-', "_")
            );
            assert!(
                value(&target_var).is_some_and(|f| f.contains("-C target-feature=-crt-static")),
                "{so}: {target_var} must carry -crt-static"
            );
            let encoded = value("CARGO_ENCODED_RUSTFLAGS")
                .unwrap_or_else(|| panic!("{so}: the one encoded rustflags source must be set"));
            assert!(
                encoded.split('\x1f').any(|flag| flag == ZIGBUILD_RUSTFLAGS),
                "{so}: the lint allowance must ride the encoded source"
            );
            assert!(
                encoded.contains("target-feature=-crt-static"),
                "{so}: the encoded source must carry the recipe's -crt-static"
            );
            for global in ["RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS"] {
                assert_eq!(value(global), None, "{so}: {global} would shadow it");
            }
        }
    }

    #[test]
    fn guest_build_command_keeps_recipe_flags_and_uses_zig_allowance_only_for_zig() {
        use std::ffi::OsStr;

        let tmp = tempfile::tempdir().unwrap();
        for arch in [GuestArch::Aarch64, GuestArch::X86_64] {
            let spec =
                GuestAgentBuildSpec::new(tmp.path().to_path_buf(), arch, tmp.path().join("target"));
            for build in crate::guest_bins::extras::extra_builds(arch).unwrap() {
                let mut cmd = std::process::Command::new("cargo");
                cmd.args(build.args())
                    .env("RUSTFLAGS", "-Zthreads=8")
                    .env("CARGO_ENCODED_RUSTFLAGS", "-Zthreads=8");
                apply_zigbuild_env(
                    &mut cmd,
                    &spec,
                    Some(Path::new("/pinned/rustc")),
                    &build.env,
                )
                .unwrap();
                let path = build.member.path();
                let mut expected = if cmd.get_args().next() == Some(OsStr::new("zigbuild")) {
                    vec![ZIGBUILD_RUSTFLAGS.to_string()]
                } else {
                    Vec::new()
                };
                if path.contains("/lib/musl/") {
                    expected.extend(["-C".to_string(), "target-feature=-crt-static".to_string()]);
                } else if path.contains("/initramfs/") {
                    expected.extend(["-C".to_string(), "target-feature=+crt-static".to_string()]);
                }
                if path.contains("/lib/") && !path.ends_with("/libmvm_host_services.so") {
                    let soname = path.rsplit('/').next().unwrap();
                    expected.extend(["-C".to_string(), format!("link-arg=-Wl,-soname,{soname}")]);
                }
                let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
                let encoded = expected.join("\x1f");
                assert_eq!(
                    envs.get(OsStr::new("CARGO_ENCODED_RUSTFLAGS")),
                    Some(&Some(OsStr::new(&encoded))),
                    "{path}: even empty encoded flags must override unkeyed Cargo configuration"
                );
                assert_eq!(
                    envs.get(OsStr::new("CARGO_BUILD_RUSTFLAGS")),
                    Some(&None),
                    "{path}: a second rustflags source would shadow the merge"
                );
                assert_eq!(envs.get(OsStr::new("RUSTFLAGS")), Some(&None));
                assert_eq!(
                    envs.get(OsStr::new("RUSTC")),
                    Some(&Some(OsStr::new("/pinned/rustc")))
                );
            }
        }
    }

    fn pinned_zig_checkout(zig: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            format!("[workspace.metadata.mvm.toolchain]\nzig = \"{zig}\"\n"),
        )
        .unwrap();
        dir
    }

    #[test]
    fn guest_build_pins_cargo_zigbuild_to_the_resolved_zig() {
        let mut env = TestEnv::new();
        env.set("MVM_EMBED_ZIG", "/pinned/zig");
        let checkout = pinned_zig_checkout("0.0.0-test");
        let spec = GuestAgentBuildSpec::new(
            checkout.path().to_path_buf(),
            GuestArch::Aarch64,
            checkout.path().join("target"),
        );
        let mut cmd = std::process::Command::new("cargo");
        apply_pinned_zig(&mut cmd, &spec).unwrap();
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(std::ffi::OsStr::new("CARGO_ZIGBUILD_ZIG_PATH")),
            Some(&Some(std::ffi::OsStr::new("/pinned/zig")))
        );
    }

    #[test]
    fn guest_build_with_no_pinned_zig_names_the_fix() {
        let mut env = TestEnv::new();
        env.remove("MVM_EMBED_ZIG");
        let home = tempfile::tempdir().unwrap();
        env.set("HOME", home.path());
        env.set("PATH", home.path());
        let checkout = pinned_zig_checkout("0.0.0-test");
        let spec = GuestAgentBuildSpec::new(
            checkout.path().to_path_buf(),
            GuestArch::Aarch64,
            checkout.path().join("target"),
        );
        let mut cmd = std::process::Command::new("cargo");
        let err = apply_pinned_zig(&mut cmd, &spec).unwrap_err().to_string();
        assert!(err.contains("just setup toolchain"), "{err}");
    }

    #[test]
    fn apply_zigbuild_env_exports_explicit_cache_dir() {
        let spec = GuestAgentBuildSpec::new(
            PathBuf::from("/ws"),
            GuestArch::Aarch64,
            PathBuf::from("/tmp/mvm-cache-root/guest-agent-build/target"),
        );
        let mut cmd = std::process::Command::new("cargo");
        cmd.env("RUSTFLAGS", "-Zthreads=8")
            .env("CARGO_ENCODED_RUSTFLAGS", "-Zthreads=8")
            .env("RUSTC_WRAPPER", "outer-rustc-wrapper")
            .env("RUSTUP_TOOLCHAIN", "nightly");
        apply_zigbuild_env(&mut cmd, &spec, Some(Path::new("/pinned/rustc")), &[])
            .expect("configure zigbuild env");

        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .map(|(key, value)| (key.to_os_string(), value.map(std::ffi::OsStr::to_os_string)))
            .collect();
        let expected_zigbuild_cache = scoped_tool_cache_dir(
            "cargo-zigbuild",
            Path::new("/tmp/mvm-cache-root/guest-agent-build/target"),
        );
        let expected_zig_cache = scoped_tool_cache_dir(
            "zig",
            Path::new("/tmp/mvm-cache-root/guest-agent-build/target"),
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("CARGO_ZIGBUILD_CACHE_DIR")),
            Some(&Some(expected_zigbuild_cache.into_os_string()))
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("ZIG_GLOBAL_CACHE_DIR")),
            Some(&Some(expected_zig_cache.into_os_string()))
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("CARGO_TARGET_DIR")),
            Some(&Some(std::ffi::OsString::from(
                "/tmp/mvm-cache-root/guest-agent-build/target"
            )))
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("RUSTC")),
            Some(&Some(std::ffi::OsString::from("/pinned/rustc")))
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("RUSTC_WRAPPER")),
            Some(&Some(std::ffi::OsString::new()))
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("RUSTC_WORKSPACE_WRAPPER")),
            Some(&Some(std::ffi::OsString::new()))
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("CARGO_ENCODED_RUSTFLAGS")),
            Some(&Some(std::ffi::OsString::from("-Alinker-messages"))),
            "the guest build carries only the flag that silences zig's linker notice, not the outer session's"
        );
        // A second rustflags source would replace a target's own flags, such
        // as the `-crt-static` a musl shared object needs: cargo reads one
        // source and never merges. The encoded source itself is re-set below
        // from the allowance, so the outer session's value cannot leak through
        // it either.
        for removed in ["RUSTUP_TOOLCHAIN", "RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS"] {
            assert_eq!(
                envs.get(std::ffi::OsStr::new(removed)),
                Some(&None),
                "{removed} must not leak into the pinned guest build"
            );
        }
    }

    #[test]
    fn plain_cargo_preserves_static_recipe_flags_without_zig_linker_allowance() {
        let root = tempfile::tempdir().unwrap();
        let spec = GuestAgentBuildSpec::new(
            PathBuf::from("/ws"),
            GuestArch::Aarch64,
            root.path().join("target"),
        );
        let mut cmd = std::process::Command::new("cargo");
        cmd.arg("build");
        let flags = [(
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS".to_string(),
            "-C target-feature=+crt-static".to_string(),
        )];
        apply_zigbuild_env(&mut cmd, &spec, None, &flags).unwrap();
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(std::ffi::OsStr::new("CARGO_ENCODED_RUSTFLAGS")),
            Some(&Some(std::ffi::OsStr::new(
                "-C\x1ftarget-feature=+crt-static"
            )))
        );
    }

    #[test]
    fn reads_the_guest_rust_pin_from_workspace_metadata() {
        let workspace = tempfile::tempdir().expect("workspace tempdir");
        std::fs::write(
            workspace.path().join("Cargo.toml"),
            r#"
[workspace.metadata.mvm.toolchain]
rust = "1.91.1"
"#,
        )
        .expect("write workspace manifest");

        assert_eq!(
            pinned_rust_toolchain(workspace.path()).expect("read embedded Rust pin"),
            "1.91.1"
        );
    }

    #[test]
    fn missing_guest_rust_pin_is_rejected() {
        let workspace = tempfile::tempdir().expect("workspace tempdir");
        std::fs::write(workspace.path().join("Cargo.toml"), "[workspace]\n")
            .expect("write workspace manifest");

        let error = pinned_rust_toolchain(workspace.path())
            .expect_err("workspace without a Rust pin must fail");
        assert!(error.to_string().contains("toolchain.rust"));
    }

    #[test]
    fn install_and_resolve_round_trips_from_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let version = env!("CARGO_PKG_VERSION");
        let agent_src = tmp.path().join("a");
        let netinit_src = tmp.path().join("n");
        let egress_client_src = tmp.path().join("e");
        let entrypoint_runner_src = tmp.path().join("r");
        // Must match the arch this test installs under, not the build host:
        // `install_into_cache` validates each artifact against the arch it is
        // cached for. Using `GuestArch::host()` here passed on an arm64 macOS
        // developer machine and failed on x86_64 Linux CI, where the fixtures
        // were x86_64 but the install arch is aarch64.
        let elf_arch = GuestArch::Aarch64;
        for (path, tag) in [
            (&agent_src, b"AGENT".as_slice()),
            (&netinit_src, b"NETINIT".as_slice()),
            (&egress_client_src, b"EGRESS".as_slice()),
            (&entrypoint_runner_src, b"RUNNER".as_slice()),
        ] {
            std::fs::write(path, fake_static_elf(elf_arch, tag)).unwrap();
        }
        let cache = tmp.path().join("cache");

        let installed = install_into_cache(
            GuestRuntimeBinaryPaths {
                agent: &agent_src,
                netinit: &netinit_src,
                egress_client: &egress_client_src,
                entrypoint_runner: &entrypoint_runner_src,
            },
            &cache,
            version,
            GuestArch::Aarch64,
        )
        .expect("install");
        assert_eq!(
            std::fs::read(&installed.agent).unwrap(),
            fake_static_elf(elf_arch, b"AGENT")
        );
        assert_eq!(
            std::fs::read(&installed.egress_client).unwrap(),
            fake_static_elf(elf_arch, b"EGRESS")
        );
        let layout = GuestAgentLayout::under(&cache, version, GuestArch::Aarch64);
        assert_eq!(
            std::fs::read(&layout.entrypoint_runner).unwrap(),
            fake_static_elf(elf_arch, b"RUNNER")
        );

        // A subsequent resolve hits the cache and never builds (the
        // workspace path is bogus; if it built it would fail).
        let resolved = resolve_or_build_guest_binaries(
            &cache,
            version,
            GuestArch::Aarch64,
            Path::new("/nonexistent-workspace"),
        )
        .expect("resolve from cache");
        assert_eq!(resolved, installed);
    }

    #[test]
    fn install_rejects_missing_source() {
        let tmp = tempfile::tempdir().unwrap();
        let version = env!("CARGO_PKG_VERSION");
        let err = install_into_cache(
            GuestRuntimeBinaryPaths {
                agent: &tmp.path().join("missing-agent"),
                netinit: &tmp.path().join("missing-netinit"),
                egress_client: &tmp.path().join("missing-egress-client"),
                entrypoint_runner: &tmp.path().join("missing-entrypoint-runner"),
            },
            &tmp.path().join("cache"),
            version,
            GuestArch::Aarch64,
        )
        .unwrap_err();
        assert!(matches!(err, GuestAgentBuildError::OutputMissing(_)));
    }

    /// Build a minimal fake source checkout under `root`: a workspace `Cargo.toml`
    /// plus a `crates/mvm-agentd/{Cargo.toml,src/main.rs}` carrying `agent_body`.
    fn make_fake_checkout(root: &Path, agent_body: &str) {
        std::fs::create_dir_all(root.join("crates/mvm-contract/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/mvm-core/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/mvm-agentd/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/mvm-setpriv/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/mvm-build/src")).unwrap();
        std::fs::write(root.join("Cargo.lock"), b"version = 4\n").unwrap();
        std::fs::write(root.join("Cargo.toml"), b"[workspace]\n").unwrap();
        std::fs::write(root.join("crates/mvm-contract/Cargo.toml"), b"[package]\n").unwrap();
        std::fs::write(
            root.join("crates/mvm-contract/src/lib.rs"),
            b"pub fn wire() {}\n",
        )
        .unwrap();
        std::fs::write(root.join("crates/mvm-core/Cargo.toml"), b"[package]\n").unwrap();
        std::fs::write(
            root.join("crates/mvm-core/src/lib.rs"),
            b"pub fn core() {}\n",
        )
        .unwrap();
        std::fs::write(root.join("crates/mvm-agentd/Cargo.toml"), b"[package]\n").unwrap();
        std::fs::write(root.join("crates/mvm-agentd/src/main.rs"), agent_body).unwrap();
        std::fs::write(root.join("crates/mvm-setpriv/Cargo.toml"), b"[package]\n").unwrap();
        std::fs::write(
            root.join("crates/mvm-setpriv/src/lib.rs"),
            b"pub fn drop_privileges() {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/mvm-build/src/guest_agent_build.rs"),
            b"pub fn recipe() {}\n",
        )
        .unwrap();
    }

    #[test]
    fn is_source_workspace_root_requires_guest_crate_and_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        // Empty dir is not a workspace root.
        assert!(!is_source_workspace_root(tmp.path()));
        make_fake_checkout(tmp.path(), "fn main() {}");
        assert!(is_source_workspace_root(tmp.path()));
    }

    #[test]
    fn source_workspace_from_walks_up_to_root() {
        let tmp = tempfile::tempdir().unwrap();
        make_fake_checkout(tmp.path(), "fn main() {}");
        // Canonicalize: tempdir on macOS is under a `/var → /private/var` symlink.
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        // From a nested subdir the walk finds the root.
        let nested = root.join("crates/mvm-agentd/src");
        assert_eq!(source_workspace_from(&nested), Some(root.clone()));
        // From the root itself, the root.
        assert_eq!(source_workspace_from(&root), Some(root));
    }

    #[test]
    fn source_workspace_from_none_for_non_checkout() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(source_workspace_from(tmp.path()), None);
    }

    #[test]
    #[cfg(not(feature = "release-channel"))]
    fn detect_source_workspace_resolves_this_repo() {
        let ws = detect_source_workspace().expect("this is a source checkout");
        assert!(ws.join("crates/mvm-agentd").is_dir());
        assert!(ws.join("Cargo.toml").is_file());
    }

    /// The OCI guest set and the guest-runtime archive resolve one checkout:
    /// the override when set, otherwise the compiled-from tree. Neither reads
    /// the shell's current directory.
    #[test]
    #[cfg(not(feature = "release-channel"))]
    fn the_oci_guest_set_and_the_archive_resolve_the_same_checkout() {
        let mut env = TestEnv::new();
        env.remove(crate::image_source::GUEST_RUNTIME_SOURCE_ROOT_ENV);
        assert_eq!(
            detect_source_workspace(),
            crate::image_source::guest_runtime_source_checkout()
        );
        let other = tempfile::tempdir().unwrap();
        make_fake_checkout(other.path(), "fn main() { /* another checkout */ }");
        env.set(
            crate::image_source::GUEST_RUNTIME_SOURCE_ROOT_ENV,
            other.path(),
        );
        assert_eq!(detect_source_workspace().as_deref(), Some(other.path()));
        assert_eq!(
            detect_source_workspace(),
            crate::image_source::guest_runtime_source_checkout()
        );
    }

    #[test]
    #[cfg(not(feature = "release-channel"))]
    fn checkout_presence_does_not_select_source_guest_binaries_without_opt_in() {
        let mut env = TestEnv::new();
        env.remove(crate::artifact_acquisition::RUNTIME_OVERLAY_ACQUIRE_MODE_ENV);
        assert!(matches!(
            guest_binary_source().expect("default guest source"),
            GuestBinarySource::EmbeddedVersion { .. }
        ));

        env.set(
            crate::artifact_acquisition::RUNTIME_OVERLAY_ACQUIRE_MODE_ENV,
            "build",
        );
        assert!(matches!(
            guest_binary_source().expect("explicit source guest runtime"),
            GuestBinarySource::SourceCheckout { .. }
        ));
    }

    #[test]
    fn fingerprint_changes_with_guest_source_and_is_stable() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let c = tempfile::tempdir().unwrap();
        make_fake_checkout(a.path(), "fn main() { println!(\"v1\"); }");
        make_fake_checkout(b.path(), "fn main() { println!(\"v2\"); }");
        make_fake_checkout(c.path(), "fn main() { println!(\"v1\"); }");

        let fa = guest_source_fingerprint(a.path()).unwrap();
        let fb = guest_source_fingerprint(b.path()).unwrap();
        let fc = guest_source_fingerprint(c.path()).unwrap();
        // A changed guest source yields a different fingerprint.
        assert_ne!(fa, fb, "source edit must change the fingerprint");
        // Identical source yields an identical fingerprint (a real cache hit).
        assert_eq!(fa, fc, "identical source must fingerprint identically");
        // The digest is lowercase hex.
        assert_eq!(fa.len(), 64);
        assert!(fa.bytes().all(|x| x.is_ascii_hexdigit()));
    }

    /// Six call sites on one `machine run` asked for this fingerprint, each
    /// walking 416 files. The memo makes the second and later asks free — and
    /// its cost is staleness within the process, asserted here rather than left
    /// for someone to discover.
    #[test]
    fn the_fingerprint_is_computed_once_per_workspace_per_process() {
        let dir = tempfile::tempdir().unwrap();
        make_fake_checkout(dir.path(), "fn main() { println!(\"v1\"); }");

        let first = guest_source_fingerprint(dir.path()).unwrap();

        // Edit a declared input. The uncached walk must see it — otherwise this
        // test would pass with a mutation that never happened.
        std::fs::write(
            dir.path().join("crates/mvm-agentd/src/main.rs"),
            "fn main() { println!(\"v2\"); }",
        )
        .unwrap();
        assert_ne!(
            compute_guest_source_fingerprint(dir.path()).unwrap(),
            first,
            "the uncached walk must see the edit, or this test proves nothing"
        );

        // The memoized entry is what every later caller in this process gets.
        assert_eq!(
            guest_source_fingerprint(dir.path()).unwrap(),
            first,
            "a second ask in the same process must not re-walk the tree"
        );
    }

    /// Every launch is a new process, so the memo above never helps the next
    /// one. A later process reuses the answer an earlier one recorded for the
    /// same, settled tree, without walking it, and any edit to an input is
    /// seen before a record could be reused.
    #[test]
    #[cfg(unix)]
    fn a_later_process_reuses_a_recorded_fingerprint_until_an_input_changes() {
        let dir = tempfile::tempdir().unwrap();
        let records = tempfile::tempdir().unwrap();
        make_fake_checkout(dir.path(), "fn main() { println!(\"v1\"); }");
        crate::source_stamp::record_fingerprints_in(Some(records.path().to_path_buf()));
        // A stamp vouches only for entries older than the settle window.
        std::thread::sleep(crate::source_stamp::SETTLE + std::time::Duration::from_millis(200));
        let as_a_new_process = || {
            GUEST_SOURCE_FINGERPRINTS.remove(&dir.path().to_path_buf());
            guest_source_fingerprint(dir.path()).unwrap()
        };

        let first = as_a_new_process();
        let walks = source_input_walks_on_this_thread();
        assert_eq!(as_a_new_process(), first);
        assert_eq!(
            source_input_walks_on_this_thread(),
            walks,
            "the second process answers from the record without walking"
        );

        // Same length as before, so only the bytes and timestamps move.
        std::fs::write(
            dir.path().join("crates/mvm-agentd/src/main.rs"),
            "fn main() { println!(\"v2\"); }",
        )
        .unwrap();
        let after_edit = as_a_new_process();
        crate::source_stamp::record_fingerprints_in(None);
        assert_ne!(after_edit, first, "an edited input must reach the answer");
        assert_eq!(
            after_edit,
            compute_guest_source_fingerprint(dir.path()).unwrap()
        );
    }

    #[test]
    fn fingerprint_fails_closed_when_a_declared_input_is_missing() {
        let tmp = tempfile::tempdir().unwrap();
        make_fake_checkout(tmp.path(), "fn main() {}");
        std::fs::remove_file(tmp.path().join("Cargo.lock")).unwrap();

        assert!(matches!(
            guest_source_fingerprint(tmp.path()),
            Err(GuestAgentBuildError::OutputMissing(path))
                if path == tmp.path().join("Cargo.lock")
        ));
    }

    #[test]
    fn source_cache_key_is_src_prefixed() {
        let tmp = tempfile::tempdir().unwrap();
        make_fake_checkout(tmp.path(), "fn main() {}");
        let key = source_cache_key(tmp.path()).unwrap();
        assert!(key.starts_with("src-"), "key must be src-prefixed: {key}");
    }

    #[test]
    fn source_build_never_hits_a_stale_version_arch_cache() {
        // Reproduces the bug: a prior shipped-binary run populated the version+arch
        // cache with a STALE agent. A contributor's source checkout keys the cache
        // on the guest source content instead, so its lookup targets a different
        // dir and can never be served that stale entry.
        let cache = tempfile::tempdir().unwrap();
        let arch = GuestArch::Aarch64;
        let version = env!("CARGO_PKG_VERSION");

        // Populate the version+arch compatibility cache.
        seed_complete_guest_cache(cache.path(), version, arch, b"STALE");
        assert!(
            cached_guest_binaries(cache.path(), version, arch).is_some(),
            "version+arch cache is populated (stale)"
        );

        // A source checkout resolves to a src-fingerprint key, whose cache dir is
        // empty — no stale hit.
        let ws = tempfile::tempdir().unwrap();
        make_fake_checkout(ws.path(), "fn main() { /* edited */ }");
        let key = source_cache_key(ws.path()).unwrap();
        assert_ne!(key, version, "source key must differ from the version key");
        assert!(
            cached_guest_binaries(cache.path(), &key, arch).is_none(),
            "source-keyed lookup must not return the stale version+arch entry"
        );

        // And an edit produces yet another distinct key — never colliding.
        let ws2 = tempfile::tempdir().unwrap();
        make_fake_checkout(ws2.path(), "fn main() { /* different edit */ }");
        let key2 = source_cache_key(ws2.path()).unwrap();
        assert_ne!(key, key2, "distinct guest sources yield distinct keys");
    }

    #[test]
    fn runtime_overlay_layout_is_versioned_and_arched() {
        let layout =
            RuntimeOverlayGuestLayout::under(Path::new("/c"), "1.2.3", GuestArch::X86_64, "abc123");
        assert_eq!(
            layout.dir,
            PathBuf::from("/c/runtime-overlay-bins/1.2.3/x86_64/abc123")
        );
        assert_eq!(layout.agent, layout.dir.join("agent"));
        assert_eq!(layout.netinit, layout.dir.join("netinit"));
        assert_eq!(layout.seccomp_apply, layout.dir.join("seccomp-apply"));
        assert_eq!(layout.runner, layout.dir.join("runner"));
        assert_eq!(layout.egress_client, layout.dir.join("egress-client"));
        assert_eq!(layout.addon_dns, layout.dir.join("addon-dns"));
        assert_eq!(layout.exit_report, layout.dir.join("exit-report"));
        assert_eq!(layout.mailbox_client, layout.dir.join("mailbox-client"));
    }

    #[test]
    fn guest_build_fingerprint_changes_when_shared_guest_dependency_changes() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = tmp.path();
        make_fake_checkout(root, "pub fn guest() {}\n");
        std::fs::create_dir_all(root.join("crates/mvm-cli/src")).expect("mkdir mvm-cli src");
        std::fs::write(
            root.join("crates/mvm-cli/src/lib.rs"),
            "pub fn host_only() {}\n",
        )
        .expect("write host-only src");

        // Against the uncached walk: what this pins is that `mvm-contract/src`
        // is one of the fingerprint's declared inputs, not how often the answer
        // is recomputed. The public entry memoizes per process, so asking it
        // twice about one path measures the memo instead of the input set.
        // `the_fingerprint_is_computed_once_per_workspace_per_process` covers
        // the memo itself.
        let before = compute_guest_source_fingerprint(root).expect("fingerprint before");
        std::fs::write(
            root.join("crates/mvm-contract/src/lib.rs"),
            "pub fn wire() { println!(\"changed\"); }\n",
        )
        .expect("rewrite mvm-contract src");
        let after = compute_guest_source_fingerprint(root).expect("fingerprint after");

        assert_ne!(before, after);
    }

    /// The guest agent and the host-services cdylib both link `mvm-setpriv`,
    /// so a setpriv-only edit changes the bytes of each. A fingerprint that
    /// missed it would keep serving the cached agent and adopt a published
    /// sidecar built without the edit.
    #[test]
    fn both_fingerprints_change_when_setpriv_changes() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = tmp.path();
        make_fake_checkout(root, "pub fn guest() {}\n");
        std::fs::create_dir_all(root.join("crates/mvm-host-services/src")).expect("mkdir");
        std::fs::write(
            root.join("crates/mvm-host-services/Cargo.toml"),
            "[package]\n",
        )
        .expect("write host-services manifest");
        std::fs::write(
            root.join("crates/mvm-host-services/src/lib.rs"),
            "pub fn call() {}\n",
        )
        .expect("write host-services src");

        let guest_before = compute_guest_source_fingerprint(root).expect("guest before");
        let cdylib_before = compute_sdk_cdylib_source_fingerprint(root).expect("cdylib before");
        std::fs::write(
            root.join("crates/mvm-setpriv/src/lib.rs"),
            "pub fn drop_privileges() { /* narrower */ }\n",
        )
        .expect("rewrite setpriv src");

        assert_ne!(
            guest_before,
            compute_guest_source_fingerprint(root).expect("guest after")
        );
        assert_ne!(
            cdylib_before,
            compute_sdk_cdylib_source_fingerprint(root).expect("cdylib after")
        );
    }

    #[test]
    fn runtime_overlay_source_fingerprint_ignores_host_only_files() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = tmp.path();
        make_fake_checkout(root, "pub fn guest() {}\n");
        std::fs::create_dir_all(root.join("crates/mvm-cli/src")).expect("mkdir mvm-cli src");
        std::fs::write(
            root.join("crates/mvm-cli/src/lib.rs"),
            "pub fn host_only() {}\n",
        )
        .expect("write host-only src");

        let before = runtime_overlay_source_checkout_fingerprint(root).expect("fingerprint before");
        std::fs::write(
            root.join("crates/mvm-cli/src/lib.rs"),
            "pub fn host_only() { println!(\"host-only change\"); }\n",
        )
        .expect("rewrite host-only src");
        let after = runtime_overlay_source_checkout_fingerprint(root).expect("fingerprint after");

        assert_eq!(before, after);
    }
}
