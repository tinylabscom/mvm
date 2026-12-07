//! Integration tests for the repo-root `install.sh` and its uninstall option. Serves
//! fake release assets over a loopback HTTP server and drives the scripts with
//! their documented env overrides, always against a temporary install dir,
//! library dir, `HOME` and `MVM_HOME`.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;

const MAX_REQUEST_HEADER_BYTES: usize = 8 * 1024;

fn read_request_path(reader: &mut impl Read) -> std::io::Result<Option<String>> {
    let mut request = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];

    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        if request.len().saturating_add(read) > MAX_REQUEST_HEADER_BYTES {
            return Ok(None);
        }
        request.extend_from_slice(&chunk[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }

    if !request.windows(4).any(|window| window == b"\r\n\r\n") {
        return Ok(None);
    }

    let request = String::from_utf8_lossy(&request);
    let mut fields = request
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace();
    let method = fields.next();
    let path = fields.next();
    let version = fields.next();
    if method != Some("GET") || version.is_none() || fields.next().is_some() {
        return Ok(None);
    }
    Ok(path.map(str::to_owned))
}

fn host_target() -> &'static str {
    if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_arch = "x86_64", target_os = "macos")) {
        "x86_64-apple-darwin"
    } else if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        "x86_64-unknown-linux-gnu"
    } else {
        "aarch64-unknown-linux-gnu"
    }
}

use mvm_contract::hash::sha256_hex;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn baked_version() -> String {
    std::fs::read_to_string(repo_root().join("install.sh"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("DEFAULT_VERSION=\"")?.strip_suffix('"'))
        .expect("install.sh must carry a DEFAULT_VERSION sentinel")
        .to_owned()
}

/// The host binaries `release.yml` requires in the archive for `target`, read
/// from the workflow itself so this list cannot drift from the release job.
///
/// The job assigns a base `REQUIRED_HOSTBINS="..."` and, inside an
/// `apple-darwin` conditional, appends to it with
/// `REQUIRED_HOSTBINS="${REQUIRED_HOSTBINS} ..."`.
fn required_hostbins(target: &str) -> Vec<String> {
    let workflow = std::fs::read_to_string(repo_root().join(".github/workflows/release.yml"))
        .expect("read release.yml");
    let lines: Vec<&str> = workflow.lines().collect();
    let mut base = Vec::new();
    let mut darwin = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let Some(value) = line
            .trim()
            .strip_prefix("REQUIRED_HOSTBINS=\"")
            .and_then(|rest| rest.strip_suffix('"'))
        else {
            continue;
        };
        let names = value
            .split_whitespace()
            .filter(|word| *word != "${REQUIRED_HOSTBINS}")
            .map(str::to_owned);
        let appended = value.starts_with("${REQUIRED_HOSTBINS}");
        let under_darwin = index
            .checked_sub(1)
            .and_then(|previous| lines.get(previous))
            .is_some_and(|previous| previous.contains("apple-darwin"));
        match (appended, under_darwin) {
            (false, false) => base.extend(names),
            (true, true) => darwin.extend(names),
            _ => panic!("unrecognised REQUIRED_HOSTBINS assignment in release.yml: {line}"),
        }
    }
    assert!(
        base.len() >= 5,
        "release.yml's REQUIRED_HOSTBINS parsed to {base:?}; the parser no longer matches the workflow"
    );
    assert!(
        !darwin.is_empty(),
        "release.yml's darwin REQUIRED_HOSTBINS addition was not found"
    );
    if target.ends_with("apple-darwin") {
        base.extend(darwin);
    }
    base
}

/// A shell stub `mvmctl` that reports `version` and records its argv to
/// `$MVM_TEST_INVOCATION_LOG` (default /dev/null) so a test can assert which
/// commands install.sh ran. Its `backend detect --plain` answers
/// `$MVM_TEST_BACKEND_DETECT` — the caller sets it to the host's real
/// install-time default so fixture and assertions read one source.
fn stub_mvmctl(version: &str) -> String {
    format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${{MVM_TEST_INVOCATION_LOG:-/dev/null}}\"\ncase \"$*\" in\n  'env verify-release --help') echo 'Usage: mvmctl env verify-release --tag <TAG> <ARCHIVE>'; exit 0 ;;\n  'env verify-release '*) exit 0 ;;\n  'backend detect --plain') printf '%s\\n' \"$MVM_TEST_BACKEND_DETECT\"; exit 0 ;;\nesac\necho 'mvmctl {version}'\n"
    )
}

/// The backend the table-backed installer auto-selects on this host, computed
/// by the real component table so tests never carry a second answer.
fn host_install_default() -> String {
    let host = mvm_cli::host_binaries::backend_components::live_host()
        .expect("the test host has a release target");
    mvm_cli::host_binaries::backend_components::detect_install_default_for(&host)
        .expect("the test host has an install default")
        .as_str()
        .to_owned()
}

fn stub_cosign() -> Vec<u8> {
    b"#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${MVM_TEST_INVOCATION_LOG:-/dev/null}\"\nexit 0\n"
        .to_vec()
}

fn cosign_asset() -> &'static str {
    match host_target() {
        "aarch64-apple-darwin" => "cosign-darwin-arm64",
        "x86_64-unknown-linux-gnu" => "cosign-linux-amd64",
        "aarch64-unknown-linux-gnu" => "cosign-linux-arm64",
        target => panic!("no bootstrap cosign fixture for {target}"),
    }
}

/// Where a fake release places its entitlement profiles. Real releases through
/// v0.17.0 shipped `Resources`; install.sh has always written `Assets` itself.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EntitlementsLayout {
    Assets,
    #[cfg(target_os = "macos")]
    Resources,
    /// Distinct content in each location, so a test can tell which one won.
    #[cfg(target_os = "macos")]
    Both,
    #[cfg(target_os = "macos")]
    Missing,
    /// mvmctl has its normal assets/ profile; mvm-supervisor.entitlements is
    /// at neither location, isolating the supervisor's already-entitled /
    /// builtin-fallback path from mvmctl's own signing.
    #[cfg(target_os = "macos")]
    SupervisorMissing,
}

const MVMCTL_ENTITLEMENTS: &[u8] = b"<plist><key>com.apple.security.virtualization</key></plist>\n";
const SUPERVISOR_ENTITLEMENTS: &[u8] = b"<plist><key>com.apple.security.hypervisor</key></plist>\n";
/// Stands in for the pinned Firecracker binary a Linux release stages.
const FIRECRACKER_FIXTURE: &[u8] = b"\x7fELF fixture firecracker\n";
// Only ever written under resources/ in a release that also carries the real
// profile under assets/, so a test can assert assets/ won without inspecting
// the fake codesign log.
#[cfg(target_os = "macos")]
const MVMCTL_ENTITLEMENTS_RESOURCES_DECOY: &[u8] =
    b"<plist><key>decoy-should-not-be-installed-mvmctl</key></plist>\n";
#[cfg(target_os = "macos")]
const SUPERVISOR_ENTITLEMENTS_RESOURCES_DECOY: &[u8] =
    b"<plist><key>decoy-should-not-be-installed-supervisor</key></plist>\n";
// A well-formed plist, unlike MVMCTL_ENTITLEMENTS above: the already-entitled
// tests drive real codesign end to end (fake_codesign only logs args and
// never parses them), and real codesign refuses to sign with an entitlements
// file it cannot parse as a plist.
#[cfg(target_os = "macos")]
const VALID_MVMCTL_ENTITLEMENTS_PLIST: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
    <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
    <plist version=\"1.0\"><dict><key>com.apple.security.virtualization</key><true/></dict></plist>\n";

/// A release-shaped archive: `mvmctl`, host binaries and entitlement assets.
struct Release {
    version: String,
    mvmctl: String,
    hostbins: Vec<String>,
    entitlements: EntitlementsLayout,
    publish_bundle: bool,
    /// Raw bytes for a named hostbin, overriding the auto-generated shell
    /// script stub — so a test can ship a real, already-signed Mach-O.
    hostbin_bytes: Vec<(String, Vec<u8>)>,
    /// Whether the archive carries the libkrun runtime payload older releases shipped.
    libkrun_tier: bool,
    /// Write the libkrun payload with different bytes than the honest build —
    /// the fixture for "the archive digest covers every lib/ entry".
    tamper_libkrun_payload: bool,
    /// The generated backend component table (`components.tsv`), plus any
    /// extra rows a test appends. `None` builds a pre-selection archive.
    components_tsv: Option<String>,
    /// Whether the archive carries the pinned Firecracker directory
    /// (`firecracker/{firecracker,LICENSE,NOTICE}`) a Linux release stages.
    firecracker_dir: bool,
    /// The guest runtime archive the release publishes, if any.
    guest_runtime: Option<GuestRuntimeAsset>,
}

/// A published guest runtime: its bytes, the digest the checksum manifest
/// records for it, whether its signature bundle is published, and whether the
/// standalone `.sha256` sidecar (with its own bundle) is published.
struct GuestRuntimeAsset {
    bytes: Vec<u8>,
    recorded_sha256: String,
    publish_bundle: bool,
    publish_sidecar: bool,
    /// A digest for the sidecar to record in place of the archive's own.
    sidecar_digest: Option<String>,
}

impl Release {
    fn new(version: &str) -> Self {
        Self {
            version: version.to_owned(),
            mvmctl: stub_mvmctl(version),
            hostbins: vec![
                "mvm-hvf-supervisor".to_owned(),
                "mvm-libkrun-supervisor".to_owned(),
            ],
            entitlements: EntitlementsLayout::Assets,
            publish_bundle: true,
            hostbin_bytes: Vec::new(),
            libkrun_tier: false,
            tamper_libkrun_payload: false,
            components_tsv: None,
            firecracker_dir: false,
            guest_runtime: None,
        }
    }

    fn without_bundle(mut self) -> Self {
        self.publish_bundle = false;
        self
    }

    /// Carry the pinned Firecracker directory, as a Linux release does.
    fn with_firecracker_dir(mut self) -> Self {
        self.firecracker_dir = true;
        self
    }

    /// Publish a guest runtime beside the archive, signed and listed.
    fn with_guest_runtime(mut self) -> Self {
        let bytes = format!("guest runtime {}\n", self.version).into_bytes();
        self.guest_runtime = Some(GuestRuntimeAsset {
            recorded_sha256: sha256_hex(&bytes),
            bytes,
            publish_bundle: true,
            publish_sidecar: true,
            sidecar_digest: None,
        });
        self
    }

    /// Publish a guest runtime whose `.sha256` sidecar describes other bytes.
    fn with_guest_runtime_and_a_sidecar_for_other_bytes(mut self) -> Self {
        self = self.with_guest_runtime();
        if let Some(runtime) = self.guest_runtime.as_mut() {
            runtime.sidecar_digest = Some("0".repeat(64));
        }
        self
    }

    /// Publish a guest runtime whose `.sha256` sidecar is missing.
    fn with_guest_runtime_missing_its_sidecar(mut self) -> Self {
        self = self.with_guest_runtime();
        if let Some(runtime) = self.guest_runtime.as_mut() {
            runtime.publish_sidecar = false;
        }
        self
    }

    /// Publish a guest runtime whose manifest digest does not match it.
    fn with_tampered_guest_runtime(mut self) -> Self {
        self = self.with_guest_runtime();
        if let Some(runtime) = self.guest_runtime.as_mut() {
            runtime.recorded_sha256 = "0".repeat(64);
        }
        self
    }

    /// Publish a guest runtime with no signature bundle.
    fn with_unsigned_guest_runtime(mut self) -> Self {
        self = self.with_guest_runtime();
        if let Some(runtime) = self.guest_runtime.as_mut() {
            runtime.publish_bundle = false;
        }
        self
    }

    fn guest_runtime_name(&self) -> String {
        format!("mvm-guest-bins-{}.tar.gz", self.version)
    }

    /// Only signing reads the profiles, and only macOS signs.
    #[cfg(target_os = "macos")]
    fn without_entitlements(mut self) -> Self {
        self.entitlements = EntitlementsLayout::Missing;
        self
    }

    /// `mvmctl` carries its normal `assets/mvmctl.entitlements`, but the
    /// release ships mvm-supervisor.entitlements at neither location — the
    /// v0.17.0 shape, isolated to just the supervisor so a test can drive its
    /// already-signed / builtin-fallback path without mvmctl's own signing
    /// getting in the way.
    #[cfg(target_os = "macos")]
    fn supervisor_entitlements_missing(mut self) -> Self {
        self.entitlements = EntitlementsLayout::SupervisorMissing;
        self
    }

    /// Ship `name` with `bytes` verbatim instead of the auto-generated shell
    /// script stub — a real, possibly already-signed Mach-O.
    #[cfg(target_os = "macos")]
    fn with_hostbin_bytes(mut self, name: &str, bytes: Vec<u8>) -> Self {
        self.hostbin_bytes.push((name.to_owned(), bytes));
        self
    }

    /// The layout every published release through v0.17.0 used: no `assets/`
    /// at all, both profiles under `resources/`.
    #[cfg(target_os = "macos")]
    fn entitlements_under_resources(mut self) -> Self {
        self.entitlements = EntitlementsLayout::Resources;
        self
    }

    /// Both locations carry a profile, with different content, so a test can
    /// tell which one the installer preferred.
    #[cfg(target_os = "macos")]
    fn entitlements_under_both(mut self) -> Self {
        self.entitlements = EntitlementsLayout::Both;
        self
    }

    fn with_mvmctl(mut self, script: String) -> Self {
        self.mvmctl = script;
        self
    }

    fn with_hostbins(mut self, hostbins: Vec<String>) -> Self {
        self.hostbins = hostbins;
        self
    }

    #[cfg(target_os = "macos")]
    fn with_libkrun_tier(mut self) -> Self {
        self.libkrun_tier = true;
        self
    }

    /// Ship the libkrun tier with payload bytes that differ from the honest
    /// build — the fixture for "the archive digest covers every lib/ entry".
    #[cfg(target_os = "macos")]
    fn with_tampered_libkrun_payload(mut self) -> Self {
        self.libkrun_tier = true;
        self.tamper_libkrun_payload = true;
        self
    }

    /// Ship the component table the release workflow generates from
    /// `BACKEND_COMPONENT_TABLE` — rendered by the same function, so this
    /// fixture cannot drift from the table install.sh is tested against.
    fn with_components_tsv(mut self) -> Self {
        self.components_tsv =
            Some(mvm_cli::host_binaries::backend_components::render_components_tsv());
        self
    }

    /// Append rows to the generated components.tsv — a synthetic
    /// viable-on-this-host row lets picker tests run on any host tier.
    fn with_components_tsv_rows(mut self, rows: &[&str]) -> Self {
        let mut tsv = self.components_tsv.unwrap_or_default();
        for row in rows {
            tsv.push_str(row);
            tsv.push('\n');
        }
        self.components_tsv = Some(tsv);
        self
    }

    fn archive_name() -> String {
        format!("mvmctl-{}.tar.gz", host_target())
    }

    fn tarball(&self) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        let dir = format!("mvmctl-{}", host_target());
        let mut tar = tar::Builder::new(Vec::new());
        let mut append = |path: String, bytes: &[u8], mode: u32| {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(mode);
            header.set_cksum();
            tar.append_data(&mut header, path, bytes).unwrap();
        };
        append(format!("{dir}/mvmctl"), self.mvmctl.as_bytes(), 0o755);
        match self.entitlements {
            EntitlementsLayout::Assets => {
                append(
                    format!("{dir}/assets/mvmctl.entitlements"),
                    MVMCTL_ENTITLEMENTS,
                    0o644,
                );
                append(
                    format!("{dir}/assets/mvm-supervisor.entitlements"),
                    SUPERVISOR_ENTITLEMENTS,
                    0o644,
                );
            }
            #[cfg(target_os = "macos")]
            EntitlementsLayout::Resources => {
                append(
                    format!("{dir}/resources/mvmctl.entitlements"),
                    MVMCTL_ENTITLEMENTS,
                    0o644,
                );
                append(
                    format!("{dir}/resources/mvm-supervisor.entitlements"),
                    SUPERVISOR_ENTITLEMENTS,
                    0o644,
                );
            }
            #[cfg(target_os = "macos")]
            EntitlementsLayout::Both => {
                append(
                    format!("{dir}/assets/mvmctl.entitlements"),
                    MVMCTL_ENTITLEMENTS,
                    0o644,
                );
                append(
                    format!("{dir}/assets/mvm-supervisor.entitlements"),
                    SUPERVISOR_ENTITLEMENTS,
                    0o644,
                );
                append(
                    format!("{dir}/resources/mvmctl.entitlements"),
                    MVMCTL_ENTITLEMENTS_RESOURCES_DECOY,
                    0o644,
                );
                append(
                    format!("{dir}/resources/mvm-supervisor.entitlements"),
                    SUPERVISOR_ENTITLEMENTS_RESOURCES_DECOY,
                    0o644,
                );
            }
            #[cfg(target_os = "macos")]
            EntitlementsLayout::Missing => {
                append(format!("{dir}/assets/NOTICE"), b"no profiles\n", 0o644);
            }
            #[cfg(target_os = "macos")]
            EntitlementsLayout::SupervisorMissing => {
                // Well-formed, unlike MVMCTL_ENTITLEMENTS above: these tests
                // drive real codesign (to exercise already_entitled against a
                // real signature), and real codesign actually parses this
                // file rather than treating it as an opaque logged argument.
                append(
                    format!("{dir}/assets/mvmctl.entitlements"),
                    VALID_MVMCTL_ENTITLEMENTS_PLIST,
                    0o644,
                );
            }
        }
        append(format!("{dir}/README.md"), b"# mvmctl\n", 0o644);
        for hostbin in &self.hostbins {
            if let Some((_, bytes)) = self.hostbin_bytes.iter().find(|(name, _)| name == hostbin) {
                append(format!("{dir}/{hostbin}"), bytes, 0o755);
                continue;
            }
            let body = format!("#!/bin/sh\necho '{hostbin} {}'\n", self.version);
            append(format!("{dir}/{hostbin}"), body.as_bytes(), 0o755);
        }
        if self.libkrun_tier {
            let payload: &[u8] = if self.tamper_libkrun_payload {
                b"tampered libkrun release payload\n"
            } else {
                b"libkrun release payload\n"
            };
            for path in [
                "lib/libkrun.1.dylib",
                "lib/libkrunfw.5.dylib",
                "lib/libkrunfw.dylib",
                "licenses/libkrun-APACHE-2.0.txt",
                "sources/libkrunfw-macos-host.patch",
                "SOURCE-OFFER.txt",
                "SOURCE-PINS",
            ] {
                append(format!("{dir}/{path}"), payload, 0o644);
            }
        }
        if self.firecracker_dir {
            append(
                format!("{dir}/firecracker/firecracker"),
                FIRECRACKER_FIXTURE,
                0o755,
            );
            append(
                format!("{dir}/firecracker/LICENSE"),
                b"fixture licence\n",
                0o644,
            );
            append(
                format!("{dir}/firecracker/NOTICE"),
                b"fixture notice\n",
                0o644,
            );
        }
        if let Some(tsv) = &self.components_tsv {
            append(format!("{dir}/components.tsv"), tsv.as_bytes(), 0o644);
        }
        let tar_bytes = tar.into_inner().unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    fn archive_sha256(&self) -> String {
        sha256_hex(&self.tarball())
    }

    /// The archive and its checksum manifest, at the release download paths.
    fn routes(&self) -> Vec<(String, Vec<u8>)> {
        let tarball = self.tarball();
        let archive = Self::archive_name();
        let mut checks = format!("{}  {}\n", sha256_hex(&tarball), archive);
        let base = format!("/tinylabscom/mvm/releases/download/{}", self.version);
        let mut routes = vec![(format!("{base}/{archive}"), tarball)];
        if self.publish_bundle {
            routes.push((format!("{base}/{archive}.bundle"), b"bundle".to_vec()));
        }
        if let Some(runtime) = &self.guest_runtime {
            let name = self.guest_runtime_name();
            checks.push_str(&format!("{}  {name}\n", runtime.recorded_sha256));
            routes.push((format!("{base}/{name}"), runtime.bytes.clone()));
            if runtime.publish_bundle {
                routes.push((format!("{base}/{name}.bundle"), b"bundle".to_vec()));
            }
            if runtime.publish_sidecar {
                let digest = runtime
                    .sidecar_digest
                    .clone()
                    .unwrap_or_else(|| sha256_hex(&runtime.bytes));
                let sidecar = format!("{digest}  {name}\n");
                routes.push((format!("{base}/{name}.sha256"), sidecar.into_bytes()));
                routes.push((format!("{base}/{name}.sha256.bundle"), b"bundle".to_vec()));
            }
        }
        routes.insert(
            1,
            (format!("{base}/checksums-sha256.txt"), checks.into_bytes()),
        );
        routes.push((
            format!(
                "/sigstore/cosign/releases/download/v3.1.3/{}",
                cosign_asset()
            ),
            stub_cosign(),
        ));
        routes
    }
}

/// Minimal loopback HTTP server. `routes` maps request-path → body.
/// Runs until the returned sender is dropped.
fn serve(routes: Vec<(String, Vec<u8>)>) -> (String, mpsc::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let (tx, rx) = mpsc::channel::<()>();
    thread::spawn(move || {
        loop {
            if rx.try_recv().is_ok() {
                return;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // The listener is non-blocking so the stop channel can be
                    // observed. Accepted sockets are request/response streams:
                    // make that contract explicit on every platform, then read
                    // through the header terminator instead of assuming one
                    // `read` contains the entire request line.
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let path = read_request_path(&mut stream).ok().flatten();
                    let body = routes
                        .iter()
                        .find(|(candidate, _)| Some(candidate.as_str()) == path.as_deref())
                        .map(|(_, b)| b.clone());
                    match body {
                        Some(b) => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                b.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(&b);
                        }
                        None => {
                            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                }
                Err(_) => thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
    });
    (format!("http://{addr}"), tx)
}

fn serve_releases(releases: &[&Release]) -> (String, mpsc::Sender<()>) {
    serve(
        releases
            .iter()
            .flat_map(|release| release.routes())
            .collect(),
    )
}

fn published_archive_sha256(base: &str, version: &str) -> String {
    let url = format!("{base}/tinylabscom/mvm/releases/download/{version}/checksums-sha256.txt");
    let output = Command::new("curl").args(["-fsSL", &url]).output().unwrap();
    assert!(
        output.status.success(),
        "could not read the fixture checksum manifest at {url}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let archive = Release::archive_name();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .find_map(|line| {
            let (hash, name) = line.split_once("  ")?;
            (name == archive).then(|| hash.to_owned())
        })
        .unwrap_or_else(|| panic!("fixture manifest at {url} has no checksum for {archive}"))
}

/// A throwaway host: install dir, library dir, `HOME` and `MVM_HOME`, all
/// under one temporary root.
struct Host {
    _tempdir: tempfile::TempDir,
    /// The temporary root with every link resolved, which is how the scripts
    /// write the paths they record.
    root: PathBuf,
}

impl Host {
    fn new() -> Self {
        let tempdir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tempdir.path()).unwrap();
        let host = Self {
            _tempdir: tempdir,
            root,
        };
        std::fs::create_dir_all(host.home()).unwrap();
        host
    }

    fn bin(&self) -> PathBuf {
        self.root.join("bin")
    }

    fn lib(&self) -> PathBuf {
        self.root.join("lib").join("mvm")
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn mvm_home(&self) -> PathBuf {
        self.home()
            .join(mvm_core::config::DEFAULT_MVM_HOME_DIR_NAME)
    }

    fn keys_dir(&self) -> PathBuf {
        mvm_core::config::mvm_keys_dir_at(self.mvm_home())
    }

    fn config_path(&self) -> PathBuf {
        let config_dir = mvm_core::config::mvm_config_dir_at(self.mvm_home());
        config_dir.join("config.toml")
    }

    fn host_agent_dir(&self, tenant: &str) -> PathBuf {
        mvm_core::config::host_agent_dir_at(self.mvm_home(), tenant)
    }

    /// `sh install.sh`, selecting its legacy test label for the uninstall mode.
    fn script(&self, script: &str) -> Command {
        let mut command = self.pinned(Command::new("sh"));
        command.arg(repo_root().join("install.sh"));
        if script == "uninstall.sh" {
            command.arg("uninstall");
        } else {
            assert_eq!(script, "install.sh");
        }
        command
    }

    /// The real `mvmctl` under test, with the same pinned environment.
    fn mvmctl(&self) -> Command {
        self.pinned(Command::new(env!("CARGO_BIN_EXE_mvmctl")))
    }

    fn pinned(&self, mut command: Command) -> Command {
        command
            .env("HOME", self.home())
            .env("MVM_HOME", self.mvm_home())
            .env("MVM_INSTALL_DIR", self.bin())
            .env_remove("MVM_INSTALL_LIB_DIR")
            .env_remove("MVM_UNINSTALL_CHECKER")
            .env_remove("MVM_HOST_AGENT_PATH")
            .env_remove("MVM_INSTALL_KEEP")
            .env_remove("MVM_VERSION")
            .env("MVM_UPDATE_API_URL", "http://127.0.0.1:1")
            .env("MVM_SKIP_CODESIGN", "1")
            .env("MVM_SKIP_BOOTSTRAP", "1")
            .env("MVM_SKIP_RECONCILE", "1")
            // System tools only: an mvmctl or cosign the developer has on PATH
            // must not stand in for the ones under test.
            // `INSTALL_SH_TEST_TOOLS` prepends a directory, to run the scripts
            // under another `sh` or another set of core utilities.
            .env("PATH", test_tool_path())
            .stdin(Stdio::null());
        command
    }

    fn installer_base(&self, base: &str) -> Command {
        let mut command = self.script("install.sh");
        command
            .env("MVM_UPDATE_DOWNLOAD_URL", base)
            .env(
                "MVM_COSIGN_DOWNLOAD_URL",
                format!("{base}/sigstore/cosign/releases/download"),
            )
            .env("MVM_TRUSTED_COSIGN_SHA256", sha256_hex(&stub_cosign()))
            // The stub mvmctl's answer to `backend detect --plain`; the real
            // host default, so table-backed fixtures behave like the table.
            .env("MVM_TEST_BACKEND_DETECT", host_install_default())
            // Deterministic "no terminal" for the backend picker; picker tests
            // override it with an answer file.
            .env("MVM_INSTALL_TTY", "");
        command
    }

    fn installer(&self, base: &str, version: &str) -> Command {
        let mut command = self.installer_base(base);
        command.env("MVM_VERSION", version).env(
            "MVM_TRUSTED_ARCHIVE_SHA256",
            published_archive_sha256(base, version),
        );
        command
    }

    fn install(&self, base: &str, version: &str) -> Output {
        self.installer(base, version).output().unwrap()
    }

    fn install_ok(&self, base: &str, version: &str) {
        let output = self.install(base, version);
        assert!(
            output.status.success(),
            "install of {version} failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// `mvmctl --version` through the entry on PATH.
    fn mvmctl_version(&self) -> String {
        let output = Command::new(self.bin().join("mvmctl"))
            .arg("--version")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "installed mvmctl does not run: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    fn release_dirs(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.lib())
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with('.'))
            .collect();
        names.sort();
        names
    }

    /// Everything outside `HOME`: the install dir and the library dir.
    fn install_snapshot(&self) -> Vec<String> {
        let home = self.home().display().to_string();
        self.snapshot()
            .into_iter()
            .filter(|path| !path.starts_with(&home))
            .collect()
    }

    /// Everything under `HOME`, the mvm state directory included.
    fn state_snapshot(&self) -> Vec<String> {
        let home = self.home().display().to_string();
        self.snapshot()
            .into_iter()
            .filter(|path| path.starts_with(&home))
            .collect()
    }

    fn current_target(&self) -> PathBuf {
        std::fs::read_link(self.lib().join("current")).unwrap()
    }

    /// Every path under the host root with its kind and link target, for
    /// asserting that a refused operation changed nothing.
    fn snapshot(&self) -> Vec<String> {
        fn walk(dir: &Path, out: &mut Vec<String>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                if kind.is_symlink() {
                    let target = std::fs::read_link(&path).unwrap();
                    out.push(format!("{} -> {}", path.display(), target.display()));
                } else if kind.is_dir() {
                    out.push(format!("{}/", path.display()));
                    walk(&path, out);
                } else {
                    out.push(path.display().to_string());
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.root, &mut out);
        out.sort();
        out
    }
}

fn test_tool_path() -> String {
    const SYSTEM: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
    match std::env::var("INSTALL_SH_TEST_TOOLS") {
        Ok(prefix) if !prefix.is_empty() => format!("{prefix}:{SYSTEM}"),
        _ => SYSTEM.to_owned(),
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn request_reader_collects_fragmented_headers() {
    struct FragmentedReader<'a> {
        fragments: VecDeque<&'a [u8]>,
    }

    impl Read for FragmentedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(fragment) = self.fragments.pop_front() else {
                return Ok(0);
            };
            assert!(fragment.len() <= buf.len());
            buf[..fragment.len()].copy_from_slice(fragment);
            Ok(fragment.len())
        }
    }

    let mut reader = FragmentedReader {
        fragments: VecDeque::from([
            b"G".as_slice(),
            b"ET /artifact HTTP/1.1\r\nHo".as_slice(),
            b"st: 127.0.0.1\r\nConnection: close\r\n\r\n".as_slice(),
        ]),
    };

    assert_eq!(
        read_request_path(&mut reader).unwrap().as_deref(),
        Some("/artifact")
    );
}

#[test]
fn request_reader_rejects_incomplete_headers() {
    let mut reader = b"GET /artifact HTTP/1.1\r\nHost: localhost\r\n".as_slice();

    assert_eq!(read_request_path(&mut reader).unwrap(), None);
}

/// The releases-list route install.sh queries for the newest release.
const RELEASES_ROUTE: &str = "/repos/tinylabscom/mvm/releases?per_page=100";

/// One entry of a GitHub releases-list response. `serde_json` writes keys in
/// sorted order, so `assets` precedes `tag_name` here while the real API puts
/// it after: install.sh must attribute each asset to its release by nesting,
/// not by position.
fn listed_release(tag: &str, draft: bool, prerelease: bool, assets: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "url": format!("https://api.github.com/repos/tinylabscom/mvm/releases/{tag}"),
        "author": { "login": "github-actions[bot]", "id": 41898282 },
        "tag_name": tag,
        "name": tag,
        "draft": draft,
        "prerelease": prerelease,
        "assets": assets
            .iter()
            .map(|name| serde_json::json!({ "name": name, "label": "", "uploader": { "login": "github-actions[bot]" } }))
            .collect::<Vec<_>>(),
        // A body quoting another release's fields: escaped quotes inside a
        // string must not be read as keys.
        "body": "Supersedes {\"tag_name\": \"v99.0.0\", \"prerelease\": false}",
    })
}

/// A releases list, newest-created first as GitHub orders it, in which the
/// newest stable CLI release for this host is `v9.10.0`. Everything created
/// after it, or ranked above it by a naive reader, must be passed over:
///
/// - `boot-image/v10.0.0`: another release train, carrying an archive by that name
/// - `v9.12.0`: a draft
/// - `v9.11.0-rc.1`: a release candidate
/// - `v9.11.0`: stable, but still staged as a prerelease until its first-run smoke passes
/// - `v9.10.9`: stable, but publishing no archive for this host
/// - `v9.9.9`: a patch to an older line, created after `v9.10.0`
fn release_list_newest_is_v9_10_0() -> serde_json::Value {
    let archive = Release::archive_name();
    let archive = archive.as_str();
    let other = if host_target() == "x86_64-unknown-linux-gnu" {
        "mvmctl-aarch64-unknown-linux-gnu.tar.gz"
    } else {
        "mvmctl-x86_64-unknown-linux-gnu.tar.gz"
    };
    serde_json::json!([
        listed_release("boot-image/v10.0.0", false, false, &[archive]),
        listed_release("v9.12.0", true, false, &[archive]),
        listed_release("v9.11.0-rc.1", false, true, &[archive]),
        listed_release("v9.11.0", false, true, &[archive]),
        listed_release("v9.10.9", false, false, &[other]),
        listed_release("v9.9.9", false, false, &[archive, "checksums-sha256.txt"]),
        listed_release("v9.10.0", false, false, &[archive, "checksums-sha256.txt"]),
        listed_release("v9.2.0", false, false, &[archive, "checksums-sha256.txt"]),
    ])
}

/// Serve every fixture release plus a releases list, and run install.sh with
/// no pin against it.
fn install_resolving_from(list: String, releases: &[&Release]) -> (Host, Output) {
    let mut routes: Vec<(String, Vec<u8>)> = releases
        .iter()
        .flat_map(|release| release.routes())
        .collect();
    routes.push((RELEASES_ROUTE.to_owned(), list.into_bytes()));
    let (base, stop) = serve(routes);
    let host = Host::new();
    let output = host
        .installer_base(&base)
        .env("MVM_UPDATE_API_URL", &base)
        .output()
        .unwrap();
    drop(stop);
    (host, output)
}

#[test]
fn install_sh_installs_the_newest_stable_cli_release_by_default() {
    let releases: Vec<Release> = ["v9.9.9", "v9.10.0", "v9.11.0", "v9.2.0"]
        .into_iter()
        .map(Release::new)
        .collect();
    let refs: Vec<&Release> = releases.iter().collect();
    let list = serde_json::to_string_pretty(&release_list_newest_is_v9_10_0()).unwrap();

    let (host, output) = install_resolving_from(list, &refs);

    assert!(
        output.status.success(),
        "an API-selected archive must use the pinned external verifier: {}",
        stderr(&output)
    );
    assert_eq!(
        host.mvmctl_version(),
        "mvmctl v9.10.0",
        "the default must be the newest stable CLI release by version, skipping \
         other trains, drafts, prereleases and releases without this host's archive"
    );
}

#[test]
fn install_sh_reads_a_compact_releases_list_the_same_way() {
    let release = Release::new("v9.10.0");
    let list = serde_json::to_string(&release_list_newest_is_v9_10_0()).unwrap();
    assert!(!list.contains('\n'), "the fixture must be single-line");

    let (host, output) = install_resolving_from(list, &[&release]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(host.mvmctl_version(), "mvmctl v9.10.0");
}

#[test]
fn install_sh_installs_the_baked_release_when_the_releases_api_is_unreachable() {
    let version = baked_version();
    let release = Release::new(&version);
    let (base, _stop) = serve_releases(&[&release]);

    // `Host::pinned` points MVM_UPDATE_API_URL at a closed port.
    let host = Host::new();
    let output = host
        .script("install.sh")
        .env("MVM_UPDATE_DOWNLOAD_URL", &base)
        .env("MVM_TRUSTED_ARCHIVE_SHA256", release.archive_sha256())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "an unreachable API must fall back to the baked release: {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("installing the baked release"),
        "the fallback must be announced: {}",
        stderr(&output)
    );
    assert_eq!(host.mvmctl_version(), format!("mvmctl {version}"));
}

#[test]
fn install_sh_installs_the_baked_release_when_no_stable_release_qualifies() {
    let version = baked_version();
    let release = Release::new(&version);
    let archive = Release::archive_name();
    let list = serde_json::json!([
        listed_release("boot-image/v10.0.0", false, false, &[archive.as_str()]),
        listed_release("v9.11.0-rc.1", false, true, &[archive.as_str()]),
    ])
    .to_string();
    let mut routes = release.routes();
    routes.push((RELEASES_ROUTE.to_owned(), list.into_bytes()));
    let (base, _stop) = serve(routes);

    let host = Host::new();
    let output = host
        .script("install.sh")
        .env("MVM_UPDATE_DOWNLOAD_URL", &base)
        .env("MVM_UPDATE_API_URL", &base)
        .env("MVM_TRUSTED_ARCHIVE_SHA256", release.archive_sha256())
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains(&format!("no stable release publishes {archive}")),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.mvmctl_version(), format!("mvmctl {version}"));
}

#[test]
fn install_sh_names_a_release_that_publishes_no_archive_for_the_host() {
    let (base, _stop) = serve(Vec::new());
    let host = Host::new();

    let output = host
        .installer_base(&base)
        .env("MVM_VERSION", "v9.9.9")
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(
        stderr(&output).contains(&format!(
            "release v9.9.9 publishes no {} (HTTP 404)",
            Release::archive_name()
        )),
        "{}",
        stderr(&output)
    );
    assert!(!host.bin().join("mvmctl").exists());
}

#[test]
fn install_sh_honors_explicit_version_without_calling_api() {
    let release = Release::new("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    let output = host.install(&base, "v9.9.9");
    assert!(
        output.status.success(),
        "explicit version should succeed without reaching the API: {}",
        stderr(&output)
    );
}

#[test]
fn fresh_install_bootstraps_signature_verification_from_a_trusted_archive_hash() {
    let release = Release::new("v9.9.9").with_mvmctl(verifying_mvmctl("v9.9.9"));
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();
    let log = host.root.join("bootstrap-verifier.log");

    let output = host
        .installer(&base, "v9.9.9")
        .env("MVM_TEST_INVOCATION_LOG", &log)
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    let invocations = std::fs::read_to_string(&log).unwrap();
    assert!(
        invocations.contains("env verify-release")
            && invocations.contains(&Release::archive_name())
            && invocations.contains("--tag v9.9.9"),
        "the archive-authenticated temporary mvmctl must verify the bundle: {invocations}"
    );
}

#[test]
fn fresh_install_bootstraps_pinned_cosign_for_a_legacy_release() {
    let legacy = "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${MVM_TEST_INVOCATION_LOG:-/dev/null}\"\necho 'mvmctl v0.17.0'\n";
    let release = Release::new("v0.17.0").with_mvmctl(legacy.to_owned());
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();
    let log = host.root.join("bootstrap-verifier.log");

    let output = host
        .installer(&base, "v0.17.0")
        .env("MVM_TEST_INVOCATION_LOG", &log)
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    let invocations = std::fs::read_to_string(&log).unwrap();
    assert!(
        invocations.contains("env verify-release --help")
            && invocations.contains("verify-blob")
            && invocations.contains(&Release::archive_name())
            && invocations.contains("release.yml@refs/tags/v0.17.0"),
        "a legacy archive must fall back to the pinned cosign verifier: {invocations}"
    );
}

#[test]
fn fresh_install_refuses_a_mismatched_bootstrap_cosign_hash() {
    let legacy = "#!/bin/sh\necho 'mvmctl v0.17.0'\n";
    let release = Release::new("v0.17.0").with_mvmctl(legacy.to_owned());
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host
        .installer(&base, "v0.17.0")
        .env("MVM_TRUSTED_COSIGN_SHA256", "0".repeat(64))
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(stderr(&output).contains("trusted cosign SHA-256 mismatch"));
    assert!(!host.bin().join("mvmctl").exists());
}

#[test]
fn fresh_install_without_an_archive_hash_never_executes_the_payload_before_verification() {
    let release = Release::new("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let log = host.root.join("bootstrap-verifier.log");
    let output = host
        .installer_base(&base)
        .env("MVM_VERSION", "v9.9.9")
        .env("MVM_TEST_INVOCATION_LOG", &log)
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    let invocations = std::fs::read_to_string(&log).unwrap();
    assert!(invocations.contains("verify-blob"));
    assert!(
        !invocations.contains("env verify-release --help"),
        "an archive without an independent hash must not execute its mvmctl before signature verification: {invocations}"
    );
}

#[test]
fn fresh_install_refuses_a_wrong_trusted_hash_before_executing_the_payload() {
    let release = Release::new("v9.9.9").with_mvmctl(verifying_mvmctl("v9.9.9"));
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();
    let log = host.root.join("bootstrap-verifier.log");

    let output = host
        .script("install.sh")
        .env("MVM_UPDATE_DOWNLOAD_URL", &base)
        .env("MVM_VERSION", "v9.9.9")
        .env("MVM_TRUSTED_ARCHIVE_SHA256", "0".repeat(64))
        .env("MVM_TEST_INVOCATION_LOG", &log)
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(stderr(&output).contains("trusted archive SHA-256 mismatch"));
    assert!(
        !log.exists(),
        "the downloaded mvmctl must not run before its archive matches the trust anchor"
    );
}

#[test]
fn fresh_install_refuses_a_missing_signature_bundle() {
    let release = Release::new("v9.9.9").without_bundle();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host.install(&base, "v9.9.9");

    assert!(!output.status.success());
    assert!(stderr(&output).contains("no signature bundle"));
    assert!(!host.bin().join("mvmctl").exists());
}

#[test]
fn install_sh_does_not_prepare_launch_artifacts() {
    let release = Release::new("v9.9.9").with_guest_runtime();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();
    let log = host.root.join("invocations.log");
    let output = host
        .installer(&base, "v9.9.9")
        .env_remove("MVM_SKIP_BOOTSTRAP")
        .env("MVM_TEST_INVOCATION_LOG", &log)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let invocations = std::fs::read_to_string(log).expect("recorded verifier invocations");

    assert!(
        !invocations.lines().any(|line| line == "bootstrap"),
        "default install must not invoke environment setup: {invocations}"
    );
}

#[test]
fn install_sh_rejects_tampered_checksum() {
    let release = Release::new("v9.9.9");
    let mut routes = release.routes();
    // Wrong checksum on purpose.
    routes[1].1 = format!("{}  {}\n", "0".repeat(64), Release::archive_name()).into_bytes();
    let (base, _stop) = serve(routes);

    let host = Host::new();
    let output = host.install(&base, "v9.9.9");
    assert!(
        !output.status.success(),
        "tampered checksum must fail the install"
    );
    assert!(!host.bin().join("mvmctl").exists(), "no binary on failure");
    assert!(!host.lib().exists(), "no release directory on failure");
}

/// The release's guest runtime is verified like the archive and staged in the
/// release directory beside mvmctl, where a release mvmctl looks for it, and
/// is not linked onto PATH.
#[test]
fn install_sh_stages_the_verified_guest_runtime_beside_mvmctl() {
    let release = Release::new("v9.9.9").with_guest_runtime();
    let name = release.guest_runtime_name();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host.install(&base, "v9.9.9");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output).lines().last(),
        Some("mvmctl machine run --image alpine -- /bin/uname -s"),
        "the last line must be a ready-to-paste first run"
    );
    let directory = host.current_target().join("guest-runtime");
    let staged = directory.join(&name);
    assert_eq!(
        std::fs::read(&staged).unwrap(),
        release.guest_runtime.as_ref().unwrap().bytes,
        "the runtime must sit in the release directory's guest-runtime/"
    );
    // A release mvmctl authenticates the runtime from these four files and
    // nothing else, so an install that stages less leaves a first run unable
    // to launch.
    for sibling in [
        format!("{name}.bundle"),
        format!("{name}.sha256"),
        format!("{name}.sha256.bundle"),
    ] {
        assert!(
            directory.join(&sibling).is_file(),
            "{sibling} must be staged beside the runtime archive"
        );
    }
    assert!(
        !host.bin().join("guest-runtime").exists() && !host.bin().join(&name).exists(),
        "the runtime is not a command and must not be linked onto PATH"
    );
}

/// A release published before the guest runtime asset installs without it.
#[test]
fn install_sh_installs_a_release_that_predates_the_guest_runtime() {
    let release = Release::new("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();
    let log = host.root.join("invocations.log");

    let output = host
        .installer(&base, "v9.9.9")
        .env_remove("MVM_SKIP_BOOTSTRAP")
        .env("MVM_TEST_INVOCATION_LOG", &log)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("publishes no guest runtime"),
        "{}",
        stderr(&output)
    );
    assert!(!host.current_target().join("guest-runtime").exists());
    assert!(
        std::fs::read_to_string(log)
            .expect("recorded verifier invocations")
            .lines()
            .any(|line| line == "bootstrap"),
        "older releases without a staged runtime retain install-time preparation"
    );
}

#[test]
fn install_sh_refuses_a_missing_runtime_listed_in_the_release_manifest() {
    let release = Release::new("v9.9.9").with_guest_runtime();
    let name = release.guest_runtime_name();
    let mut routes = release.routes();
    routes.retain(|(path, _)| !path.ends_with(&format!("/{name}")));
    let (base, _stop) = serve(routes);
    let host = Host::new();

    let output = host.install(&base, "v9.9.9");
    assert!(
        !output.status.success(),
        "missing runtime must refuse install"
    );
    assert!(stderr(&output).contains("is listed but could not be downloaded"));
    assert!(!host.bin().join("mvmctl").exists());
}

/// A guest runtime whose bytes the signed manifest does not vouch for stops
/// the install, and nothing is left behind.
#[test]
fn install_sh_refuses_a_guest_runtime_the_manifest_does_not_match() {
    let release = Release::new("v9.9.9").with_tampered_guest_runtime();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host.install(&base, "v9.9.9");
    assert!(
        !output.status.success(),
        "a tampered runtime must not install"
    );
    assert!(
        stderr(&output).contains(&format!(
            "checksum mismatch for {}",
            release.guest_runtime_name()
        )),
        "{}",
        stderr(&output)
    );
    assert!(!host.bin().join("mvmctl").exists(), "no binary on failure");
    assert!(!host.lib().exists(), "no release directory on failure");
}

/// A guest runtime without its signature bundle stops the install.
#[test]
fn install_sh_refuses_an_unsigned_guest_runtime() {
    let release = Release::new("v9.9.9").with_unsigned_guest_runtime();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host.install(&base, "v9.9.9");
    assert!(
        !output.status.success(),
        "an unsigned runtime must not install"
    );
    assert!(
        stderr(&output).contains(&format!(
            "no signature bundle published for {}",
            release.guest_runtime_name()
        )),
        "{}",
        stderr(&output)
    );
    assert!(!host.bin().join("mvmctl").exists(), "no binary on failure");
}

/// A runtime published without its `.sha256` sidecar stops the install rather
/// than leaving an archive the launch cannot authenticate.
#[test]
fn install_sh_refuses_a_guest_runtime_published_without_its_sidecar() {
    let release = Release::new("v9.9.9").with_guest_runtime_missing_its_sidecar();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host.install(&base, "v9.9.9");
    assert!(
        !output.status.success(),
        "a runtime with no sidecar must not install"
    );
    assert!(
        stderr(&output).contains(&format!("{}.sha256", release.guest_runtime_name())),
        "{}",
        stderr(&output)
    );
    assert!(!host.bin().join("mvmctl").exists(), "no binary on failure");
}

/// A sidecar that describes other bytes than the archive just verified stops
/// the install: the launch would refuse the pair anyway.
#[test]
fn install_sh_refuses_a_guest_runtime_whose_sidecar_describes_other_bytes() {
    let release = Release::new("v9.9.9").with_guest_runtime_and_a_sidecar_for_other_bytes();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host.install(&base, "v9.9.9");
    assert!(
        !output.status.success(),
        "a mismatched sidecar must not install"
    );
    assert!(
        stderr(&output).contains(&format!(
            "{0}.sha256 does not describe {0}",
            release.guest_runtime_name()
        )),
        "{}",
        stderr(&output)
    );
    assert!(!host.bin().join("mvmctl").exists(), "no binary on failure");
}

/// The pinned Firecracker travels as a directory. Install links every
/// top-level executable onto PATH, so a `firecracker` file there would land as
/// a command beside the user's own; a directory is staged and never linked.
#[test]
fn install_sh_stages_the_firecracker_directory_and_never_links_it() {
    use std::os::unix::fs::PermissionsExt;
    let release = Release::new("v9.9.9").with_firecracker_dir();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host.install(&base, "v9.9.9");
    assert!(output.status.success(), "{}", stderr(&output));
    let staged = host.current_target().join("firecracker");
    let binary = staged.join("firecracker");
    assert_eq!(std::fs::read(&binary).unwrap(), FIRECRACKER_FIXTURE);
    assert_ne!(
        std::fs::metadata(&binary).unwrap().permissions().mode() & 0o111,
        0,
        "the staged firecracker must stay executable"
    );
    assert!(staged.join("LICENSE").is_file() && staged.join("NOTICE").is_file());
    assert!(
        std::fs::symlink_metadata(host.bin().join("firecracker")).is_err(),
        "firecracker must not be linked onto PATH"
    );
}

/// A host that picks another backend never receives Firecracker's files.
#[cfg(target_os = "linux")]
#[test]
fn install_sh_drops_the_firecracker_directory_for_a_host_that_picks_qemu() {
    let release = table_release("v9.9.9").with_firecracker_dir();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host
        .installer(&base, "v9.9.9")
        .arg("--backend")
        .arg("qemu")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        !host.current_target().join("firecracker").exists(),
        "a qemu install must not carry the Firecracker directory"
    );
}

/// On a Linux host with KVM the default backend is Firecracker, so its files
/// are staged with the release.
#[cfg(target_os = "linux")]
#[test]
fn install_sh_keeps_the_firecracker_directory_for_the_firecracker_backend() {
    if !std::path::Path::new("/dev/kvm").exists() {
        return; // no KVM: the default is qemu, which the test above covers
    }
    let release = table_release("v9.9.9").with_firecracker_dir();
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();

    let output = host.install(&base, "v9.9.9");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        std::fs::read(host.current_target().join("firecracker/firecracker")).unwrap(),
        FIRECRACKER_FIXTURE
    );
    assert!(std::fs::symlink_metadata(host.bin().join("firecracker")).is_err());
}

#[test]
fn install_sh_installs_every_host_binary_the_release_job_requires() {
    let target = host_target();
    let hostbins = required_hostbins(target);
    let release = Release::new("v9.9.9").with_hostbins(hostbins.clone());
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    host.install_ok(&base, "v9.9.9");

    for hostbin in &hostbins {
        let beside_mvmctl = host.bin().join(hostbin);
        assert!(
            beside_mvmctl.is_file(),
            "{hostbin} is required by release.yml for {target} but is not beside {}",
            host.bin().join("mvmctl").display()
        );
        assert_eq!(
            std::fs::read_link(&beside_mvmctl).unwrap(),
            host.lib().join("current").join(hostbin),
            "{hostbin} must resolve through the current release"
        );
        // Linux resolves mvmctl's own path through every link, so the release
        // directory must hold the full set as well.
        assert!(
            host.current_target().join(hostbin).is_file(),
            "{hostbin} missing from the release directory"
        );
    }
    assert!(
        host.bin()
            .join("assets")
            .join("mvmctl.entitlements")
            .is_file()
    );
    assert!(
        !host.bin().join("README.md").exists(),
        "only executables and assets belong on PATH"
    );
}

#[test]
fn install_sh_selects_the_host_native_backend_tier() {
    let release = Release::new("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    host.install_ok(&base, "v9.9.9");

    assert!(host.bin().join("mvm-hvf-supervisor").is_file());
    assert!(!host.bin().join("mvm-libkrun-supervisor").exists());
    assert!(
        !host
            .current_target()
            .join("mvm-libkrun-supervisor")
            .exists()
    );
}

#[test]
fn install_sh_upgrade_swaps_the_whole_set_and_keeps_a_bounded_history() {
    let releases: Vec<Release> = ["v1.0.0", "v2.0.0", "v3.0.0", "v4.0.0"]
        .iter()
        .map(|version| Release::new(version))
        .collect();
    let (base, _stop) = serve_releases(&releases.iter().collect::<Vec<_>>());

    let host = Host::new();
    for release in &releases {
        let output = host
            .installer(&base, &release.version)
            .env("MVM_INSTALL_KEEP", "2")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(host.mvmctl_version(), format!("mvmctl {}", release.version));
    }

    assert_eq!(host.release_dirs(), vec!["3-v3.0.0", "4-v4.0.0"]);
    assert_eq!(host.current_target(), host.lib().join("4-v4.0.0"));
    // Every PATH entry reaches the release through the one `current` link, so
    // renaming that link is the whole swap.
    for name in ["mvmctl", "mvm-hvf-supervisor", "assets"] {
        assert_eq!(
            std::fs::read_link(host.bin().join(name)).unwrap(),
            host.lib().join("current").join(name),
            "{name} does not point through current"
        );
    }
    let supervisor = Command::new(host.bin().join("mvm-hvf-supervisor"))
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&supervisor.stdout).trim(),
        "mvm-hvf-supervisor v4.0.0"
    );
    let leftovers: Vec<String> = host
        .snapshot()
        .into_iter()
        .filter(|path| path.contains(".mvm-new.") || path.contains(".install.lock"))
        .collect();
    assert!(leftovers.is_empty(), "staging debris: {leftovers:?}");
}

#[test]
fn install_sh_verifies_the_new_mvmctl_before_switching_to_it() {
    let log_dir = tempfile::tempdir().unwrap();
    let log = log_dir.path().join("invocations.log");
    // Records the path it was run through, then fails.
    let broken = Release::new("v2.0.0").with_mvmctl(
        "#!/bin/sh\nprintf '%s\\n' \"$0\" >> \"$MVM_TEST_INVOCATION_LOG\"\nexit 3\n".to_owned(),
    );
    let good = Release::new("v1.0.0");
    let (base, _stop) = serve_releases(&[&good, &broken]);

    let host = Host::new();
    host.install_ok(&base, "v1.0.0");
    let before = host.snapshot();

    let output = host
        .installer(&base, "v2.0.0")
        .env("MVM_TEST_INVOCATION_LOG", &log)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "a broken release must not install"
    );
    assert_eq!(host.mvmctl_version(), "mvmctl v1.0.0");
    assert_eq!(host.snapshot(), before, "a refused upgrade changes nothing");
    let invocations = std::fs::read_to_string(&log).unwrap_or_default();
    // The broken mvmctl logs the path it ran through. The installed v1 also
    // logs, its arguments, when the installer probes it as a signature
    // verifier; that is the old binary, so it is not what this test is about.
    let broken_runs: Vec<&str> = invocations
        .lines()
        .filter(|line| line.starts_with('/'))
        .collect();
    assert!(
        !broken_runs.is_empty() && broken_runs.iter().all(|path| path.contains("/lib/mvm/")),
        "the broken mvmctl must be caught from its release directory, before any PATH \
         entry reaches it: {invocations}"
    );
}

/// An installed mvmctl that knows `env verify-release`: answers the help probe,
/// records each verification, and exits with `MVM_TEST_VERIFY_STATUS`.
fn verifying_mvmctl(version: &str) -> String {
    format!(
        "#!/bin/sh\ncase \"$*\" in\n  'env verify-release --help') echo 'Usage: mvmctl env verify-release --tag <TAG> <ARCHIVE>'; exit 0 ;;\n  'env verify-release '*) printf '%s\\n' \"$*\" >> \"$MVM_TEST_INVOCATION_LOG\"; exit \"${{MVM_TEST_VERIFY_STATUS:-0}}\" ;;\nesac\necho 'mvmctl {version}'\n"
    )
}

/// Serve a verifier-capable v1 and a v2, optionally with v2's bundle, and
/// install v1 so the upgrade to v2 has an mvmctl to verify with.
fn host_with_verifier(publish_bundle: bool) -> (Host, String, mpsc::Sender<()>) {
    let v1 = Release::new("v1.0.0").with_mvmctl(verifying_mvmctl("v1.0.0"));
    let v2 = if publish_bundle {
        Release::new("v2.0.0")
    } else {
        Release::new("v2.0.0").without_bundle()
    };
    let mut routes = v1.routes();
    routes.extend(v2.routes());
    let (base, stop) = serve(routes);
    let host = Host::new();
    host.install_ok(&base, "v1.0.0");
    (host, base, stop)
}

#[test]
fn install_sh_verifies_the_signature_with_the_installed_mvmctl() {
    let log_dir = tempfile::tempdir().unwrap();
    let log = log_dir.path().join("verifications.log");
    let (host, base, _stop) = host_with_verifier(true);

    let output = host
        .installer(&base, "v2.0.0")
        .env("MVM_TEST_INVOCATION_LOG", &log)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(host.mvmctl_version(), "mvmctl v2.0.0");
    let verifications = std::fs::read_to_string(&log).unwrap();
    assert!(
        verifications.contains(&Release::archive_name()) && verifications.contains("--tag v2.0.0"),
        "the installed mvmctl must verify the new archive under its tag: {verifications}"
    );
}

#[test]
fn install_sh_refuses_an_archive_the_installed_mvmctl_rejects() {
    let log_dir = tempfile::tempdir().unwrap();
    let (host, base, _stop) = host_with_verifier(true);
    let before = host.snapshot();

    let output = host
        .installer(&base, "v2.0.0")
        .env("MVM_TEST_INVOCATION_LOG", log_dir.path().join("log"))
        .env("MVM_TEST_VERIFY_STATUS", "1")
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "a rejected signature must not install"
    );
    assert!(stderr(&output).contains("signature verification failed"));
    assert_eq!(host.snapshot(), before, "a refused upgrade changes nothing");
}

#[test]
fn explicit_archive_pin_is_enforced_with_an_installed_verifier() {
    let (host, base, _stop) = host_with_verifier(true);
    let before = host.snapshot();
    let log = host.root.join("pin-verifier.log");
    for skip_manifest in ["0", "1"] {
        let output = host
            .installer(&base, "v2.0.0")
            .env("MVM_TRUSTED_ARCHIVE_SHA256", "0".repeat(64))
            .env("MVM_SKIP_HASH_VERIFY", skip_manifest)
            .env("MVM_TEST_INVOCATION_LOG", &log)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(stderr(&output).contains("trusted archive SHA-256 mismatch"));
        assert_eq!(host.snapshot(), before);
        assert!(
            !log.exists(),
            "reject different bytes before asking the verifier"
        );
    }
}

#[test]
fn explicit_archive_pin_is_enforced_with_cosign_on_path() {
    use std::os::unix::fs::PermissionsExt;

    let release = Release::new("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();
    let tools = host.root.join("tools");
    std::fs::create_dir(&tools).unwrap();
    let cosign = tools.join("cosign");
    std::fs::write(&cosign, stub_cosign()).unwrap();
    std::fs::set_permissions(&cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
    let log = host.root.join("pin-cosign.log");
    for skip_manifest in ["0", "1"] {
        let output = host
            .installer(&base, "v9.9.9")
            .env("PATH", format!("{}:{}", tools.display(), test_tool_path()))
            .env("MVM_TRUSTED_ARCHIVE_SHA256", "0".repeat(64))
            .env("MVM_SKIP_HASH_VERIFY", skip_manifest)
            .env("MVM_TEST_INVOCATION_LOG", &log)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(stderr(&output).contains("trusted archive SHA-256 mismatch"));
        assert!(!host.bin().join("mvmctl").exists());
        assert!(!log.exists(), "reject different bytes before asking cosign");
    }
}

#[test]
fn install_sh_refuses_a_missing_bundle_once_it_can_verify() {
    let (host, base, _stop) = host_with_verifier(false);
    let before = host.snapshot();

    let output = host.install(&base, "v2.0.0");
    assert!(
        !output.status.success(),
        "an unsigned release must not install"
    );
    assert!(stderr(&output).contains("no signature bundle"));
    assert_eq!(host.snapshot(), before, "a refused upgrade changes nothing");
}

#[test]
fn install_sh_rolls_back_when_the_switched_release_fails_through_path() {
    // Runs from its release directory but fails when reached through the PATH
    // entry, so the failure surfaces only after `current` has been switched.
    let fails_through_path =
        "#!/bin/sh\ncase \"$0\" in\n  */lib/mvm/*) echo 'mvmctl v2.0.0' ;;\n  *) exit 4 ;;\nesac\n";
    let good = Release::new("v1.0.0").with_hostbins(vec!["mvm-hvf-supervisor".to_owned()]);
    let failing = Release::new("v2.0.0")
        .with_mvmctl(fails_through_path.to_owned())
        .with_hostbins(vec![
            "mvm-hvf-supervisor".to_owned(),
            "mvm-broker".to_owned(),
            "mvm-audit-signer".to_owned(),
        ]);
    let (base, _stop) = serve_releases(&[&good, &failing]);

    let host = Host::new();
    host.install_ok(&base, "v1.0.0");
    // A link of the user's own that the new release's entry replaces.
    std::os::unix::fs::symlink("/opt/elsewhere/mvm-broker", host.bin().join("mvm-broker")).unwrap();
    let before = host.snapshot();

    let output = host.install(&base, "v2.0.0");
    assert!(
        !output.status.success(),
        "a release that fails after the switch must not install"
    );
    assert!(
        stderr(&output).contains("previous release"),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.mvmctl_version(), "mvmctl v1.0.0");
    assert_eq!(
        host.snapshot(),
        before,
        "rollback restores current and the replaced link, and drops the new release \
         and its new PATH entries"
    );
}

#[test]
fn install_sh_adopts_an_unversioned_install_so_its_upgrade_can_roll_back() {
    use std::os::unix::fs::PermissionsExt;
    let broken = Release::new("v2.0.0").with_mvmctl("#!/bin/sh\nexit 3\n".to_owned());
    let good = Release::new("v3.0.0");
    let (base, _stop) = serve_releases(&[&broken, &good]);

    let host = Host::new();
    std::fs::create_dir_all(host.bin().join("assets")).unwrap();
    std::fs::write(host.bin().join("assets/mvmctl.entitlements"), "<plist/>").unwrap();
    for (name, body) in [
        ("mvmctl", stub_mvmctl("v1.0.0")),
        ("mvm-hvf-supervisor", "#!/bin/sh\n".to_owned()),
        ("mvm-libkrun-supervisor", "#!/bin/sh\n".to_owned()),
        ("unrelated-tool", "#!/bin/sh\n".to_owned()),
    ] {
        let path = host.bin().join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let output = host.install(&base, "v2.0.0");
    assert!(!output.status.success());
    assert_eq!(host.mvmctl_version(), "mvmctl v1.0.0");
    assert_eq!(host.current_target(), host.lib().join("1-unversioned"));

    // A second attempt reuses the preserved install rather than refusing the
    // files it already carried.
    host.install_ok(&base, "v3.0.0");
    assert_eq!(host.mvmctl_version(), "mvmctl v3.0.0");
    assert_eq!(host.release_dirs(), vec!["1-unversioned", "2-v3.0.0"]);
    assert!(
        !host.bin().join("mvm-libkrun-supervisor").exists(),
        "the upgrade must remove the old libkrun payload"
    );
    assert!(
        host.lib()
            .join("1-unversioned/mvm-libkrun-supervisor")
            .is_file(),
        "and kept with the preserved install"
    );
    assert!(
        !std::fs::symlink_metadata(host.bin().join("unrelated-tool"))
            .unwrap()
            .is_symlink(),
        "a file the old installer never made is not mvm's to move"
    );
}

#[test]
fn install_sh_refuses_to_replace_an_entry_it_did_not_create() {
    let release = Release::new("v1.0.0");
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    std::fs::create_dir_all(host.bin().join("assets")).unwrap();
    std::fs::write(host.bin().join("assets/thesis.tex"), "chapter one").unwrap();

    let output = host.install(&base, "v1.0.0");
    assert!(!output.status.success(), "a foreign directory must refuse");
    assert!(
        stderr(&output).contains("did not create"),
        "{}",
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(host.bin().join("assets/thesis.tex")).unwrap(),
        "chapter one"
    );
    assert!(!host.bin().join("mvmctl").exists());
    assert!(
        !host.lib().exists(),
        "a failed first install leaves no library"
    );
}

/// A library directory holding someone's numbered directories.
fn populate_unrelated_numbered_dirs(dir: &Path) {
    for (name, file) in [("2024-photos", "beach.jpg"), ("1-intro", "notes.md")] {
        std::fs::create_dir_all(dir.join(name)).unwrap();
        std::fs::write(dir.join(name).join(file), "keep me").unwrap();
    }
}

#[test]
fn install_and_uninstall_refuse_an_unmarked_library_directory() {
    let release = Release::new("v1.0.0");
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    std::fs::create_dir_all(host.bin()).unwrap();
    populate_unrelated_numbered_dirs(&host.lib());
    let before = host.snapshot();

    let output = host.install(&base, "v1.0.0");
    assert!(!output.status.success(), "an unmarked library must refuse");
    assert!(
        stderr(&output).contains("was not created by install.sh"),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.snapshot(), before);

    let output = host
        .script("uninstall.sh")
        .env("MVM_INSTALL_LIB_DIR", host.lib())
        .arg("--purge")
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "finding nothing to remove is not success"
    );
    assert!(
        stderr(&output).contains("leaving it untouched"),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.snapshot(), before);
}

#[test]
fn install_and_uninstall_leave_unmarked_numbered_dirs_in_their_library_alone() {
    let releases: Vec<Release> = ["v1.0.0", "v2.0.0", "v3.0.0"]
        .iter()
        .map(|version| Release::new(version))
        .collect();
    let (base, _stop) = serve_releases(&releases.iter().collect::<Vec<_>>());

    let host = Host::new();
    let install_keeping_two = |version: &str| {
        let output = host
            .installer(&base, version)
            .env("MVM_INSTALL_KEEP", "2")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
    };
    install_keeping_two("v1.0.0");
    populate_unrelated_numbered_dirs(&host.lib());
    install_keeping_two("v2.0.0");
    // A release a crashed run never finished: marked, but still staging, and
    // newer than the complete release that must survive the next prune.
    std::fs::create_dir_all(host.lib().join("3-v0.9.0")).unwrap();
    std::fs::write(host.lib().join("3-v0.9.0/.mvm-release"), "staging\n").unwrap();
    install_keeping_two("v3.0.0");
    assert_eq!(
        host.release_dirs(),
        vec!["1-intro", "2-v2.0.0", "2024-photos", "4-v3.0.0"],
        "only marked releases are numbered from, counted and pruned; the staging one \
         is removed without taking a complete release's place"
    );

    let output = host.script("uninstall.sh").output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(host.release_dirs(), vec!["1-intro", "2024-photos"]);
    for (name, file) in [("2024-photos", "beach.jpg"), ("1-intro", "notes.md")] {
        assert_eq!(
            std::fs::read_to_string(host.lib().join(name).join(file)).unwrap(),
            "keep me"
        );
    }
    assert!(!host.bin().join("mvmctl").exists());
}

#[test]
fn install_sh_refuses_a_current_that_is_not_a_link() {
    let release = Release::new("v1.0.0");
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    std::fs::create_dir_all(host.bin()).unwrap();
    std::fs::create_dir_all(host.lib().join("current")).unwrap();
    std::fs::write(host.lib().join(".mvm-lib"), "").unwrap();
    let before = host.snapshot();

    let output = host.install(&base, "v1.0.0");
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("not a link"),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.snapshot(), before);
}

#[test]
fn install_sh_clears_temporary_links_a_crashed_run_left() {
    let (base, _stop) = serve_releases(&[&Release::new("v1.0.0"), &Release::new("v2.0.0")]);

    let host = Host::new();
    host.install_ok(&base, "v1.0.0");
    std::os::unix::fs::symlink("/nowhere", host.bin().join("mvmctl.mvm-new.4242")).unwrap();
    std::os::unix::fs::symlink("/nowhere", host.lib().join("current.mvm-new.4242")).unwrap();
    std::fs::write(host.bin().join("notes.mvm-new.txt"), "mine").unwrap();

    host.install_ok(&base, "v2.0.0");
    assert!(
        std::fs::symlink_metadata(host.bin().join("mvmctl.mvm-new.4242")).is_err()
            && std::fs::symlink_metadata(host.lib().join("current.mvm-new.4242")).is_err(),
        "stale temporary links must be removed"
    );
    assert!(host.bin().join("notes.mvm-new.txt").is_file());
}

#[test]
fn install_and_uninstall_refuse_while_another_run_holds_the_lock() {
    let (base, _stop) = serve_releases(&[&Release::new("v1.0.0"), &Release::new("v2.0.0")]);

    let host = Host::new();
    host.install_ok(&base, "v1.0.0");
    std::fs::create_dir(host.lib().join(".install.lock")).unwrap();
    let before = host.snapshot();

    let output = host.install(&base, "v2.0.0");
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("in progress"),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.snapshot(), before);

    let output = host.script("uninstall.sh").output().unwrap();
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("in progress"),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.snapshot(), before);
}

/// A `sudo` first on `PATH` that records that it was called.
fn recording_sudo(host: &Host) -> (String, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let fake_bin = host.root.join("fake-sudo");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let marker = host.root.join("sudo-called");
    let sudo = fake_bin.join("sudo");
    std::fs::write(
        &sudo,
        format!("#!/bin/sh\n: > \"{}\"\nexit 1\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
    (
        format!("{}:{}", fake_bin.display(), test_tool_path()),
        marker,
    )
}

/// Run `command` with `locked` read-only, or `None` for a user (root) who can
/// write it regardless.
fn output_with_read_only(locked: &Path, command: &mut Command) -> Option<Output> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(locked, std::fs::Permissions::from_mode(0o555)).unwrap();
    let probe = locked.join(".probe");
    let output = if std::fs::write(&probe, b"").is_ok() {
        std::fs::remove_file(&probe).unwrap();
        None
    } else {
        Some(command.output().unwrap())
    };
    std::fs::set_permissions(locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    output
}

#[test]
fn install_sh_refuses_an_unwritable_install_before_any_download_and_creates_nothing() {
    // Nothing listens here: a refusal that came after a download would report
    // the download instead.
    const NOWHERE: &str = "http://127.0.0.1:1";
    let host = Host::new();
    let (path, sudo_called) = recording_sudo(&host);
    let local = host.home().join(".local");
    // (the locked directory, MVM_INSTALL_DIR, the base the message suggests)
    let cases = [
        (host.bin(), host.bin(), "$HOME/.local"),
        (host.root.join("lib"), host.bin(), "$HOME/.local"),
        (local.join("bin"), local.join("bin"), "$HOME/.mvm-install"),
    ];
    for (locked, install_dir, suggested) in cases {
        std::fs::create_dir_all(&locked).unwrap();
        let before = host.snapshot();
        let mut command = host.installer_base(NOWHERE);
        command
            .env("PATH", &path)
            .env("MVM_INSTALL_DIR", &install_dir)
            .env("MVM_VERSION", "v1.0.0")
            .args(["--backend", "qemu"]);
        let Some(output) = output_with_read_only(&locked, &mut command) else {
            return;
        };

        assert!(!output.status.success());
        let message = stderr(&output);
        for expected in [
            "never elevates".to_owned(),
            "MVM_VERSION='v1.0.0' ".to_owned(),
            "MVM_INSTALL_BACKEND='qemu' ".to_owned(),
            format!(r#"MVM_INSTALL_DIR="{suggested}/bin""#),
            format!(r#"MVM_INSTALL_LIB_DIR="{suggested}/lib/mvm""#),
            format!(r#"export PATH="{suggested}/bin:$PATH""#),
        ] {
            assert!(message.contains(&expected), "{expected} in: {message}");
        }
        assert!(!sudo_called.exists(), "sudo must never run: {message}");
        assert_eq!(host.snapshot(), before, "a refusal creates nothing");
        std::fs::remove_dir_all(&locked).unwrap();
    }
}

#[test]
fn uninstall_of_an_install_it_cannot_remove_does_the_users_part_and_names_the_rest() {
    let (base, _stop) = serve_releases(&[&Release::new("v1.0.0")]);
    for locked_lib in [false, true] {
        let host = Host::new();
        host.install_ok(&base, "v1.0.0");
        std::fs::create_dir_all(host.mvm_home()).unwrap();
        let (path, sudo_called) = recording_sudo(&host);
        let log = host.root.join("invocations");
        let locked = if locked_lib { host.lib() } else { host.bin() };
        let admin = format!(
            "MVM_INSTALL_DIR='{}' MVM_INSTALL_LIB_DIR='{}' sh -s -- uninstall",
            host.bin().display(),
            host.lib().display()
        );

        let before = host.snapshot();
        let mut dry_run = host.script("uninstall.sh");
        dry_run.env("PATH", &path).args(["--dry-run", "--purge"]);
        let Some(output) = output_with_read_only(&locked, &mut dry_run) else {
            return;
        };
        let said = format!("{}{}", stdout(&output), stderr(&output));
        assert!(said.contains("would be refused"), "{said}");
        assert!(said.contains(&admin), "{said}");
        assert!(!said.contains("would run: rm"), "{said}");
        assert_eq!(host.snapshot(), before);

        let installed = host.install_snapshot();
        let mut uninstall = host.script("uninstall.sh");
        uninstall
            .env("PATH", &path)
            .env("MVM_TEST_INVOCATION_LOG", &log)
            .arg("--purge");
        let output = output_with_read_only(&locked, &mut uninstall).unwrap();

        assert!(!output.status.success(), "the install is still there");
        let message = stderr(&output);
        assert!(message.contains("never elevates"), "{message}");
        assert!(message.contains("Stop any machines"), "{message}");
        assert!(message.contains(&admin), "{message}");
        assert!(!message.contains("sudo "), "{message}");
        assert!(!sudo_called.exists(), "sudo must never run: {message}");
        let invoked = std::fs::read_to_string(&log).unwrap();
        assert!(invoked.contains("env uninstall --quiesce"), "{invoked}");
        assert!(
            !host.mvm_home().exists(),
            "--purge removes the user's state"
        );
        let mut after = host.install_snapshot();
        after.retain(|path| path != &log.display().to_string());
        assert_eq!(after, installed, "the install is left whole");
    }
}

#[cfg(target_os = "macos")]
fn fake_codesign(host: &Host) -> (String, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let fake_bin = host.root.join("fake-bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let log = host.root.join("codesign.log");
    let codesign = fake_bin.join("codesign");
    std::fs::write(
        &codesign,
        format!(
            "#!/bin/sh\n[ \"$1\" = --verify ] && exit 0\n[ \"$1\" = --sign ] || exit 1\n[ -z \"${{FAKE_CODESIGN_FAIL:-}}\" ] || {{ echo 'signing refused' >&2; exit 1; }}\nprintf '%s\\n' \"$*\" >> \"{}\"\n",
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&codesign, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", fake_bin.display());
    (path, log)
}

#[cfg(target_os = "macos")]
fn fake_sw_vers(host: &Host, version: &str) {
    use std::os::unix::fs::PermissionsExt;
    let tool = host.root.join("fake-bin/sw_vers");
    std::fs::write(&tool, format!("#!/bin/sh\nprintf '%s\\n' '{version}'\n")).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn install_sh_refuses_macos_below_26_and_never_stages_libkrun_at_or_above_it() {
    // A release that predates components.tsv and carries the libkrun payload.
    let release = Release::new("v9.9.9")
        .with_hostbins(required_hostbins(host_target()))
        .with_libkrun_tier();
    let (base, _stop) = serve_releases(&[&release]);

    for (version, supported) in [
        ("13.6", false),
        ("15.7", false),
        ("25.9", false),
        ("26.0", true),
        ("27.1", true),
    ] {
        let host = Host::new();
        let (path, _log) = fake_codesign(&host);
        fake_sw_vers(&host, version);
        let output = host
            .installer(&base, "v9.9.9")
            .env_remove("MVM_SKIP_CODESIGN")
            .env("PATH", path)
            .output()
            .unwrap();
        if !supported {
            assert!(!output.status.success(), "macOS {version} must be refused");
            assert_eq!(
                stderr(&output).trim(),
                format!(
                    "[mvm] ERROR: {}",
                    mvm_core::platform::UNSUPPORTED_HOST_MESSAGE
                ),
                "macOS {version} gets the one sentence mvmctl prints"
            );
            assert!(!host.bin().join("mvmctl").exists(), "nothing is installed");
            continue;
        }
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(host.bin().join("mvm-hvf-supervisor").exists());
        assert!(!host.bin().join("mvm-libkrun-supervisor").exists());
        for payload in [
            "lib/libkrun.1.dylib",
            "lib/libkrunfw.5.dylib",
            "licenses/libkrun-APACHE-2.0.txt",
            "sources/libkrunfw-macos-host.patch",
            "SOURCE-OFFER.txt",
            "SOURCE-PINS",
        ] {
            assert!(
                !host.current_target().join(payload).exists(),
                "macOS {version} must not stage {payload}"
            );
        }
    }
}

// ── Table-driven backend selection (components.tsv) ─────────────────────
//
// Releases carrying `components.tsv` stage the backend the table and the
// just-extracted `mvmctl backend detect --plain` select, and nothing else.
// The stub mvmctl answers detect with `MVM_TEST_BACKEND_DETECT` (the real
// host default by default); `fake_sw_vers` pins the macOS window cases on
// any macOS host.

/// A release shaped like one the workflow publishes today: the host binaries
/// and the generated component table.
fn table_release(version: &str) -> Release {
    Release::new(version)
        .with_hostbins(required_hostbins(host_target()))
        .with_components_tsv()
}

/// The libkrun row releases published before the tier was dropped carry in
/// their own `components.tsv`.
#[cfg(target_os = "macos")]
const PUBLISHED_LIBKRUN_ROW: &str = "libkrun\taarch64-apple-darwin\t13\t26\tno\tyes\tyes\tbin:mvm-libkrun-supervisor dir:lib dir:licenses dir:sources file:SOURCE-OFFER.txt file:SOURCE-PINS";

#[cfg(target_os = "macos")]
fn table_install(host: &Host, base: &str, version: &str, macos: &str, detect: &str) -> Output {
    let (path, _log) = fake_codesign(host);
    fake_sw_vers(host, macos);
    host.installer(base, version)
        .env_remove("MVM_SKIP_CODESIGN")
        .env("PATH", path)
        .env("MVM_TEST_BACKEND_DETECT", detect)
        .output()
        .unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn install_sh_table_stages_only_the_selected_backend() {
    // An already-published release: its archive carries the libkrun payload
    // and its own table names those files.
    let mut hostbins = required_hostbins(host_target());
    hostbins.push("mvm-libkrun-supervisor".to_owned());
    let release = Release::new("v9.9.9")
        .with_hostbins(hostbins)
        .with_components_tsv()
        .with_components_tsv_rows(&[PUBLISHED_LIBKRUN_ROW])
        .with_libkrun_tier();
    let (base, _stop) = serve_releases(&[&release]);

    // macOS 26+ selects hvf and stages no libkrun file.
    let host = Host::new();
    let output = table_install(&host, &base, "v9.9.9", "26.0", "hvf");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(host.current_target().join("mvm-hvf-supervisor").is_file());
    for payload in [
        "mvm-libkrun-supervisor",
        "lib",
        "licenses",
        "sources",
        "SOURCE-OFFER.txt",
        "SOURCE-PINS",
    ] {
        assert!(
            !host.current_target().join(payload).exists(),
            "macOS 26+ must not stage {payload}"
        );
    }
    assert!(
        stdout(&output).contains("Installed backend: hvf (macOS 26, Apple Silicon)"),
        "the printed line names the choice: {}",
        stdout(&output)
    );
}

#[test]
fn install_sh_table_prints_the_detected_backend_without_a_prompt() {
    let release = table_release("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    let output = host.install(&base, "v9.9.9");
    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(
        stdout.contains(&format!("Installed backend: {}", host_install_default())),
        "the printed line names the detected backend: {stdout}"
    );
    // stdin is /dev/null and MVM_INSTALL_TTY is pinned empty: no prompt.
    assert!(
        !stdout.contains("More than one backend"),
        "no terminal means no picker: {stdout}"
    );
}

#[test]
fn install_sh_backend_flag_refuses_a_backend_wrong_for_the_host() {
    let release = table_release("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);

    // A backend whose window never contains this host.
    let (bogus, valid) = if cfg!(target_os = "macos") {
        ("firecracker", host_install_default())
    } else {
        ("hvf", "qemu".to_owned())
    };
    let host = Host::new();
    let output = host
        .installer(&base, "v9.9.9")
        .arg("--backend")
        .arg(bogus)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "--backend {bogus} must be refused on this host"
    );
    let stderr = stderr(&output);
    assert!(
        stderr.contains(&format!("backend '{bogus}' is not supported on this host")),
        "the refusal names the rejected backend: {stderr}"
    );
    assert!(
        stderr.contains(&valid),
        "the refusal lists the valid names: {stderr}"
    );
    assert!(!host.bin().join("mvmctl").exists(), "no partial install");

    // The same refusal reads MVM_INSTALL_BACKEND.
    let host = Host::new();
    let output = host
        .installer(&base, "v9.9.9")
        .env("MVM_INSTALL_BACKEND", bogus)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "MVM_INSTALL_BACKEND={bogus} must refuse"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn install_sh_backend_flag_stages_the_requested_tier() {
    let release = table_release("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);

    // On macOS 26, asking for the auto tier by name stages the same set.
    let host = Host::new();
    let output = host
        .installer(&base, "v9.9.9")
        .arg("--backend=hvf")
        .env("MVM_TEST_BACKEND_DETECT", "hvf")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(host.current_target().join("mvm-hvf-supervisor").is_file());
    assert!(
        !host
            .current_target()
            .join("mvm-libkrun-supervisor")
            .exists()
    );
}

/// A synthetic viable row for this host's target, so the picker has a real
/// second choice on any host tier. `testalt` owns no files.
fn testalt_row() -> String {
    format!("testalt\t{}\t-\t-\tno\tno\tyes\t-", host_target())
}

#[test]
fn install_sh_picker_offers_every_viable_backend_and_takes_the_answer() {
    let release = table_release("v9.9.9").with_components_tsv_rows(&[&testalt_row()]);
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    let answer = host.root.join("picker-answer");
    std::fs::write(&answer, "testalt\n").unwrap();
    let output = host
        .installer(&base, "v9.9.9")
        .env("MVM_INSTALL_TTY", &answer)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    let default = host_install_default();
    assert!(
        stdout.contains("More than one backend can serve this host"),
        "two viable backends and a terminal means the picker: {stdout}"
    );
    assert!(
        stdout.contains(&format!("{default} (default)")),
        "the auto choice is marked: {stdout}"
    );
    assert!(
        stdout.contains("testalt"),
        "the viable rows are listed: {stdout}"
    );
    assert!(
        stdout.contains("Installed backend: testalt"),
        "the answer wins: {stdout}"
    );
}

#[test]
fn install_sh_picker_falls_back_to_auto_on_no_answer() {
    let release = table_release("v9.9.9").with_components_tsv_rows(&[&testalt_row()]);
    let (base, _stop) = serve_releases(&[&release]);

    // An immediately-EOF answer source reads as Enter: the auto choice.
    let host = Host::new();
    let answer = host.root.join("picker-answer");
    std::fs::write(&answer, "").unwrap();
    let output = host
        .installer(&base, "v9.9.9")
        .env("MVM_INSTALL_TTY", &answer)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains(&format!("Installed backend: {}", host_install_default())),
        "no answer takes the default: {}",
        stdout(&output)
    );
}

#[test]
fn install_sh_refuses_backend_selection_for_a_pre_table_release() {
    let release = Release::new("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    let output = host
        .installer(&base, "v9.9.9")
        .arg("--backend")
        .arg("qemu")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("predates backend selection"),
        "{}",
        stderr(&output)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn install_sh_upgrade_removes_the_files_the_table_no_longer_owns() {
    let legacy = Release::new("v1.0.0")
        .with_hostbins(required_hostbins(host_target()))
        .with_libkrun_tier();
    let current = table_release("v2.0.0").with_components_tsv_rows(&[&testalt_row()]);
    let (base, _stop) = serve_releases(&[&legacy, &current]);

    // v1 predates components.tsv, so it stages the hvf supervisor.
    let host = Host::new();
    let output = table_install(&host, &base, "v1.0.0", "26.0", "hvf");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(host.bin().join("mvm-hvf-supervisor").exists());

    // The table-driven upgrade selects a backend that owns no files: the hvf
    // supervisor is not the selected backend's file, so the new release drops
    // it and its PATH entry goes with it. The kept v1 release is untouched.
    let output = table_install(&host, &base, "v2.0.0", "26.0", "testalt");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        !stdout(&output).contains("Choose a backend"),
        "an explicitly empty MVM_INSTALL_TTY must not open the caller's terminal"
    );
    assert!(
        !host.bin().join("mvm-hvf-supervisor").exists(),
        "the dropped backend leaves PATH"
    );
    assert!(
        !host.current_target().join("mvm-hvf-supervisor").exists(),
        "and the new release directory"
    );
    assert!(
        host.lib()
            .join("1-v1.0.0")
            .join("mvm-hvf-supervisor")
            .exists(),
        "the preserved release keeps its own set"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn install_sh_refuses_a_tampered_libkrun_payload_by_the_archive_digest() {
    let good = table_release("v9.9.9");
    // Same release, different lib/ bytes: the manifest records the untampered
    // digest, so the tampered archive must die at the checksum before staging.
    let tampered = Release::new("v9.9.9")
        .with_hostbins(required_hostbins(host_target()))
        .with_components_tsv()
        .with_tampered_libkrun_payload();
    let mut routes: std::collections::HashMap<String, Vec<u8>> =
        good.routes().into_iter().collect();
    let archive = Release::archive_name();
    let base_path = format!("/tinylabscom/mvm/releases/download/v9.9.9/{archive}");
    routes.insert(base_path, tampered.tarball());
    let (base, _stop) = serve(routes.into_iter().collect());

    let host = Host::new();
    let output = host.install(&base, "v9.9.9");
    assert!(
        !output.status.success(),
        "a tampered payload must not install"
    );
    assert!(
        stderr(&output).contains("checksum mismatch"),
        "{}",
        stderr(&output)
    );
    assert!(!host.bin().join("mvmctl").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn install_sh_preserves_developer_id_with_bundled_profiles_and_refuses_missing_entitlements() {
    use std::os::unix::fs::PermissionsExt;
    let release = Release::new("v9.9.9");
    let (base, _stop) = serve_releases(&[&release]);
    for entitled in [true, false] {
        let host = Host::new();
        let fake_bin = host.root.join("fake-bin");
        std::fs::create_dir_all(&fake_bin).unwrap();
        let tool = fake_bin.join("codesign");
        // Stub identity/entitlement results are control-flow evidence only;
        // no real Developer ID identity is available in these unit tests.
        std::fs::write(
            &tool,
            format!(
                "#!/bin/sh\ncase \"$1\" in\n--verify) exit 0;;\n-dvv) echo 'Authority=Developer ID Application: Fixture'; exit 0;;\n-d) {} exit 0;;\n--sign) echo 'must not replace Developer ID' >&2; exit 99;;\nesac\n",
                if entitled { "echo '<key>com.apple.security.virtualization</key><true/><key>com.apple.security.hypervisor</key><true/>';" } else { "" },
            ),
        ).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = host
            .installer(&base, "v9.9.9")
            .env_remove("MVM_SKIP_CODESIGN")
            .env(
                "PATH",
                format!("{}:{}", fake_bin.display(), test_tool_path()),
            )
            .output()
            .unwrap();
        assert_eq!(output.status.success(), entitled, "{}", stderr(&output));
        if !entitled {
            assert!(stderr(&output).contains("refusing to replace its signature"));
            assert!(!host.bin().join("mvmctl").exists());
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn install_sh_codesigns_each_binary_with_its_role_profile() {
    let mut hostbins = required_hostbins(host_target());
    hostbins.push("mvm-libkrun-supervisor".to_owned());
    let release = Release::new("v9.9.9").with_hostbins(hostbins.clone());
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    let (path, log) = fake_codesign(&host);
    let output = host
        .installer(&base, "v9.9.9")
        .env_remove("MVM_SKIP_CODESIGN")
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "install.sh should sign the VM targets: {}",
        stderr(&output)
    );

    let log = std::fs::read_to_string(log).unwrap();
    let profile_for = |binary: &str| -> Option<String> {
        log.lines().find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (target, rest) = fields.split_last()?;
            let profile = rest.last()?;
            (Path::new(target).file_name()? == binary).then(|| (*profile).to_owned())
        })
    };
    assert!(
        profile_for("mvmctl").is_some_and(|p| p.ends_with("/assets/mvmctl.entitlements")),
        "mvmctl must carry the virtualization profile: {log}"
    );
    assert!(
        profile_for("mvm-hvf-supervisor")
            .is_some_and(|p| p.ends_with("/assets/mvm-supervisor.entitlements")),
        "the HVF supervisor must carry the hypervisor profile: {log}"
    );
    for hostbin in hostbins
        .iter()
        .filter(|name| name.as_str() != "mvm-hvf-supervisor")
    {
        assert!(
            profile_for(hostbin).is_none(),
            "{hostbin} needs no entitlement and must keep its own signature: {log}"
        );
    }
    assert!(
        !host.bin().join("mvm-libkrun-supervisor").exists(),
        "an install never stages the libkrun supervisor"
    );
}

#[cfg(target_os = "macos")]
fn install_with_codesign(host: &Host, base: &str, version: &str, fail_signing: bool) -> Output {
    let (path, _log) = fake_codesign(host);
    let mut command = host.installer(base, version);
    command.env_remove("MVM_SKIP_CODESIGN").env("PATH", &path);
    if fail_signing {
        command.env("FAKE_CODESIGN_FAIL", "1");
    }
    command.output().unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn install_sh_keeps_the_previous_release_when_codesign_fails() {
    let (base, _stop) = serve_releases(&[&Release::new("v1.0.0"), &Release::new("v2.0.0")]);

    let host = Host::new();
    let output = install_with_codesign(&host, &base, "v1.0.0", false);
    assert!(output.status.success(), "{}", stderr(&output));
    let before = host.snapshot();

    let output = install_with_codesign(&host, &base, "v2.0.0", true);
    assert!(
        !output.status.success(),
        "a signing failure must fail the install"
    );
    assert!(
        stderr(&output).contains("codesign failed"),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.mvmctl_version(), "mvmctl v1.0.0");
    assert_eq!(host.snapshot(), before);
}

#[cfg(target_os = "macos")]
#[test]
fn install_sh_keeps_the_previous_release_when_a_required_profile_is_missing() {
    let (base, _stop) = serve_releases(&[
        &Release::new("v1.0.0"),
        &Release::new("v2.0.0").without_entitlements(),
    ]);

    let host = Host::new();
    let output = install_with_codesign(&host, &base, "v1.0.0", false);
    assert!(output.status.success(), "{}", stderr(&output));
    let before = host.snapshot();

    let output = install_with_codesign(&host, &base, "v2.0.0", false);
    assert!(
        !output.status.success(),
        "an unsignable mvmctl must fail the install"
    );
    assert!(
        stderr(&output).contains("missing entitlement profile"),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.mvmctl_version(), "mvmctl v1.0.0");
    assert_eq!(host.snapshot(), before);
}

/// Every published release through v0.17.0 shipped its entitlement profiles
/// under `resources/`, not `assets/`. install.sh must find them there too,
/// sign with them, and leave the release directory carrying them under
/// `assets/` — the one path codesign (and any later re-sign) reads.
#[cfg(target_os = "macos")]
#[test]
fn install_sh_signs_from_resources_when_assets_has_no_profiles() {
    let release = Release::new("v9.9.9").entitlements_under_resources();
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    let output = install_with_codesign(&host, &base, "v9.9.9", false);
    assert!(
        output.status.success(),
        "a release shipping entitlement profiles only under resources/ must still install: {}",
        stderr(&output)
    );

    assert_eq!(
        std::fs::read(host.current_target().join("assets/mvmctl.entitlements")).unwrap(),
        MVMCTL_ENTITLEMENTS,
        "the profile found under resources/ must be installed into assets/"
    );
    assert_eq!(
        std::fs::read(
            host.current_target()
                .join("assets/mvm-supervisor.entitlements")
        )
        .unwrap(),
        SUPERVISOR_ENTITLEMENTS,
    );
    assert!(
        host.bin().join("assets/mvmctl.entitlements").is_file(),
        "the assets/ PATH entry must include the profile backfilled from resources/"
    );
}

/// A release that ships a profile at both locations must be signed with the
/// one under `assets/`, never the one under `resources/`.
#[cfg(target_os = "macos")]
#[test]
fn install_sh_prefers_assets_when_both_locations_carry_a_profile() {
    let release = Release::new("v9.9.9").entitlements_under_both();
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    let output = install_with_codesign(&host, &base, "v9.9.9", false);
    assert!(output.status.success(), "{}", stderr(&output));

    assert_eq!(
        std::fs::read(host.current_target().join("assets/mvmctl.entitlements")).unwrap(),
        MVMCTL_ENTITLEMENTS,
        "assets/ must win over resources/ when a release ships a profile at both"
    );
    assert_eq!(
        std::fs::read(
            host.current_target()
                .join("assets/mvm-supervisor.entitlements")
        )
        .unwrap(),
        SUPERVISOR_ENTITLEMENTS,
    );
}

/// A real Mach-O this test can ad-hoc sign with an arbitrary entitlement.
/// `codesign --sign - --entitlements ...` reports success against a plain
/// shell-script stub too, but embeds no entitlements at all in that case —
/// entitlements only ever land in a signature over the Mach-O format — so the
/// shell-script `mvmctl`/hostbin stubs used everywhere else in this file
/// cannot stand in for an already-entitled binary.
#[cfg(target_os = "macos")]
fn stand_in_macho() -> Vec<u8> {
    std::fs::read("/bin/echo").expect("a stand-in Mach-O to sign for the test")
}

/// Ad-hoc sign `binary` (in place) with a one-key entitlements plist, using
/// the real system `codesign` — never the `fake_codesign` stub, which cannot
/// produce a signature `already_entitled`'s own `codesign` calls would parse
/// as carrying a real key. Panics on failure.
#[cfg(target_os = "macos")]
fn sign_with_real_codesign(binary: &Path, entitlement_key: &str) {
    let dir = binary.parent().unwrap();
    let profile = dir.join("probe.entitlements");
    std::fs::write(
        &profile,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict><key>{entitlement_key}</key><true/></dict></plist>\n"
        ),
    )
    .unwrap();
    let output = Command::new("codesign")
        .args(["--sign", "-", "--force", "--entitlements"])
        .arg(&profile)
        .arg(binary)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "test setup: codesign failed to sign the stand-in binary: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Whether the real system `codesign` reports `binary` as carrying
/// `entitlement_key` in a strictly valid signature — the same two checks
/// `already_entitled` in install.sh performs, used here to confirm the
/// installed result independently of install.sh's own logic.
#[cfg(target_os = "macos")]
fn signed_with_key(binary: &Path, entitlement_key: &str) -> bool {
    let verified = Command::new("codesign")
        .args(["--verify", "--strict"])
        .arg(binary)
        .output()
        .is_ok_and(|o| o.status.success());
    if !verified {
        return false;
    }
    let entitlements = Command::new("codesign")
        .args(["-d", "--entitlements", "-", "--xml"])
        .arg(binary)
        .output()
        .unwrap();
    String::from_utf8_lossy(&entitlements.stdout).contains(&format!("<key>{entitlement_key}</key>"))
}

/// A release whose `mvm-hvf-supervisor` ships with neither
/// `assets/mvm-supervisor.entitlements` nor `resources/mvm-supervisor.entitlements`,
/// but is already signed — by some build step earlier than install.sh, in
/// this test's stand-in for that — with the `com.apple.security.hypervisor`
/// key it needs. install.sh must recognise the existing signature as
/// sufficient and leave the binary alone rather than dying for want of a
/// profile it does not need.
#[cfg(target_os = "macos")]
#[test]
fn install_sh_keeps_a_supervisor_already_signed_with_the_required_key() {
    let setup_dir = tempfile::tempdir().unwrap();
    let signed_path = setup_dir.path().join("mvm-hvf-supervisor");
    std::fs::write(&signed_path, stand_in_macho()).unwrap();
    sign_with_real_codesign(&signed_path, "com.apple.security.hypervisor");
    assert!(
        signed_with_key(&signed_path, "com.apple.security.hypervisor"),
        "test setup: the stand-in must already carry the key before install.sh ever runs"
    );
    let supervisor = std::fs::read(&signed_path).unwrap();

    let release = Release::new("v9.9.9")
        .supervisor_entitlements_missing()
        .with_hostbin_bytes("mvm-hvf-supervisor", supervisor.clone())
        .with_hostbins(vec!["mvm-hvf-supervisor".to_owned()]);
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    // Real codesign, not the fake_codesign stub: already_entitled's own
    // codesign calls must see a signature they can genuinely parse.
    let output = host
        .installer(&base, "v9.9.9")
        .env_remove("MVM_SKIP_CODESIGN")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "a supervisor already signed with the required key must install: {}",
        stderr(&output)
    );

    let installed = host.current_target().join("mvm-hvf-supervisor");
    assert_eq!(
        std::fs::read(&installed).unwrap(),
        supervisor,
        "install.sh must leave an already-sufficiently-entitled binary's signature untouched, \
         not re-sign it"
    );
    assert!(
        !host
            .current_target()
            .join("assets/mvm-supervisor.entitlements")
            .exists(),
        "no profile should be synthesized when the shipped signature already suffices"
    );
}

/// The same shape, but the supervisor's existing signature carries a
/// different entitlement key, not the one it needs. install.sh must not
/// mistake "is signed" for "is signed with the right key": it falls back to
/// its own builtin copy of mvm-supervisor.entitlements and re-signs, so the
/// installed binary ends up carrying the required key.
#[cfg(target_os = "macos")]
#[test]
fn install_sh_re_signs_a_supervisor_whose_existing_signature_lacks_the_required_key() {
    let setup_dir = tempfile::tempdir().unwrap();
    let signed_path = setup_dir.path().join("mvm-hvf-supervisor");
    std::fs::write(&signed_path, stand_in_macho()).unwrap();
    sign_with_real_codesign(&signed_path, "com.apple.security.cs.allow-jit");
    assert!(
        !signed_with_key(&signed_path, "com.apple.security.hypervisor"),
        "test setup: the stand-in must not already carry the required key"
    );
    let supervisor = std::fs::read(&signed_path).unwrap();

    let release = Release::new("v9.9.9")
        .supervisor_entitlements_missing()
        .with_hostbin_bytes("mvm-hvf-supervisor", supervisor.clone())
        .with_hostbins(vec!["mvm-hvf-supervisor".to_owned()]);
    let (base, _stop) = serve_releases(&[&release]);

    let host = Host::new();
    let output = host
        .installer(&base, "v9.9.9")
        .env_remove("MVM_SKIP_CODESIGN")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "a release shipping neither location for mvm-supervisor.entitlements must still \
         install via install.sh's builtin fallback: {}",
        stderr(&output)
    );

    let installed = host.current_target().join("mvm-hvf-supervisor");
    assert_ne!(
        std::fs::read(&installed).unwrap(),
        supervisor,
        "a signature lacking the required key must not be accepted as-is"
    );
    assert!(
        signed_with_key(&installed, "com.apple.security.hypervisor"),
        "the re-signed binary must carry the required key"
    );
    assert_eq!(
        std::fs::read(
            host.current_target()
                .join("assets/mvm-supervisor.entitlements")
        )
        .unwrap(),
        std::fs::read(repo_root().join("assets/mvm-supervisor.entitlements")).unwrap(),
        "the release directory must carry install.sh's own builtin profile, byte-identical to \
         the checked-in one — install_sh_builtin_entitlement_matches_the_checked_in_profile \
         guards that install.sh's copy cannot drift from this file"
    );
}

/// install.sh's `builtin_entitlement_profile` embeds its own copy of
/// mvm-supervisor.entitlements rather than reading the checked-in file at
/// assets/ (it has to: install.sh ships standalone, with no repo checkout
/// beside it). Extract the function verbatim and run it for real, so an edit
/// to either copy that drifts from the other fails here instead of shipping
/// a mismatched fallback.
#[cfg(target_os = "macos")]
#[test]
fn install_sh_builtin_entitlement_matches_the_checked_in_profile() {
    let script = std::fs::read_to_string(repo_root().join("install.sh")).unwrap();
    let start = script
        .find("builtin_entitlement_profile() {")
        .expect("install.sh lost builtin_entitlement_profile");
    let end = start + script[start..].find("\n}\n").expect("function end") + 2;
    let function_body = &script[start..end];

    let probe = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        probe.path(),
        format!("#!/bin/sh\nset -eu\n{function_body}\nbuiltin_entitlement_profile mvm-supervisor.entitlements\n"),
    )
    .unwrap();
    let output = Command::new("sh").arg(probe.path()).output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        output.stdout,
        std::fs::read(repo_root().join("assets/mvm-supervisor.entitlements")).unwrap(),
        "install.sh's builtin fallback content has drifted from the checked-in profile"
    );
}

// ---- install.sh uninstall ----

/// A release whose `mvmctl` hands every command to the real binary under test,
/// so the uninstaller's running-machine and daemon checks run the shipped code.
fn release_running_real_mvmctl(version: &str) -> Release {
    let real = env!("CARGO_BIN_EXE_mvmctl");
    Release::new(version).with_mvmctl(format!(
        "#!/bin/sh\ncase \"$*\" in\n  'env verify-release --help') echo 'Usage: mvmctl env verify-release --tag <TAG> <ARCHIVE>'; exit 0 ;;\n  'env verify-release '*) exit 0 ;;\nesac\nexec '{real}' \"$@\"\n"
    ))
        .with_hostbins(vec![
            "mvm-hvf-supervisor".to_owned(),
            "mvm-network-endpoint".to_owned(),
        ])
}

/// An mvmctl from before `env uninstall --quiesce`: clap rejects the flag and
/// exits 2.
const PRE_QUIESCE_MVMCTL: &str = "#!/bin/sh\ncase \"$*\" in\n  'env verify-release --help') echo 'Usage: mvmctl env verify-release --tag <TAG> <ARCHIVE>'; exit 0 ;;\n  'env verify-release '*) exit 0 ;;\nesac\ncase \"$1\" in\n  env) echo \"error: unexpected argument '--quiesce' found\" >&2; exit 2 ;;\nesac\necho 'mvmctl v0.17.0'\n";

/// A child process killed and reaped when the test ends, however it ends.
struct Spawned(Option<Child>);

impl Spawned {
    fn sleep_as(program: &Path) -> Self {
        Self(Some(Command::new(program).arg("60").spawn().unwrap()))
    }

    fn idle_as(program: &Path) -> Self {
        Self(Some(spawn_idler(program)))
    }

    fn pid(&self) -> u32 {
        self.0.as_ref().unwrap().id()
    }

    fn is_running(&mut self) -> bool {
        self.0.as_mut().unwrap().try_wait().unwrap().is_none()
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn sleep_binary() -> PathBuf {
    ["/bin/sleep", "/usr/bin/sleep"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .expect("a sleep binary")
}

/// Arguments that make a copied shell idle until signalled.
#[cfg(not(target_os = "macos"))]
const IDLE_ARGS: [&str; 2] = ["-c", "read -r idle"];
/// macOS ships a plain `sleep`, and its shell reports its path as `/bin/bash`
/// whatever the copy is named, so the copy there is `sleep` itself.
#[cfg(target_os = "macos")]
const IDLE_ARGS: [&str; 1] = ["60"];

fn spawn_idler(program: &Path) -> Child {
    Command::new(program)
        .args(IDLE_ARGS)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap()
}

/// A copy of the shell at `path`, runnable under its new name. Not `sleep`:
/// where coreutils is a multicall binary a renamed copy dispatches on its own
/// name and refuses to run. A shell keeps its own executable identity, which
/// is what the uninstaller checks the daemon by.
fn copy_idler_to(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let source = if cfg!(target_os = "macos") {
        sleep_binary()
    } else {
        PathBuf::from("/bin/sh")
    };
    std::fs::copy(source, path).unwrap();
    // macOS kills a copied platform binary at exec; an ad-hoc signature lets
    // the copy run under its new name.
    if cfg!(target_os = "macos") {
        let signed = Command::new("/usr/bin/codesign")
            .args(["--sign", "-", "--force"])
            .arg(path)
            .output()
            .unwrap();
        assert!(signed.status.success(), "{}", stderr(&signed));
    }
}

/// Install a release that runs the real mvmctl, plus a populated state dir and
/// an unrelated file in the install dir that no uninstall may touch.
fn installed_host() -> (Host, mpsc::Sender<()>) {
    let release = release_running_real_mvmctl("v1.0.0");
    let (base, stop) = serve_releases(&[&release]);
    let host = Host::new();
    host.install_ok(&base, "v1.0.0");
    std::fs::write(host.bin().join("unrelated-tool"), "#!/bin/sh\n").unwrap();
    std::fs::create_dir_all(host.keys_dir()).unwrap();
    let config_path = host.config_path();
    std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();
    std::fs::write(config_path, "").unwrap();
    (host, stop)
}

fn record_daemon_pid(host: &Host, pid: u32) {
    let tenant = host.host_agent_dir("acme");
    std::fs::create_dir_all(&tenant).unwrap();
    std::fs::write(tenant.join("daemon.pid"), pid.to_string()).unwrap();
}

#[test]
fn uninstall_sh_refuses_while_a_machine_is_running_and_changes_nothing() {
    let (host, _stop) = installed_host();
    let mut supervisor = Spawned::sleep_as(&sleep_binary());
    let vm = mvm_core::config::vm_state_dir_at(host.mvm_home(), "web");
    std::fs::create_dir_all(&vm).unwrap();
    std::fs::write(vm.join("hvf.pid"), supervisor.pid().to_string()).unwrap();
    let before = host.snapshot();

    let output = host.script("uninstall.sh").arg("--purge").output().unwrap();

    assert!(!output.status.success(), "a running machine must refuse");
    assert!(stderr(&output).contains("web"), "{}", stderr(&output));
    assert_eq!(host.snapshot(), before);
    assert!(supervisor.is_running(), "the machine must not be touched");
}

#[test]
fn uninstall_sh_removes_exactly_the_install_set_and_keeps_state_without_purge() {
    let (host, _stop) = installed_host();
    let stopped = mvm_core::config::vm_state_dir_at(host.mvm_home(), "old");
    std::fs::create_dir_all(&stopped).unwrap();
    std::fs::write(stopped.join("hvf.pid"), "2147483646").unwrap();
    let state_before = host.state_snapshot();

    let output = host.script("uninstall.sh").output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));

    let root = host.root.display().to_string();
    assert_eq!(
        host.install_snapshot(),
        vec![
            format!("{root}/bin/"),
            format!("{root}/bin/unrelated-tool"),
            format!("{root}/lib/"),
        ],
        "only the install set may be removed"
    );
    assert_eq!(
        host.state_snapshot(),
        state_before,
        "state is untouched without --purge"
    );
}

#[test]
fn uninstall_creates_no_state_directory_where_there_was_none() {
    for through_mvmctl in [false, true] {
        let (host, _stop) = installed_host();
        std::fs::remove_dir_all(host.mvm_home()).unwrap();

        let output = if through_mvmctl {
            host.mvmctl()
                .args(["env", "uninstall"])
                .env("MVM_INSTALL_LIB_DIR", host.lib())
                .output()
                .unwrap()
        } else {
            host.script("uninstall.sh").output().unwrap()
        };
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(
            !host.mvm_home().exists(),
            "uninstalling must not create the state directory (through mvmctl: {through_mvmctl})"
        );
        assert!(!host.lib().exists());
    }
}

#[test]
fn uninstall_dry_run_leaves_no_trace() {
    let (host, _stop) = installed_host();
    let before = host.snapshot();

    let output = host
        .script("uninstall.sh")
        .args(["--purge", "--dry-run"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Would remove"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Removed"));
    assert_eq!(host.snapshot(), before, "uninstall.sh --dry-run");

    let output = host
        .mvmctl()
        .args(["env", "uninstall", "--purge", "--dry-run"])
        .env("MVM_INSTALL_LIB_DIR", host.lib())
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(host.snapshot(), before, "mvmctl env uninstall --dry-run");
}

#[test]
fn uninstall_sh_purge_removes_the_state_directory() {
    let (host, _stop) = installed_host();

    let output = host.script("uninstall.sh").arg("--purge").output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!host.mvm_home().exists(), "--purge removes MVM_HOME");
    assert!(!host.lib().exists());
    assert!(!host.bin().join("mvmctl").exists());
    assert!(
        host.home().is_dir(),
        "only the state directory goes, not HOME"
    );
}

/// Plant the file that marks a directory as mvm state: the host signing key.
fn plant_signing_key(dir: &Path) {
    std::fs::create_dir_all(dir.join("keys")).unwrap();
    std::fs::write(dir.join("keys/host-signer.ed25519"), "key").unwrap();
}

/// Run `install.sh uninstall --purge` with `MVM_HOME` (and optionally `HOME`) set, and
/// assert it refuses without changing anything.
fn assert_purge_refused(host: &Host, what: &str, mvm_home: &Path, home: Option<&str>) {
    let before = host.snapshot();
    let mut command = host.script("uninstall.sh");
    command.arg("--purge");
    match home {
        Some(home) => command.env("HOME", home),
        None => command.env("HOME", host.home()),
    };
    let output = command.env("MVM_HOME", mvm_home).output().unwrap();
    assert!(!output.status.success(), "--purge must refuse {what}");
    assert!(
        stderr(&output).contains("refusing --purge"),
        "{what}: {}",
        stderr(&output)
    );
    assert_eq!(
        host.snapshot(),
        before,
        "{what}: the refusal comes before anything is removed"
    );
}

#[test]
fn uninstall_sh_purge_refuses_home_and_its_ancestors_even_holding_mvm_files() {
    let (host, _stop) = installed_host();
    // Both hold the signing key, so only the rule about HOME and its ancestors
    // can refuse them.
    plant_signing_key(&host.root);
    plant_signing_key(&host.home());
    assert_purge_refused(&host, "an ancestor of HOME", &host.root, None);
    assert_purge_refused(&host, "HOME itself", &host.home(), None);
}

#[test]
fn uninstall_sh_purge_refuses_a_directory_without_mvm_files() {
    let (host, _stop) = installed_host();
    let photos = host.root.join("photos");
    std::fs::create_dir_all(photos.join("keys")).unwrap();
    std::fs::write(photos.join("beach.jpg"), "keep me").unwrap();
    assert_purge_refused(
        &host,
        "a sibling of HOME holding only a keys/ folder",
        &photos,
        None,
    );

    let notes = host.root.join("notes");
    std::fs::create_dir_all(notes.join("audit")).unwrap();
    std::fs::write(notes.join("audit/2024.txt"), "keep me").unwrap();
    assert_purge_refused(
        &host,
        "a directory holding an audit/ folder with no chain",
        &notes,
        None,
    );
}

#[test]
fn uninstall_sh_purge_refuses_with_an_empty_home() {
    let (host, _stop) = installed_host();
    assert_purge_refused(
        &host,
        "state under an empty HOME",
        &host.mvm_home(),
        Some(""),
    );
}

#[test]
fn uninstall_sh_purge_never_follows_a_symlinked_state_directory() {
    // `.mvm` is a link to a directory that is not mvm state. Written with or
    // without a trailing slash, the link's name must not vouch for its target.
    for written in ["", "/"] {
        let (host, _stop) = installed_host();
        let victim = host.root.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("thesis.tex"), "chapter one").unwrap();
        let config = host.root.join("cfg");
        std::fs::create_dir_all(&config).unwrap();
        std::os::unix::fs::symlink(
            &victim,
            config.join(mvm_core::config::DEFAULT_MVM_HOME_DIR_NAME),
        )
        .unwrap();
        let mvm_home = PathBuf::from(format!(
            "{}{written}",
            config
                .join(mvm_core::config::DEFAULT_MVM_HOME_DIR_NAME)
                .display()
        ));

        assert_purge_refused(
            &host,
            &format!("a state-directory link to other data ({mvm_home:?})"),
            &mvm_home,
            None,
        );
        assert_eq!(
            std::fs::read_to_string(victim.join("thesis.tex")).unwrap(),
            "chapter one"
        );
    }

    // A link to real mvm state is unlinked, never emptied through the slash.
    for written in ["", "/"] {
        let (host, _stop) = installed_host();
        let state = host.root.join("real-state");
        plant_signing_key(&state);
        let link = host
            .root
            .join("cfg")
            .join(mvm_core::config::DEFAULT_MVM_HOME_DIR_NAME);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&state, &link).unwrap();

        let output = host
            .script("uninstall.sh")
            .arg("--purge")
            .env("HOME", host.home())
            .env("MVM_HOME", format!("{}{written}", link.display()))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "the link is removed ({written:?})"
        );
        assert!(
            state.join("keys/host-signer.ed25519").is_file(),
            "the directory it points at is left in place ({written:?})"
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("Removed the link"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn install_sh_adopts_only_what_it_can_vouch_for_as_an_older_install() {
    use std::os::unix::fs::PermissionsExt;
    let release = Release::new("v2.0.0");
    let (base, _stop) = serve_releases(&[&release]);

    let not_mvmctl = "#!/bin/sh\necho 'not really mvmctl'\n".to_owned();
    for (what, mvmctl, foreign_asset) in [
        (
            "an mvmctl that is not mvmctl, beside a thesis in assets/",
            not_mvmctl.clone(),
            true,
        ),
        ("an mvmctl that is not mvmctl", not_mvmctl, false),
        (
            "a real older mvmctl beside a thesis in assets/",
            stub_mvmctl("v1.0.0"),
            true,
        ),
    ] {
        let host = Host::new();
        // The library's parent exists, as `~/.local/lib` usually does, so the
        // snapshot shows only what the install itself made.
        std::fs::create_dir_all(host.lib().parent().unwrap()).unwrap();
        std::fs::create_dir_all(host.bin().join("assets")).unwrap();
        std::fs::write(host.bin().join("assets/mvmctl.entitlements"), "<plist/>").unwrap();
        if foreign_asset {
            std::fs::write(host.bin().join("assets/thesis.tex"), "chapter one").unwrap();
        }
        let path = host.bin().join("mvmctl");
        std::fs::write(&path, mvmctl).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let before = host.snapshot();

        let output = host
            .installer(&base, "v2.0.0")
            .env("MVM_INSTALL_KEEP", "1")
            .output()
            .unwrap();
        assert!(!output.status.success(), "{what}: the install must refuse");
        assert!(
            stderr(&output).contains("refusing to replace"),
            "{what}: {}",
            stderr(&output)
        );
        assert_eq!(
            host.snapshot(),
            before,
            "{what}: nothing is adopted, staged or removed"
        );
    }
}

#[test]
fn install_sh_never_writes_a_marker_through_a_symlink() {
    let (base, _stop) = serve_releases(&[&Release::new("v1.0.0"), &Release::new("v2.0.0")]);
    let host = Host::new();
    host.install_ok(&base, "v1.0.0");
    let elsewhere = host.root.join("elsewhere.txt");
    std::fs::write(&elsewhere, "keep me").unwrap();
    std::fs::remove_file(host.lib().join(".mvm-lib")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, host.lib().join(".mvm-lib")).unwrap();

    host.install_ok(&base, "v2.0.0");
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "keep me");
    assert!(
        !std::fs::symlink_metadata(host.lib().join(".mvm-lib"))
            .unwrap()
            .is_symlink(),
        "the marker is rewritten as a regular file"
    );
}

#[test]
fn uninstall_option_does_not_require_install_dependencies_or_settings() {
    let host = Host::new();
    let output = host
        .script("uninstall.sh")
        .arg("--help")
        .env("MVM_INSTALL_KEEP", "invalid")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(String::from_utf8_lossy(&output.stdout).contains("install.sh uninstall"));
}

#[test]
fn uninstall_sh_refuses_to_signal_a_pid_that_is_not_the_daemon() {
    let (host, _stop) = installed_host();
    let mut unrelated = Spawned::sleep_as(&sleep_binary());
    record_daemon_pid(&host, unrelated.pid());
    let before = host.snapshot();

    let output = host.script("uninstall.sh").arg("--purge").output().unwrap();

    assert!(!output.status.success(), "an ambiguous PID must abort");
    assert!(
        stderr(&output).contains("may not be the host-agent daemon"),
        "{}",
        stderr(&output)
    );
    assert!(
        unrelated.is_running(),
        "the unrelated process must not be signalled"
    );
    assert_eq!(host.snapshot(), before);
}

#[test]
fn uninstall_sh_refuses_a_daemon_named_binary_outside_the_install() {
    let (host, _stop) = installed_host();
    let impostor = host.root.join("elsewhere").join("mvm-host-agent");
    copy_idler_to(&impostor);
    let mut process = Spawned::idle_as(&impostor);
    record_daemon_pid(&host, process.pid());
    let before = host.snapshot();

    let output = host.script("uninstall.sh").output().unwrap();

    assert!(!output.status.success(), "a name alone is not an identity");
    assert!(
        stderr(&output).contains("may not be the host-agent daemon"),
        "{}",
        stderr(&output)
    );
    assert!(process.is_running());
    assert_eq!(host.snapshot(), before);
}

#[test]
fn uninstall_sh_stops_an_installed_daemon_before_removing_the_install() {
    let (host, _stop) = installed_host();
    let daemon_bin = host.current_target().join("mvm-host-agent");
    copy_idler_to(&daemon_bin);
    let mut daemon = spawn_idler(&daemon_bin);
    assert!(
        daemon.try_wait().unwrap().is_none(),
        "the stand-in daemon must be running before the uninstall"
    );
    let pid = daemon.id();
    // Child::wait closes its stdin. Keep the writer here so the shell
    // cannot exit on EOF before the uninstaller signals it.
    let _idle_input = daemon.stdin.take().unwrap();
    // Reap the daemon the moment it exits, as init would for a real detached
    // daemon; an unreaped zombie still answers kill(pid, 0) on Linux.
    let reaper = thread::spawn(move || daemon.wait().unwrap());
    record_daemon_pid(&host, pid);

    let output = host.script("uninstall.sh").output().unwrap();

    // Whatever the uninstall did, do not leave the stand-in running. SIGKILL,
    // so a daemon the uninstall failed to stop cannot pass as one it stopped.
    if !reaper.is_finished() {
        let _ = Command::new("/bin/kill")
            .args(["-KILL", &pid.to_string()])
            .stderr(Stdio::null())
            .status();
    }
    let status = reaper.join().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(
        status.signal(),
        Some(15),
        "the uninstall must stop the daemon with SIGTERM, got {status:?}"
    );
    assert!(!host.bin().join("mvmctl").exists());
}

#[test]
fn uninstall_sh_names_force_when_the_installed_mvmctl_predates_the_check() {
    let release = Release::new("v0.17.0").with_mvmctl(PRE_QUIESCE_MVMCTL.to_owned());
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();
    host.install_ok(&base, "v0.17.0");
    std::fs::create_dir_all(host.keys_dir()).unwrap();
    let before = host.snapshot();

    let output = host.script("uninstall.sh").output().unwrap();
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("predates") && stderr(&output).contains("--force"),
        "{}",
        stderr(&output)
    );
    assert_eq!(host.snapshot(), before);

    let output = host.script("uninstall.sh").arg("--force").output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!host.lib().exists());
    assert!(host.keys_dir().is_dir());
}

#[test]
fn uninstall_sh_asks_no_mvmctl_when_there_is_no_state_directory() {
    // Machines and daemon PIDs are recorded under the state directory, so an
    // install that never ran one needs no check — not even from an mvmctl that
    // cannot perform it.
    let release = Release::new("v0.17.0").with_mvmctl(PRE_QUIESCE_MVMCTL.to_owned());
    let (base, _stop) = serve_releases(&[&release]);
    let host = Host::new();
    host.install_ok(&base, "v0.17.0");

    let output = host.script("uninstall.sh").output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!host.lib().exists());
    assert!(!host.mvm_home().exists());
}

/// The layout the installer before release directories left: binaries and
/// assets copied straight into the install dir, beside a user's own files.
fn unversioned_host(mvmctl: &str) -> Host {
    use std::os::unix::fs::PermissionsExt;
    let host = Host::new();
    std::fs::create_dir_all(host.bin().join("assets")).unwrap();
    std::fs::write(host.bin().join("assets/mvmctl.entitlements"), "<plist/>").unwrap();
    std::fs::write(
        host.bin().join("assets/mvm-supervisor.entitlements"),
        "<plist/>",
    )
    .unwrap();
    for (name, body) in [
        ("mvmctl", mvmctl),
        ("mvm-hvf-supervisor", "#!/bin/sh\n"),
        ("mvm-network-endpoint", "#!/bin/sh\n"),
        ("mvm-broker", "#!/bin/sh\n"),
        ("unrelated-tool", "#!/bin/sh\n"),
    ] {
        let path = host.bin().join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    host
}

#[test]
fn uninstall_sh_removes_an_unversioned_install_by_its_known_names() {
    let host = unversioned_host(PRE_QUIESCE_MVMCTL);

    let output = host.script("uninstall.sh").output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let root = host.root.display().to_string();
    assert_eq!(
        host.install_snapshot(),
        vec![
            format!("{root}/bin/"),
            format!("{root}/bin/mvm-broker"),
            format!("{root}/bin/unrelated-tool"),
        ],
        "only the files the old installer copied are removed"
    );
}

#[test]
fn uninstall_sh_on_an_unversioned_install_with_state_needs_force_from_an_old_mvmctl() {
    let host = unversioned_host(PRE_QUIESCE_MVMCTL);
    std::fs::create_dir_all(host.keys_dir()).unwrap();
    let before = host.snapshot();

    let output = host.script("uninstall.sh").output().unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--force"), "{}", stderr(&output));
    assert_eq!(host.snapshot(), before);

    let output = host.script("uninstall.sh").arg("--force").output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!host.bin().join("mvmctl").exists());
    assert!(!host.bin().join("assets").exists());
}

#[test]
fn uninstall_sh_refuses_an_unversioned_mvmctl_that_is_not_mvmctl() {
    let host = unversioned_host("#!/bin/sh\necho 'something else 1.0'\n");
    let before = host.snapshot();

    let output = host.script("uninstall.sh").output().unwrap();
    assert!(!output.status.success());
    assert_eq!(host.snapshot(), before);
}

#[test]
fn uninstall_sh_finding_nothing_is_not_success() {
    let host = Host::new();
    std::fs::create_dir_all(host.bin()).unwrap();

    let output = host.script("uninstall.sh").output().unwrap();
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("no mvmctl installation found"),
        "{}",
        stderr(&output)
    );
}
