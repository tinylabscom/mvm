//! OS package inventory of an unpacked rootfs tree.
//!
//! The CVE scan and the production admission gate both key off the exact
//! tree that ships, so the inventory reads the package databases of the
//! unpacked OCI rootfs directly: dpkg's `var/lib/dpkg/status`, apk's
//! `lib/apk/db/installed`, and the distribution identity from
//! `etc/os-release` (falling back to `usr/lib/os-release`). When the tree
//! carries a kernel — `boot/vmlinuz-*` or `lib/modules/<version>/` — its
//! version is recorded too.
//!
//! Everything here is fail-closed at the *record* level: a dpkg paragraph
//! or apk record missing its name or version field is skipped and counted
//! in [`OsInventory::limitations`], never guessed at, because a partially
//! parsed package database would report a smaller attack surface than the
//! image actually has.
//!
//! RPM databases at `var/lib/rpm` and `usr/lib/sysimage/rpm` are not
//! parsed. Their presence, including unsafe path indicators, is reported
//! as [`RPM_UNSUPPORTED`] rather than silently producing an incomplete
//! component list.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Coverage marker for the unsupported RPM database formats.
pub const RPM_UNSUPPORTED: &str = "rpm_db_binary_format";

/// One OS package discovered in a rootfs package database.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OsComponent {
    /// Advisory-ecosystem name the component is queried under
    /// (`Debian`, `Alpine`, ...).
    pub ecosystem: String,
    pub name: String,
    /// Installed version, verbatim — a Debian epoch (`1:2.3-4`) is part
    /// of the version and is never rewritten.
    pub version: String,
    /// Rootfs-relative path of the database the component was read from.
    pub source: String,
}

/// The distribution identity from os-release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsRelease {
    pub id: String,
    pub version_id: Option<String>,
    pub pretty_name: Option<String>,
}

/// The full inventory of one unpacked rootfs tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInventory {
    pub distribution: Option<OsRelease>,
    /// Sorted and deduplicated on `(ecosystem, name, version)`.
    pub components: Vec<OsComponent>,
    /// Kernel version discovered under `boot/` or `lib/modules/`, when the
    /// image carries one. Most OCI base images do not.
    pub kernel_version: Option<String>,
    /// Rootfs-relative paths of the package databases parsed, sorted.
    pub package_databases: Vec<String>,
    /// Everything the inventory had to skip or approximate, spelled out.
    pub limitations: Vec<String>,
    /// Package database formats present but not parsed (see
    /// [`RPM_UNSUPPORTED`]).
    pub unsupported: Vec<String>,
}

/// Inventory failures. Individual *files* that are missing or unreadable
/// are inventory limitations, not errors; the error case is a root that
/// cannot be inventoried at all.
#[derive(Debug, Error)]
pub enum InventoryError {
    #[error("rootfs path {path} does not resolve to a directory")]
    NotADirectory { path: String },
}

/// Walk the well-known package databases of the rootfs at `root` and
/// return the inventory. Never silently empty: a tree with no supported
/// package database is reported in `limitations`.
pub fn inventory_rootfs(root: &Path) -> Result<OsInventory, InventoryError> {
    if !root.is_dir() {
        return Err(InventoryError::NotADirectory {
            path: root.display().to_string(),
        });
    }
    let mut inventory = OsInventory::default();

    inventory.distribution = read_os_release(root, &mut inventory.limitations);

    let (dpkg, incomplete) = read_db_file(root, "var/lib/dpkg/status", &mut inventory.limitations);
    if incomplete {
        inventory
            .unsupported
            .push("incomplete:var/lib/dpkg/status".to_string());
    }
    if let Some(text) = dpkg {
        let ecosystem = match inventory.distribution.as_ref() {
            Some(release) => os_ecosystem(&release.id, &mut inventory.limitations),
            None => {
                inventory.limitations.push(
                    "var/lib/dpkg/status is present but no os-release file identifies the distribution; dpkg components are inventoried under ecosystem \"Debian\""
                        .to_string(),
                );
                "Debian".to_string()
            }
        };
        if parse_dpkg_status(
            &text,
            "var/lib/dpkg/status",
            &ecosystem,
            &mut inventory.components,
            &mut inventory.limitations,
        ) {
            inventory
                .unsupported
                .push("incomplete:var/lib/dpkg/status".to_string());
        }
        inventory
            .package_databases
            .push("var/lib/dpkg/status".to_string());
    }

    let (apk, incomplete) = read_db_file(root, "lib/apk/db/installed", &mut inventory.limitations);
    if incomplete {
        inventory
            .unsupported
            .push("incomplete:lib/apk/db/installed".to_string());
    }
    if let Some(text) = apk {
        if parse_apk_installed(
            &text,
            "lib/apk/db/installed",
            &mut inventory.components,
            &mut inventory.limitations,
        ) {
            inventory
                .unsupported
                .push("incomplete:lib/apk/db/installed".to_string());
        }
        inventory
            .package_databases
            .push("lib/apk/db/installed".to_string());
    }

    // rpm's database is a binary Berkeley DB (or sqlite, depending on rpm
    // vintage); neither is parsed. Naming the gap beats inventing a parser
    // over a format that was never read.
    for relative in ["var/lib/rpm", "usr/lib/sysimage/rpm"] {
        if !matches!(in_image_metadata(root, relative, true), Ok(None)) {
            inventory.unsupported.push(RPM_UNSUPPORTED.to_string());
            inventory.limitations.push(format!(
                "{relative} exists or has an unsafe path component; rpm-installed packages are absent from the component list"
            ));
        }
    }
    inventory.unsupported.sort();
    inventory.unsupported.dedup();

    if inventory.package_databases.is_empty() {
        inventory.limitations.push(
            "no supported package database (dpkg status, apk installed) was found in the rootfs; the OS component inventory is empty"
                .to_string(),
        );
    }

    inventory.kernel_version = discover_kernel_version(root, &mut inventory.limitations);

    inventory.package_databases.sort();
    inventory.components.sort();
    inventory.components.dedup_by(|left, right| left == right);
    Ok(inventory)
}

/// Read a rootfs-relative database file. Absent is `None`; present but
/// unreadable is a limitation, because an unreadable package database is
/// not the same as no package database.
fn read_db_file(
    root: &Path,
    relative: &str,
    limitations: &mut Vec<String>,
) -> (Option<String>, bool) {
    match in_image_metadata(root, relative, false) {
        Ok(None) => (None, false),
        Ok(Some((path, metadata))) if metadata.is_file() => match std::fs::read_to_string(path) {
            Ok(text) => (Some(text), false),
            Err(error) => {
                limitations.push(format!(
                        "{relative} exists but could not be read ({error}); its packages are absent from the component list"
                    ));
                (None, true)
            }
        },
        Ok(Some(_)) | Err(_) => {
            limitations.push(format!(
                "{relative} has an unsafe symlink or wrong type; its packages are absent from the component list"
            ));
            (None, true)
        }
    }
}

// Resolve symlinks lexically inside the image; never ask the host to resolve
// an absolute link. Missing database targets remain incomplete, but an
// absent RPM target is not evidence of an unsupported database.
struct ImagePathComponent {
    part: OsString,
    from_link: bool,
    /// A missing absolute RPM target is absent; a missing relative target
    /// is dangling. Keep this with the component across nested links so a
    /// later link cannot change the origin of a still-pending suffix.
    missing_ok: bool,
}

fn in_image_metadata(
    root: &Path,
    relative: &str,
    absent_rpm_target: bool,
) -> std::io::Result<Option<(PathBuf, std::fs::Metadata)>> {
    let mut pending: VecDeque<ImagePathComponent> = Path::new(relative)
        .components()
        .map(|part| ImagePathComponent {
            part: part.as_os_str().to_owned(),
            from_link: false,
            missing_ok: true,
        })
        .collect();
    let mut resolved = PathBuf::new();
    let mut links = 0;
    while let Some(ImagePathComponent {
        part,
        from_link,
        missing_ok,
    }) = pending.pop_front()
    {
        match Path::new(&part).components().next() {
            Some(Component::CurDir) => {
                if from_link && !std::fs::symlink_metadata(root.join(&resolved))?.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "image symlink target requires a directory",
                    ));
                }
                continue;
            }
            Some(Component::ParentDir) => {
                if !resolved.pop() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "image path escapes root",
                    ));
                }
                continue;
            }
            Some(Component::Normal(_)) => {}
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "absolute image path",
                ));
            }
        }
        let path = root.join(&resolved).join(&part);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && (!from_link || (absent_rpm_target && missing_ok)) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_symlink() {
            links += 1;
            if links > 40 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "image symlink loop",
                ));
            }
            let target = std::fs::read_link(&path)?;
            if target.is_absolute() {
                resolved.clear();
            }
            let missing_ok = target.is_absolute();
            let target_bytes = target.as_os_str().as_encoded_bytes();
            pending = target
                .components()
                .filter(|part| !matches!(part, Component::RootDir))
                .map(|part| ImagePathComponent {
                    part: part.as_os_str().to_owned(),
                    from_link: true,
                    missing_ok,
                })
                // A trailing slash or "/." requires a directory even when
                // the link is the last component of the database path.
                .chain(
                    (target_bytes.ends_with(b"/") || target_bytes.ends_with(b"/.")).then_some(
                        ImagePathComponent {
                            part: OsString::from("."),
                            from_link: true,
                            missing_ok,
                        },
                    ),
                )
                .chain(pending)
                .collect();
            continue;
        }
        if !pending.is_empty() && !metadata.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "non-directory image path component",
            ));
        }
        resolved.push(part);
        if pending.is_empty() {
            return Ok(Some((path, metadata)));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "empty image path",
    ))
}

fn read_os_release(root: &Path, limitations: &mut Vec<String>) -> Option<OsRelease> {
    for relative in ["etc/os-release", "usr/lib/os-release"] {
        match in_image_metadata(root, relative, false) {
            Ok(Some((path, metadata))) if metadata.is_file() => {
                let text = match std::fs::read_to_string(path) {
                    Ok(text) => text,
                    Err(error) => {
                        limitations.push(format!("{relative} could not be read ({error}); the distribution identity is unknown"));
                        continue;
                    }
                };
                return match parse_os_release(&text) {
                    Ok(release) => Some(release),
                    Err(reason) => {
                        limitations.push(format!("{relative} could not be parsed ({reason}); the distribution identity is unknown"));
                        None
                    }
                };
            }
            Ok(None) => continue,
            _ => {
                limitations.push(format!("{relative} has an unsafe path or cannot be read"));
                continue;
            }
        }
    }
    None
}

/// The advisory-ecosystem name for a distribution id from os-release.
/// The known mappings name the ecosystems OSV queries understand;
/// anything else passes through lowercased with a limitation, matching
/// OSV's verbatim pass-through for ecosystems it does not know.
fn os_ecosystem(id: &str, limitations: &mut Vec<String>) -> String {
    match id {
        "debian" => "Debian".to_string(),
        "ubuntu" => "Ubuntu".to_string(),
        "alpine" => "Alpine".to_string(),
        "wolfi" => "Wolfi".to_string(),
        "chainguard" => "Chainguard".to_string(),
        other => {
            limitations.push(format!(
                "unrecognised distribution id \"{other}\"; using the lowercased id as the advisory ecosystem"
            ));
            other.to_ascii_lowercase()
        }
    }
}

/// dpkg's `var/lib/dpkg/status`: paragraph blocks separated by blank
/// lines, `Package:`/`Version:` fields per block. Fail-closed: a block
/// missing either field is skipped and counted in a limitation rather
/// than guessed at, unless a valid package is explicitly not installed.
fn parse_dpkg_status(
    text: &str,
    source: &str,
    ecosystem: &str,
    components: &mut Vec<OsComponent>,
    limitations: &mut Vec<String>,
) -> bool {
    let mut malformed = 0usize;
    let mut block_index = 0usize;
    // dpkg writes LF, but a transferred status file may use CRLF. Normalize
    // line endings before finding paragraph boundaries so two valid packages
    // cannot be mistaken for one block with duplicate fields.
    let normalized = text.replace("\r\n", "\n");
    for block in normalized.split("\n\n") {
        if block.trim().is_empty() {
            continue;
        }
        block_index += 1;
        let mut package = None;
        let mut version = None;
        let mut status = None;
        let mut previous_identity_field = false;
        let mut duplicate = false;
        let mut invalid_line = false;
        for line in block.lines() {
            // Multiline descriptions are valid, but package identity and
            // status tokens are single-line fields. Never skip an allegedly
            // not-installed record after a malformed identity continuation.
            if line.starts_with(' ') || line.starts_with('\t') {
                invalid_line |= previous_identity_field;
                continue;
            }
            previous_identity_field = false;
            if let Some((field, value)) = line.split_once(':') {
                if field.is_empty()
                    || !field
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    invalid_line = true;
                    continue;
                }
                if field.eq_ignore_ascii_case("Package") {
                    duplicate |= package.replace(value.trim().to_string()).is_some();
                    previous_identity_field = true;
                } else if field.eq_ignore_ascii_case("Version") {
                    duplicate |= version.replace(value.trim().to_string()).is_some();
                    previous_identity_field = true;
                } else if field.eq_ignore_ascii_case("Status") {
                    // dpkg field separators are ASCII space/tab; Unicode
                    // whitespace must not turn a malformed status into an
                    // accepted not-installed exemption.
                    duplicate |= status
                        .replace(value.trim_matches([' ', '\t']).to_string())
                        .is_some();
                    previous_identity_field = true;
                }
            } else {
                invalid_line = true;
            }
        }
        if !duplicate
            && !invalid_line
            && package.as_ref().is_some_and(|name| !name.is_empty())
            && status.as_deref().is_some_and(dpkg_not_installed)
        {
            continue;
        }
        match (package, version) {
            (Some(name), Some(version))
                if !duplicate && !invalid_line && !name.is_empty() && !version.is_empty() =>
            {
                components.push(OsComponent {
                    ecosystem: ecosystem.to_string(),
                    name,
                    version,
                    source: source.to_string(),
                });
            }
            _ => malformed += 1,
        }
    }
    if malformed > 0 {
        limitations.push(format!(
            "{source}: {malformed} of {block_index} paragraph block(s) had missing, empty, duplicate or malformed package fields and were skipped"
        ));
    }
    malformed > 0
}

fn dpkg_not_installed(status: &str) -> bool {
    matches!(
        status
            .split([' ', '\t'])
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .as_slice(),
        ["not-installed"]
            | [
                "unknown" | "install" | "hold" | "deinstall" | "purge",
                "ok",
                "not-installed"
            ]
    )
}

/// apk's `lib/apk/db/installed`: records separated by blank lines, with
/// the package name on `P:` and its version on `V:`. Fail-closed like the
/// dpkg parser: a record missing either field is skipped and counted.
fn parse_apk_installed(
    text: &str,
    source: &str,
    components: &mut Vec<OsComponent>,
    limitations: &mut Vec<String>,
) -> bool {
    let mut malformed = 0usize;
    let mut record_index = 0usize;
    for record in text.split("\n\n") {
        if record.trim().is_empty() {
            continue;
        }
        record_index += 1;
        let mut package = None;
        let mut version = None;
        let mut duplicate = false;
        for line in record.lines() {
            if let Some(value) = line.strip_prefix("P:") {
                duplicate |= package.replace(value.trim().to_string()).is_some();
            } else if let Some(value) = line.strip_prefix("V:") {
                duplicate |= version.replace(value.trim().to_string()).is_some();
            }
        }
        match (package, version) {
            (Some(name), Some(version))
                if !duplicate && !name.is_empty() && !version.is_empty() =>
            {
                components.push(OsComponent {
                    ecosystem: "Alpine".to_string(),
                    name,
                    version,
                    source: source.to_string(),
                });
            }
            _ => malformed += 1,
        }
    }
    if malformed > 0 {
        limitations.push(format!(
            "{source}: {malformed} of {record_index} record(s) had missing, empty or duplicate P:/V: fields and were skipped"
        ));
    }
    malformed > 0
}

/// `KEY=value` lines, optionally double- or single-quoted. `ID` is
/// required; without it the file does not identify a distribution and the
/// caller treats it as unparsed.
fn parse_os_release(text: &str) -> Result<OsRelease, String> {
    let mut id = None;
    let mut version_id = None;
    let mut pretty_name = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        let value = value
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_string();
        match key.trim() {
            "ID" => id = Some(value),
            "VERSION_ID" => version_id = Some(value),
            "PRETTY_NAME" => pretty_name = Some(value),
            _ => {}
        }
    }
    match id {
        Some(id) if !id.is_empty() => Ok(OsRelease {
            id,
            version_id,
            pretty_name,
        }),
        _ => Err("no ID field".to_string()),
    }
}

/// Discover the version of a kernel the image itself carries, from
/// `boot/vmlinuz-<version>` files or `lib/modules/<version>/`
/// directories. OCI base images rarely ship one; the kernel a guest
/// actually boots is resolved separately, so this is strictly the
/// in-image kernel. With several candidates the first sorted version
/// wins and the rest are named in a limitation.
fn discover_kernel_version(root: &Path, limitations: &mut Vec<String>) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(Some((modules, metadata))) = in_image_metadata(root, "lib/modules", false)
        && metadata.is_dir()
        && let Ok(entries) = std::fs::read_dir(&modules)
    {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir())
                && let Some(name) = entry.file_name().to_str()
            {
                candidates.push(name.to_string());
            }
        }
    }
    if let Ok(Some((boot, metadata))) = in_image_metadata(root, "boot", false)
        && metadata.is_dir()
        && let Ok(entries) = std::fs::read_dir(&boot)
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(version) = name.strip_prefix("vmlinuz-") {
                candidates.push(version.to_string());
            }
        }
    }
    candidates.retain(|version| version.as_bytes().first().is_some_and(u8::is_ascii_digit));
    candidates.sort();
    candidates.dedup();
    if candidates.len() > 1 {
        limitations.push(format!(
            "the rootfs carries several kernel versions ({}); the first sorted one is inventoried",
            candidates.join(", ")
        ));
    }
    candidates.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn parse_dpkg(text: &str) -> (Vec<OsComponent>, Vec<String>) {
        let mut components = Vec::new();
        let mut limitations = Vec::new();
        parse_dpkg_status(
            text,
            "var/lib/dpkg/status",
            "Debian",
            &mut components,
            &mut limitations,
        );
        (components, limitations)
    }

    #[test]
    fn dpkg_status_parses_paragraph_blocks() {
        let text = "Package: base-files\nVersion: 12.4\nDescription: base\n files\n\nPackage: openssl\nVersion: 1.1.1n\n\n";
        let (components, limitations) = parse_dpkg(text);
        assert_eq!(components.len(), 2);
        assert_eq!(components[0].name, "base-files");
        assert_eq!(components[0].version, "12.4");
        assert_eq!(components[0].ecosystem, "Debian");
        assert_eq!(components[0].source, "var/lib/dpkg/status");
        assert_eq!(components[1].name, "openssl");
        assert!(limitations.is_empty(), "clean input: {limitations:?}");

        let crlf = text.replace('\n', "\r\n");
        let (crlf_components, crlf_limitations) = parse_dpkg(&crlf);
        assert_eq!(
            crlf_components, components,
            "CRLF paragraphs keep both packages"
        );
        assert_eq!(crlf_limitations, limitations);
    }

    #[test]
    fn dpkg_status_keeps_epoch_versions_verbatim() {
        let (components, limitations) = parse_dpkg("Package: zlib1g\nVersion: 1:1.2.11.dfsg-2\n\n");
        assert_eq!(components.len(), 1);
        assert_eq!(
            components[0].version, "1:1.2.11.dfsg-2",
            "the epoch is part of the installed version and must not be rewritten"
        );
        assert!(limitations.is_empty());
    }

    #[test]
    fn dpkg_status_is_fail_closed_on_malformed_blocks() {
        let text = "Package: ok\nVersion: 1.0\n\nPackage: no-version\nDescription: oops\n\nVersion: 2.0\n\n";
        let (components, limitations) = parse_dpkg(text);
        assert_eq!(components.len(), 1, "only the complete block is parsed");
        assert_eq!(components[0].name, "ok");
        assert_eq!(limitations.len(), 1, "{limitations:?}");
        assert!(limitations[0].contains("2 of 3"));
    }

    #[test]
    fn dpkg_not_installed_without_version_is_not_an_incomplete_inventory() {
        let image = tempfile::tempdir().expect("image");
        let db = image.path().join("var/lib/dpkg/status");
        fs::create_dir_all(db.parent().expect("parent")).expect("dpkg directory");
        fs::write(
            &db,
            "Package: removed\nStatus: deinstall ok not-installed\n\nPackage: absent\nStatus: not-installed\n\nPackage: present\nStatus: install ok installed\nVersion: 1\n",
        )
        .expect("status");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert!(inventory.unsupported.is_empty(), "{inventory:?}");
        assert_eq!(inventory.components.len(), 1);
        assert_eq!(inventory.components[0].name, "present");
        for malformed in [
            "Package: present\nStatus: install ok installed\n",
            "Package: absent\nStatus: not-installed\nStatus: install ok installed\n",
            "Status: not-installed\n",
            "Package: contradictory\nStatus: install ok installed not-installed\n",
            "Package: contradictory\nStatus: deinstall ok not-installed\n installed\n",
            "Package: hidden\nStatus: deinstall ok\u{00a0}not-installed\n",
            "Package: hidden\nStatus: deinstall ok not-installed\n\u{00a0}installed\n",
            "Package: hidden\nStatus: deinstall ok not-installed\n\u{00a0}installed: yes\n",
            "Package: hidden\n continued\nStatus: deinstall ok not-installed\n",
        ] {
            let (components, limitations) = parse_dpkg(malformed);
            assert!(components.is_empty(), "{malformed}");
            assert_eq!(limitations.len(), 1, "{malformed}");
        }
        fs::write(
            &db,
            "Package: hidden\nStatus: deinstall ok not-installed\n\u{00a0}installed\n",
        )
        .expect("malformed status");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert!(
            inventory
                .unsupported
                .contains(&"incomplete:var/lib/dpkg/status".to_string()),
            "{inventory:?}"
        );
        let (components, limitations) = parse_dpkg(
            "Package: observed\nStatus: deinstall ok\u{00a0}not-installed\nVersion: 1\n",
        );
        assert_eq!(
            components.len(),
            1,
            "malformed status never hides a versioned package"
        );
        assert!(limitations.is_empty(), "the component is still inventoried");
        let (components, limitations) = parse_dpkg(
            "Package: malformed\nStatus: deinstall ok not-installed\n\u{00a0}installed\nVersion: 1\n",
        );
        assert!(
            components.is_empty(),
            "a malformed paragraph cannot be trusted"
        );
        assert_eq!(
            limitations.len(),
            1,
            "malformed status must mark incomplete"
        );
        let (components, limitations) = parse_dpkg("Package: hidden\nVersion: 1\n continued\n");
        assert!(
            components.is_empty(),
            "multiline version cannot be inventoried"
        );
        assert_eq!(limitations.len(), 1);
    }

    #[test]
    fn apk_installed_parses_records() {
        let text = "P:musl\nV:1.2.3\nA:x86_64\n\nP:busybox\nV:1.36.0\n\n";
        let mut components = Vec::new();
        let mut limitations = Vec::new();
        parse_apk_installed(
            text,
            "lib/apk/db/installed",
            &mut components,
            &mut limitations,
        );
        assert_eq!(components.len(), 2);
        assert_eq!(components[0].ecosystem, "Alpine");
        assert_eq!(components[1].name, "busybox");
        assert_eq!(components[1].version, "1.36.0");
        assert!(limitations.is_empty(), "clean input: {limitations:?}");
    }

    #[test]
    fn apk_installed_is_fail_closed_on_malformed_records() {
        let text = "P:musl\nV:1.2.3\n\nP:orphan\n\n";
        let mut components = Vec::new();
        let mut limitations = Vec::new();
        parse_apk_installed(
            text,
            "lib/apk/db/installed",
            &mut components,
            &mut limitations,
        );
        assert_eq!(components.len(), 1);
        assert_eq!(limitations.len(), 1);
        assert!(limitations[0].contains("1 of 2"));
    }

    #[test]
    fn os_release_parses_quoted_values() {
        let release = parse_os_release(
            "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
        )
        .expect("parses");
        assert_eq!(release.id, "debian");
        assert_eq!(release.version_id.as_deref(), Some("12"));
        assert_eq!(
            release.pretty_name.as_deref(),
            Some("Debian GNU/Linux 12 (bookworm)")
        );
        assert!(
            parse_os_release("NAME=thing\n").is_err(),
            "no ID, no identity"
        );
    }

    #[test]
    fn os_ecosystem_maps_known_distributions_and_flags_unknown_ones() {
        let mut limitations = Vec::new();
        assert_eq!(os_ecosystem("debian", &mut limitations), "Debian");
        assert_eq!(os_ecosystem("ubuntu", &mut limitations), "Ubuntu");
        assert_eq!(os_ecosystem("alpine", &mut limitations), "Alpine");
        assert_eq!(os_ecosystem("wolfi", &mut limitations), "Wolfi");
        assert!(limitations.is_empty());
        assert_eq!(os_ecosystem("centos", &mut limitations), "centos");
        assert_eq!(limitations.len(), 1, "unknown ids carry a limitation");
    }

    fn write_tree(root: &Path, files: &[(&str, &str)]) {
        for (relative, text) in files {
            let path = root.join(relative);
            fs::create_dir_all(path.parent().expect("relative has parent")).expect("mkdir");
            fs::write(path, text).expect("write");
        }
    }

    #[test]
    fn inventory_reads_dpkg_apk_and_os_release_from_a_tree() {
        let tmp = tempfile::tempdir().expect("tmp");
        write_tree(
            tmp.path(),
            &[
                ("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n"),
                (
                    "var/lib/dpkg/status",
                    "Package: openssl\nVersion: 1.1.1n\n\n",
                ),
                ("lib/apk/db/installed", "P:musl\nV:1.2.3\n\n"),
            ],
        );
        let inventory = inventory_rootfs(tmp.path()).expect("inventory");
        assert_eq!(inventory.distribution.expect("distro").id, "debian");
        assert_eq!(inventory.components.len(), 2);
        assert_eq!(
            inventory.package_databases,
            vec![
                "lib/apk/db/installed".to_string(),
                "var/lib/dpkg/status".to_string()
            ]
        );
        assert!(
            inventory.limitations.is_empty(),
            "{:?}",
            inventory.limitations
        );
    }

    #[test]
    fn inventory_falls_back_to_usr_lib_os_release() {
        let tmp = tempfile::tempdir().expect("tmp");
        write_tree(
            tmp.path(),
            &[("usr/lib/os-release", "ID=alpine\nVERSION_ID=3.20\n")],
        );
        let inventory = inventory_rootfs(tmp.path()).expect("inventory");
        let release = inventory.distribution.expect("distro");
        assert_eq!(release.id, "alpine");
        assert_eq!(release.version_id.as_deref(), Some("3.20"));
    }

    #[test]
    fn dpkg_without_os_release_inventories_as_debian_with_a_limitation() {
        let tmp = tempfile::tempdir().expect("tmp");
        write_tree(
            tmp.path(),
            &[(
                "var/lib/dpkg/status",
                "Package: openssl\nVersion: 1.1.1n\n\n",
            )],
        );
        let inventory = inventory_rootfs(tmp.path()).expect("inventory");
        assert!(inventory.distribution.is_none());
        assert_eq!(inventory.components[0].ecosystem, "Debian");
        assert!(
            inventory
                .limitations
                .iter()
                .any(|line| line.contains("no os-release")),
            "{:?}",
            inventory.limitations
        );
    }

    #[test]
    fn an_rpm_database_is_reported_as_an_unsupported_gap() {
        let tmp = tempfile::tempdir().expect("tmp");
        fs::create_dir_all(tmp.path().join("var/lib/rpm")).expect("mkdir");
        fs::write(tmp.path().join("var/lib/rpm/Packages"), b"\x00\x01binary").expect("write");
        let inventory = inventory_rootfs(tmp.path()).expect("inventory");
        assert!(inventory.unsupported.iter().any(|u| u == RPM_UNSUPPORTED));
        assert!(
            inventory
                .limitations
                .iter()
                .any(|line| line.contains("rpm")),
            "{:?}",
            inventory.limitations
        );
    }

    #[test]
    fn a_rootfs_without_package_databases_reports_an_empty_inventory_honestly() {
        let tmp = tempfile::tempdir().expect("tmp");
        write_tree(tmp.path(), &[("etc/shadow", "root:*:19000:0:99999:7:::\n")]);
        let inventory = inventory_rootfs(tmp.path()).expect("inventory");
        assert!(inventory.components.is_empty());
        assert!(inventory.package_databases.is_empty());
        assert!(
            inventory
                .limitations
                .iter()
                .any(|line| line.contains("no supported package database")),
            "{:?}",
            inventory.limitations
        );
    }

    #[test]
    fn kernel_version_is_discovered_from_lib_modules_and_boot() {
        let tmp = tempfile::tempdir().expect("tmp");
        fs::create_dir_all(tmp.path().join("lib/modules/6.8.0-41-generic")).expect("mkdir");
        write_tree(tmp.path(), &[("boot/vmlinuz-6.8.0-41-generic", "x")]);
        let inventory = inventory_rootfs(tmp.path()).expect("inventory");
        assert_eq!(
            inventory.kernel_version.as_deref(),
            Some("6.8.0-41-generic")
        );
    }

    #[test]
    fn several_kernel_versions_pick_the_first_sorted_and_say_so() {
        let tmp = tempfile::tempdir().expect("tmp");
        fs::create_dir_all(tmp.path().join("lib/modules/6.8.0-41-generic")).expect("mkdir");
        fs::create_dir_all(tmp.path().join("lib/modules/5.15.0-1")).expect("mkdir");
        let inventory = inventory_rootfs(tmp.path()).expect("inventory");
        assert_eq!(inventory.kernel_version.as_deref(), Some("5.15.0-1"));
        assert!(
            inventory
                .limitations
                .iter()
                .any(|line| line.contains("several kernel versions")),
            "{:?}",
            inventory.limitations
        );
    }

    #[test]
    fn non_version_kernel_artifacts_are_ignored() {
        let tmp = tempfile::tempdir().expect("tmp");
        write_tree(
            tmp.path(),
            &[("boot/vmlinuz", "x"), ("boot/initrd.img", "y")],
        );
        let inventory = inventory_rootfs(tmp.path()).expect("inventory");
        assert_eq!(inventory.kernel_version, None);
    }

    #[test]
    fn inventory_refuses_a_root_that_is_not_a_directory() {
        let err = inventory_rootfs(Path::new("/definitely/not/a/rootfs"))
            .expect_err("a missing root must fail");
        assert!(matches!(err, InventoryError::NotADirectory { .. }));
    }

    #[test]
    fn rpm_locations_and_wrong_types_are_unsupported() {
        for relative in ["var/lib/rpm", "usr/lib/sysimage/rpm"] {
            for directory in [true, false] {
                let tmp = tempfile::tempdir().expect("tmp");
                let path = tmp.path().join(relative);
                fs::create_dir_all(path.parent().expect("parent")).expect("parent");
                if directory {
                    fs::create_dir(&path).expect("rpm");
                } else {
                    fs::write(&path, b"not a database").expect("wrong type");
                }
                let inventory = inventory_rootfs(tmp.path()).expect("inventory");
                assert_eq!(inventory.unsupported, [RPM_UNSUPPORTED], "{relative}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn image_symlinks_never_read_host_package_database() {
        use std::os::unix::fs::symlink;
        let image = tempfile::tempdir().expect("image");
        let host = tempfile::tempdir().expect("host");
        let host_db = host.path().join("status");
        fs::write(&host_db, "Package: host-secret\nVersion: 1\n").expect("host db");
        fs::create_dir_all(image.path().join("var/lib/dpkg")).expect("parent");
        symlink(&host_db, image.path().join("var/lib/dpkg/status")).expect("symlink");
        symlink(host.path(), image.path().join("usr")).expect("symlink parent");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert!(
            inventory.components.is_empty(),
            "host package leaked into image inventory"
        );
        assert!(
            inventory
                .unsupported
                .iter()
                .any(|item| item.contains("dpkg/status"))
        );
        assert!(
            !inventory.unsupported.contains(&RPM_UNSUPPORTED.to_string()),
            "an absent in-image RPM target is not an RPM database"
        );
    }

    #[cfg(unix)]
    #[test]
    fn merged_usr_lib_with_no_apk_database_is_absent_not_incomplete() {
        use std::os::unix::fs::symlink;
        let image = tempfile::tempdir().expect("image");
        fs::create_dir_all(image.path().join("usr/lib")).expect("usr lib");
        fs::create_dir_all(image.path().join("var/lib/dpkg")).expect("dpkg");
        fs::write(
            image.path().join("var/lib/dpkg/status"),
            "Package: safe\nVersion: 1\n",
        )
        .expect("status");
        symlink("usr/lib/", image.path().join("lib")).expect("merged usr");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert_eq!(inventory.components.len(), 1);
        assert!(inventory.unsupported.is_empty(), "{inventory:?}");
        assert!(
            !inventory
                .package_databases
                .contains(&"lib/apk/db/installed".to_string())
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_trailing_slash_on_a_database_symlink_requires_a_directory() {
        use std::os::unix::fs::symlink;
        for target in ["status.backup/", "status.backup/."] {
            let image = tempfile::tempdir().expect("image");
            let dpkg = image.path().join("var/lib/dpkg");
            fs::create_dir_all(&dpkg).expect("dpkg");
            fs::write(dpkg.join("status.backup"), "Package: stale\nVersion: 1\n").expect("backup");
            symlink(target, dpkg.join("status")).expect("directory-required link");
            let inventory = inventory_rootfs(image.path()).expect("inventory");
            assert!(inventory.components.is_empty(), "{target}: {inventory:?}");
            assert!(
                inventory
                    .unsupported
                    .contains(&"incomplete:var/lib/dpkg/status".to_string()),
                "{target}: {inventory:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn relative_links_resolve_inside_image_and_loops_refuse() {
        use std::os::unix::fs::symlink;
        let image = tempfile::tempdir().expect("image");
        fs::create_dir_all(image.path().join("usr/lib/apk/db")).expect("apk db");
        fs::write(
            image.path().join("usr/lib/apk/db/installed"),
            "P:inside\nV:1\n",
        )
        .expect("installed");
        symlink("usr/lib", image.path().join("lib")).expect("merged usr");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert_eq!(inventory.components[0].name, "inside");
        assert!(inventory.unsupported.is_empty(), "{inventory:?}");
        fs::remove_file(image.path().join("lib")).expect("unlink");
        symlink("lib", image.path().join("lib")).expect("loop");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert!(
            inventory
                .unsupported
                .contains(&"incomplete:lib/apk/db/installed".to_string())
        );
    }

    #[test]
    fn duplicate_identities_are_incomplete_not_last_wins() {
        for text in [
            "Package: first\nVersion: 1\nPackage: second\nVersion: 2\n",
            "Package: first\nVersion: 1\nVersion: 2\n",
            "Package: first\nVersion: 1\npackage: second\nversion: 2\n",
        ] {
            let (components, limitations) = parse_dpkg(text);
            assert!(components.is_empty());
            assert_eq!(limitations.len(), 1);
        }
        for text in ["P:first\nV:1\nP:second\nV:2\n", "P:first\nV:1\nV:2\n"] {
            let mut components = Vec::new();
            let mut limitations = Vec::new();
            assert!(parse_apk_installed(
                text,
                "installed",
                &mut components,
                &mut limitations
            ));
            assert!(components.is_empty());
        }
        for (relative, body) in [
            (
                "var/lib/dpkg/status",
                "Package: first\nVersion: 1\nPackage: second\nVersion: 2\n",
            ),
            ("lib/apk/db/installed", "P:first\nV:1\nP:second\nV:2\n"),
        ] {
            let image = tempfile::tempdir().expect("image");
            let path = image.path().join(relative);
            fs::create_dir_all(path.parent().expect("parent")).expect("parent");
            fs::write(path, body).expect("db");
            let inventory = inventory_rootfs(image.path()).expect("inventory");
            assert!(inventory.components.is_empty());
            assert!(
                inventory
                    .unsupported
                    .contains(&format!("incomplete:{relative}"))
            );
        }
    }

    #[test]
    fn dpkg_field_names_are_case_insensitive() {
        let (components, limitations) = parse_dpkg("pAcKaGe: openssl\nversion: 3.0.11\n");
        assert!(limitations.is_empty(), "{limitations:?}");
        assert_eq!(components.len(), 1);
        assert_eq!(components[0].name, "openssl");
        assert_eq!(components[0].version, "3.0.11");
    }

    #[cfg(unix)]
    #[test]
    fn absolute_rpm_links_to_missing_image_targets_are_absent() {
        use std::os::unix::fs::symlink;
        for relative in ["var/lib/rpm", "usr/lib/sysimage/rpm"] {
            let image = tempfile::tempdir().expect("image");
            let path = image.path().join(relative);
            fs::create_dir_all(path.parent().expect("parent")).expect("parent");
            symlink("/no/such/host/rpm", &path).expect("symlink");
            let inventory = inventory_rootfs(image.path()).expect("inventory");
            assert!(inventory.unsupported.is_empty(), "{inventory:?}");
            fs::create_dir_all(image.path().join("no/such/host/rpm")).expect("in-image rpm");
            let inventory = inventory_rootfs(image.path()).expect("inventory");
            assert_eq!(inventory.unsupported, [RPM_UNSUPPORTED], "{relative}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn mixed_rpm_links_keep_the_missing_targets_origin() {
        use std::os::unix::fs::symlink;
        let image = tempfile::tempdir().expect("image");
        let rpm = image.path().join("var/lib/rpm");
        fs::create_dir_all(rpm.parent().expect("parent")).expect("rpm parent");
        fs::create_dir_all(image.path().join("real")).expect("target directory");
        symlink("real", image.path().join("alias")).expect("relative directory alias");
        symlink("/alias/rpm", &rpm).expect("absolute rpm link");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert!(
            inventory.unsupported.is_empty(),
            "missing suffix from the outer absolute target is absent: {inventory:?}"
        );

        fs::remove_file(&rpm).expect("unlink rpm");
        symlink("/real", rpm.parent().expect("parent").join("alias"))
            .expect("absolute directory alias");
        symlink("alias/rpm", &rpm).expect("relative rpm link");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert_eq!(
            inventory.unsupported,
            [RPM_UNSUPPORTED],
            "missing suffix from the outer relative target is dangling"
        );

        fs::remove_file(&rpm).expect("unlink rpm");
        fs::remove_file(rpm.parent().expect("parent").join("alias")).expect("unlink alias");
        symlink("/absent/rpm", rpm.parent().expect("parent").join("alias"))
            .expect("absolute alias target");
        symlink("alias", &rpm).expect("relative rpm link");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert!(
            inventory.unsupported.is_empty(),
            "missing component introduced by the inner absolute target is absent: {inventory:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rpm_links_that_escape_cycle_or_dangle_relatively_refuse() {
        use std::os::unix::fs::symlink;
        for target in ["/../../outside", "/var/lib/rpm", "missing"] {
            let image = tempfile::tempdir().expect("image");
            let rpm = image.path().join("var/lib/rpm");
            fs::create_dir_all(rpm.parent().expect("parent")).expect("rpm parent");
            symlink(target, &rpm).expect("link");
            let inventory = inventory_rootfs(image.path()).expect("inventory");
            assert_eq!(inventory.unsupported, [RPM_UNSUPPORTED], "{target}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn absolute_database_links_resolve_only_within_the_image() {
        use std::os::unix::fs::symlink;
        let image = tempfile::tempdir().expect("image");
        let db = image.path().join("var/lib/dpkg");
        fs::create_dir_all(&db).expect("dpkg directory");
        fs::create_dir_all(image.path().join("usr/share")).expect("image target");
        fs::write(
            image.path().join("usr/share/status"),
            "Package: inside\nVersion: 1\n",
        )
        .expect("in-image status");
        symlink("/usr/share/status", db.join("status")).expect("absolute link");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert_eq!(inventory.components[0].name, "inside");
        assert!(inventory.unsupported.is_empty(), "{inventory:?}");
        fs::remove_file(db.join("status")).expect("unlink");
        symlink("/../../outside", db.join("status")).expect("escape link");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert!(inventory.components.is_empty());
        assert!(
            inventory
                .unsupported
                .contains(&"incomplete:var/lib/dpkg/status".to_string())
        );
        fs::remove_file(db.join("status")).expect("unlink");
        symlink("/var/lib/dpkg/status", db.join("status")).expect("cycle");
        let inventory = inventory_rootfs(image.path()).expect("inventory");
        assert!(
            inventory
                .unsupported
                .contains(&"incomplete:var/lib/dpkg/status".to_string())
        );
    }

    #[test]
    fn inventory_types_round_trip_through_serde() {
        let inventory = OsInventory {
            distribution: Some(OsRelease {
                id: "debian".to_string(),
                version_id: Some("12".to_string()),
                pretty_name: None,
            }),
            components: vec![OsComponent {
                ecosystem: "Debian".to_string(),
                name: "openssl".to_string(),
                version: "1:1.1.1n-0+deb12u1".to_string(),
                source: "var/lib/dpkg/status".to_string(),
            }],
            kernel_version: Some("6.1.0-21-amd64".to_string()),
            package_databases: vec!["var/lib/dpkg/status".to_string()],
            limitations: vec!["a limitation".to_string()],
            unsupported: vec![RPM_UNSUPPORTED.to_string()],
        };
        let json = serde_json::to_string(&inventory).expect("serialize");
        let back: OsInventory = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(inventory, back);
    }
    #[test]
    fn empty_package_fields_never_produce_components() {
        for (name, version) in [("", "1"), ("pkg", ""), ("", "")] {
            let (components, limitations) =
                parse_dpkg(&format!("Package: {name}\nVersion: {version}\n"));
            assert!(components.is_empty());
            assert_eq!(limitations.len(), 1);
            let mut components = Vec::new();
            let mut limitations = Vec::new();
            parse_apk_installed(
                &format!("P:{name}\nV:{version}\n"),
                "installed",
                &mut components,
                &mut limitations,
            );
            assert!(components.is_empty());
            assert_eq!(limitations.len(), 1);
        }
        assert!(parse_os_release("ID=\"\"\n").is_err());
    }

    #[test]
    fn one_kernel_version_has_no_ambiguity_limitation() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("lib/modules/6.8.1")).unwrap();
        let mut limitations = Vec::new();
        assert_eq!(
            discover_kernel_version(tmp.path(), &mut limitations).as_deref(),
            Some("6.8.1")
        );
        assert!(limitations.is_empty());
    }
}
