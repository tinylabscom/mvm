//! Unpack a gzip-compressed tar with the `tar` and `flate2` crates.

use std::path::Path;

/// Unpack the `.tar.gz` at `archive` into `dest`.
///
/// A leading `/` is dropped, so an absolute member lands inside `dest`, as
/// system `tar` does. A member with a `..` component, one written through a
/// symlink, or a hard link to a file outside `dest` is an error. Modes are
/// applied without setuid, setgid or sticky and under a 022 mask.
///
/// # Errors
/// An unreadable archive, a corrupt stream, a member that escapes `dest`, or
/// a member that cannot be written.
pub fn unpack(archive: &Path, dest: &Path) -> std::io::Result<()> {
    let file = std::fs::File::open(archive)?;
    let mut archive = tar::Archive::new(flate2::read::MultiGzDecoder::new(file));
    archive.set_mask(0o022);
    for entry in archive.entries()? {
        let mut entry = entry?;
        // `unpack_in` skips a `..` member with `Ok(false)`; in a verified
        // release archive that is a broken release, so refuse it.
        if !entry.unpack_in(dest)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "archive member {} escapes the destination",
                    String::from_utf8_lossy(&entry.path_bytes())
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    /// One raw tar member. The name goes straight into the header, so
    /// members a careful writer would refuse (`..`, absolute) can be built.
    struct Member<'a> {
        name: &'a str,
        kind: tar::EntryType,
        mode: u32,
        link: &'a str,
        body: &'a [u8],
    }

    fn file<'a>(name: &'a str, mode: u32, body: &'a [u8]) -> Member<'a> {
        Member {
            name,
            kind: tar::EntryType::Regular,
            mode,
            link: "",
            body,
        }
    }

    fn tar_bytes(members: &[Member<'_>]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for m in members {
            let mut header = tar::Header::new_gnu();
            let name = &mut header.as_gnu_mut().unwrap().name;
            name[..m.name.len()].copy_from_slice(m.name.as_bytes());
            header.set_entry_type(m.kind);
            header.set_mode(m.mode);
            header.set_size(m.body.len() as u64);
            if !m.link.is_empty() {
                header.set_link_name(m.link).unwrap();
            }
            header.set_cksum();
            builder.append(&header, m.body).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(bytes).unwrap();
        gz.finish().unwrap()
    }

    /// A scratch root holding `dest/` (empty) and `outside/` (a decoy file).
    fn scratch() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("dest");
        let outside = root.path().join("outside");
        std::fs::create_dir(&dest).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("target.txt"), b"original").unwrap();
        (root, dest, outside)
    }

    fn unpack_bytes(root: &Path, dest: &Path, gz: &[u8]) -> std::io::Result<()> {
        let archive = root.join("a.tar.gz");
        std::fs::write(&archive, gz).unwrap();
        super::unpack(&archive, dest)
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn a_release_shaped_archive_unpacks_with_contents_and_modes() {
        let (root, dest, _) = scratch();
        let gz = gzip(&tar_bytes(&[
            file("mvmctl-x/mvmctl", 0o755, b"#!/bin/sh\n"),
            file("mvmctl-x/resources/config.toml", 0o644, b"x"),
        ]));
        unpack_bytes(root.path(), &dest, &gz).unwrap();
        let bin = dest.join("mvmctl-x/mvmctl");
        assert_eq!(std::fs::read(&bin).unwrap(), b"#!/bin/sh\n");
        assert_eq!(mode(&bin), 0o755);
        assert_eq!(
            std::fs::read(dest.join("mvmctl-x/resources/config.toml")).unwrap(),
            b"x"
        );
    }

    #[test]
    fn a_corrupt_archive_is_an_error() {
        let (root, dest, _) = scratch();
        assert!(unpack_bytes(root.path(), &dest, b"not gzip").is_err());
    }

    #[test]
    fn a_parent_dir_member_is_refused_and_nothing_lands_outside() {
        for name in ["../escape", "a/../../escape"] {
            let (root, dest, _) = scratch();
            let gz = gzip(&tar_bytes(&[file(name, 0o644, b"evil")]));
            let err = unpack_bytes(root.path(), &dest, &gz).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{name}: {err}");
            assert!(!root.path().join("escape").exists(), "{name} escaped");
        }
    }

    #[test]
    fn writing_through_a_symlink_to_outside_is_refused() {
        let (root, dest, outside) = scratch();
        let link = outside.to_str().unwrap();
        let gz = gzip(&tar_bytes(&[
            Member {
                name: "link",
                kind: tar::EntryType::Symlink,
                mode: 0o777,
                link,
                body: b"",
            },
            file("link/target.txt", 0o644, b"evil"),
        ]));
        assert!(unpack_bytes(root.path(), &dest, &gz).is_err());
        assert_eq!(
            std::fs::read(outside.join("target.txt")).unwrap(),
            b"original"
        );
    }

    #[test]
    fn a_hard_link_to_an_outside_file_is_refused() {
        let (root, dest, outside) = scratch();
        let target = outside.join("target.txt");
        let link = target.to_str().unwrap();
        let gz = gzip(&tar_bytes(&[Member {
            name: "hl",
            kind: tar::EntryType::Link,
            mode: 0o644,
            link,
            body: b"",
        }]));
        assert!(unpack_bytes(root.path(), &dest, &gz).is_err());
        assert!(!dest.join("hl").exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
    }

    #[test]
    fn an_absolute_member_lands_inside_the_destination() {
        let (root, dest, _) = scratch();
        let gz = gzip(&tar_bytes(&[file("/mvm-tar-gz-abs/x", 0o644, b"abs")]));
        unpack_bytes(root.path(), &dest, &gz).unwrap();
        assert_eq!(
            std::fs::read(dest.join("mvm-tar-gz-abs/x")).unwrap(),
            b"abs"
        );
        assert!(!Path::new("/mvm-tar-gz-abs").exists());
    }

    #[test]
    fn modes_lose_special_bits_and_group_and_world_write() {
        let (root, dest, _) = scratch();
        let gz = gzip(&tar_bytes(&[
            Member {
                name: "sticky/",
                kind: tar::EntryType::Directory,
                mode: 0o1777,
                link: "",
                body: b"",
            },
            file("exec", 0o755, b""),
            file("suid", 0o4755, b""),
            file("shared", 0o666, b""),
        ]));
        unpack_bytes(root.path(), &dest, &gz).unwrap();
        assert_eq!(mode(&dest.join("sticky")), 0o755);
        assert_eq!(mode(&dest.join("exec")), 0o755);
        assert_eq!(mode(&dest.join("suid")), 0o755);
        assert_eq!(mode(&dest.join("shared")), 0o644);
    }

    #[test]
    fn every_gzip_member_is_read() {
        let (root, dest, _) = scratch();
        let tar = tar_bytes(&[file("one", 0o644, b"1"), file("two", 0o644, b"2")]);
        // Split after the first member (header + one padded data block).
        let mut gz = gzip(&tar[..1024]);
        gz.extend(gzip(&tar[1024..]));
        unpack_bytes(root.path(), &dest, &gz).unwrap();
        assert_eq!(std::fs::read(dest.join("two")).unwrap(), b"2");
    }
}
