//! Unpack a gzip-compressed tar with the `tar` and `flate2` crates.

use std::path::Path;

/// Unpack the `.tar.gz` at `archive` into `dest`. Members that would land
/// outside `dest` are not written.
///
/// # Errors
/// An unreadable archive, a corrupt stream, or a member that cannot be written.
pub fn unpack(archive: &Path, dest: &Path) -> std::io::Result<()> {
    let file = std::fs::File::open(archive)?;
    tar::Archive::new(flate2::read::MultiGzDecoder::new(file)).unpack(dest)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_release_shaped_archive_unpacks_with_contents_and_modes() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("r.tar.gz");
        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&archive).unwrap(),
            flate2::Compression::fast(),
        );
        let mut builder = tar::Builder::new(gz);
        for (path, mode, body) in [
            ("mvmctl-x/mvmctl", 0o755, &b"#!/bin/sh\n"[..]),
            ("mvmctl-x/resources/config.toml", 0o644, &b"x"[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(mode);
            header.set_cksum();
            builder.append_data(&mut header, path, body).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();

        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        super::unpack(&archive, &out).unwrap();

        let bin = out.join("mvmctl-x/mvmctl");
        assert_eq!(std::fs::read(&bin).unwrap(), b"#!/bin/sh\n");
        assert_eq!(
            std::fs::metadata(&bin).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::read(out.join("mvmctl-x/resources/config.toml")).unwrap(),
            b"x"
        );
    }

    #[test]
    fn a_corrupt_archive_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("bad.tar.gz");
        std::fs::write(&archive, b"not gzip").unwrap();
        assert!(super::unpack(&archive, dir.path()).is_err());
    }
}
