//! A persistent volume a manifest declares by name, mount point and size.
//! It carries no host path: the host decides where the bytes live.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::crypto::policy::mount::validate_mount_path;
use crate::util::parse_human_size;
use crate::volume::VolumeName;

/// One `volumes` entry, written `NAME:/GUEST:SIZE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DeclaredVolume {
    pub name: VolumeName,
    /// Guest mount point, admitted by the guest mount allow-list and stored
    /// without `.` components or repeated separators.
    pub guest: String,
    pub size_mib: u32,
}

impl FromStr for DeclaredVolume {
    type Err = anyhow::Error;

    fn from_str(spec: &str) -> Result<Self> {
        let mut fields = spec.split(':');
        let (Some(name), Some(guest), Some(size), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            bail!("volume must be 'NAME:/GUEST:SIZE', got {spec:?}");
        };
        let name = VolumeName::new(name).with_context(|| format!("invalid volume {spec:?}"))?;
        let guest =
            validate_mount_path(guest).with_context(|| format!("invalid volume {spec:?}"))?;
        let guest = Path::new(&guest)
            .components()
            .collect::<PathBuf>()
            .to_string_lossy()
            .into_owned();
        let size_mib =
            parse_human_size(size).with_context(|| format!("invalid volume size in {spec:?}"))?;
        if size_mib == 0 {
            bail!("volume size must be at least 1 MiB, got {spec:?}");
        }
        Ok(Self {
            name,
            guest,
            size_mib,
        })
    }
}

impl TryFrom<String> for DeclaredVolume {
    type Error = String;

    fn try_from(spec: String) -> Result<Self, Self::Error> {
        spec.parse()
            .map_err(|error: anyhow::Error| format!("{error:#}"))
    }
}

impl fmt::Display for DeclaredVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}M", self.name, self.guest, self.size_mib)
    }
}

impl From<DeclaredVolume> for String {
    fn from(volume: DeclaredVolume) -> Self {
        volume.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;

    #[test]
    fn parses_name_guest_and_size() {
        let volume: DeclaredVolume = "work:/work:20G".parse().expect("parses");
        assert_eq!(volume.name.as_str(), "work");
        assert_eq!(volume.guest, "/work");
        assert_eq!(volume.size_mib, 20480);
    }

    #[test]
    fn serde_uses_the_string_form() {
        let volume: DeclaredVolume = "work:/work/:1G".parse().expect("parses");
        let json = serde_json::to_string(&volume).expect("serializes");
        assert_eq!(json, "\"work:/work:1024M\"");
        assert_eq!(
            serde_json::from_str::<DeclaredVolume>(&json).expect("roundtrips"),
            volume
        );
        assert!(serde_json::from_str::<DeclaredVolume>("\"work:/usr:1G\"").is_err());
    }

    #[test]
    fn refuses_host_paths() {
        for spec in ["./x.img:/work:1G", "/h/x.img:/work:1G", "../x:/work:1G"] {
            assert!(spec.parse::<DeclaredVolume>().is_err(), "{spec}");
        }
    }

    #[test]
    fn refuses_system_paths() {
        for guest in ["/usr", "/bin", "/etc", "/mnt", "/workspace", "/work/../etc"] {
            let spec = format!("work:{guest}:1G");
            assert!(spec.parse::<DeclaredVolume>().is_err(), "{spec}");
        }
    }

    #[test]
    fn refuses_missing_or_zero_size() {
        for spec in [
            "work:/work",
            "work:/work:",
            "work:/work:0",
            "work:/work:0G",
            "work:/work:big",
        ] {
            assert!(spec.parse::<DeclaredVolume>().is_err(), "{spec}");
        }
    }

    #[test]
    fn refuses_extra_fields() {
        assert!("work:/work:1G:rw".parse::<DeclaredVolume>().is_err());
    }

    #[test]
    fn manifest_carries_declared_volumes_into_the_machine_workflow() {
        let manifest = Manifest::from_toml_str(
            "image = \"alpine:3.20\"\nvolumes = [\"work:/work:20G\", \"cache:/data/cache:512M\"]\n",
        )
        .expect("parses");
        assert_eq!(manifest.volumes.len(), 2);
        let workflow = manifest.machine_workflow().expect("machine workflow");
        assert_eq!(workflow.volumes, manifest.volumes);
        let text = toml::to_string(&manifest).expect("serializes");
        assert_eq!(
            Manifest::from_toml_str(&text).expect("roundtrips"),
            manifest
        );
    }

    #[test]
    fn manifest_refuses_duplicate_name_or_guest() {
        for (volumes, wanted) in [
            (
                "\"work:/work:1G\", \"work:/data:1G\"",
                "duplicate volume name",
            ),
            (
                "\"a:/work:1G\", \"b:/work/:1G\"",
                "duplicate volume guest path",
            ),
            (
                "\"a:/data/x:1G\", \"b:/data/./x:1G\"",
                "duplicate volume guest path",
            ),
        ] {
            let error = Manifest::from_toml_str(&format!("volumes = [{volumes}]\n"))
                .expect_err("duplicates are refused");
            assert!(format!("{error:#}").contains(wanted), "{error:#}");
        }
    }

    #[test]
    fn guest_path_is_stored_normalized() {
        for spec in ["a:/data/./x:1G", "a:/data//x/:1G"] {
            let volume: DeclaredVolume = spec.parse().expect("parses");
            assert_eq!(volume.guest, "/data/x", "{spec}");
        }
    }

    #[test]
    fn manifest_refuses_nested_guest_paths() {
        for volumes in [
            "\"a:/work:1G\", \"b:/work/src:1G\"",
            "\"a:/work/src:1G\", \"b:/work/./:1G\"",
        ] {
            let error = Manifest::from_toml_str(&format!("volumes = [{volumes}]\n"))
                .expect_err("nested mounts are refused");
            assert!(
                format!("{error:#}").contains("nested volume guest paths"),
                "{error:#}"
            );
        }
        Manifest::from_toml_str("volumes = [\"a:/data/work:1G\", \"b:/data/work-src:1G\"]\n")
            .expect("a shared name prefix is not nesting");
    }

    #[test]
    fn manifest_refuses_dev_volumes_and_data_disk() {
        for (text, key) in [
            ("data_disk = \"1G\"\n", "data_disk"),
            ("[dev]\nvolumes = [\"./x.img:/data:1G:rw\"]\n", "volumes"),
        ] {
            let error = Manifest::from_toml_str(text).expect_err("removed key");
            let message = format!("{error:#}");
            assert!(
                message.contains(&format!("unknown field `{key}`")),
                "{message}"
            );
        }
    }
}
