use serde::Deserialize;

// ---------------------------------------------------------------------------
// Runtime config (for `mvm start --config`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
pub struct RuntimeConfig {
    #[serde(default)]
    pub cpus: Option<u32>,
    #[serde(default)]
    pub memory: Option<u32>,
    /// Initial host commitment in MiB when opting into virtio-balloon.
    /// `None` keeps the legacy "commit `memory` at boot" behaviour.
    /// When `Some(n)`, the workload boots with `memory - n` MiB worth
    /// of balloon pre-inflated and the host reclaim controller adjusts
    /// over the VM's lifetime.
    #[serde(default)]
    pub mem_initial: Option<u32>,
    #[serde(default)]
    pub volumes: Vec<RuntimeVolume>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct RuntimeVolume {
    pub host: String,
    pub guest: String,
    pub size: String,
    /// Mark the underlying drive read-only at the Firecracker level.
    /// Defaults to false: a persistent volume is writable unless it says
    /// otherwise, which is also what a config omitting the field means.
    #[serde(default)]
    pub read_only: bool,
    /// Materialized block image for a directory grant. `host` retains the
    /// granted directory for signed-plan admission; this is the file attached
    /// by the backend. Older configs omit it and remain direct disk volumes.
    #[serde(default)]
    pub materialized_image: Option<String>,
    /// Runtime transport kind. Defaults to `Disk` for older configs.
    #[serde(default)]
    pub kind: mvm_core::vm_backend::VmVolumeKind,
    /// `:enc` — route a disk volume through in-guest encryption.
    /// Fails closed at launch until that lands.
    #[serde(default)]
    pub encrypted: bool,
}

impl From<&mvm_core::vm_backend::VmVolume> for RuntimeVolume {
    fn from(v: &mvm_core::vm_backend::VmVolume) -> Self {
        RuntimeVolume {
            host: v.host.clone(),
            guest: v.guest.clone(),
            size: v.size.clone(),
            read_only: v.read_only,
            materialized_image: v.materialized_image.clone(),
            kind: v.kind,
            encrypted: v.encrypted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_volume_defaults_to_an_unmaterialized_disk() {
        let config: RuntimeConfig = toml::from_str(
            r#"
[[volumes]]
host = "/vol/data.ext4"
guest = "/data"
size = "1G"
"#,
        )
        .unwrap();

        let volume = config.volumes.first().unwrap();
        assert_eq!(volume.kind, mvm_core::vm_backend::VmVolumeKind::Disk);
        assert_eq!(volume.materialized_image, None);
    }

    #[test]
    fn runtime_volume_records_a_materialized_directory_image() {
        let config: RuntimeConfig = toml::from_str(
            r#"
[[volumes]]
host = "/host/data"
guest = "/data"
size = "1G"
materialized_image = "/state/data.ext4"
"#,
        )
        .unwrap();

        let volume = config.volumes.first().unwrap();
        assert_eq!(
            volume.materialized_image.as_deref(),
            Some("/state/data.ext4")
        );
    }

    #[test]
    fn test_parse_runtime_config() {
        let toml = r#"
cpus = 4
memory = 4096

[[volumes]]
host = "~/.mydata"
guest = "/data"
size = "8G"
"#;
        let config: RuntimeConfig = toml::from_str(toml).unwrap();
        assert_eq!(config.cpus, Some(4));
        assert_eq!(config.memory, Some(4096));
        assert_eq!(config.volumes.len(), 1);
        assert_eq!(config.volumes[0].host, "~/.mydata");
    }

    #[test]
    fn test_parse_empty_runtime_config() {
        let toml = "";
        let config: RuntimeConfig = toml::from_str(toml).unwrap();
        assert_eq!(config.cpus, None);
        assert_eq!(config.memory, None);
        assert!(config.volumes.is_empty());
    }
}
