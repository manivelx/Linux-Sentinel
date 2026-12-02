use std::{collections::HashSet, path::PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

const MIN_EVENT_BYTES: usize = 1_024;
const MAX_EVENT_BYTES: usize = 1_048_576;
const MIN_QUEUE_CAPACITY: usize = 16;
const MAX_QUEUE_CAPACITY: usize = 65_536;

/// Validated, versioned configuration. Collectors are opt-in until their
/// permissions and platform-specific behaviour have been implemented.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SentinelConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub collectors: CollectorsConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeConfig {
    pub data_dir: PathBuf,
    pub max_event_bytes: usize,
    pub queue_capacity: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("/var/lib/linux-sentinel"),
            max_event_bytes: 65_536,
            queue_capacity: 1_024,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CollectorsConfig {
    pub journald: JournaldConfig,
    pub file_integrity: FileIntegrityConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct JournaldConfig {
    pub enabled: bool,
}

impl Default for JournaldConfig {
    fn default() -> Self {
        Self { enabled: false }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct FileIntegrityConfig {
    pub enabled: bool,
    pub paths: Vec<PathBuf>,
}

impl Default for FileIntegrityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: Vec::new(),
        }
    }
}

impl SentinelConfig {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let source = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let config: Self = toml::from_str(&source)
            .with_context(|| format!("failed to parse config file {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            bail!("unsupported schema_version {}; expected 1", self.schema_version);
        }

        if !self.runtime.data_dir.is_absolute() {
            bail!("runtime.data_dir must be an absolute path");
        }

        if !(MIN_EVENT_BYTES..=MAX_EVENT_BYTES).contains(&self.runtime.max_event_bytes) {
            bail!(
                "runtime.max_event_bytes must be between {MIN_EVENT_BYTES} and {MAX_EVENT_BYTES}"
            );
        }

        if !(MIN_QUEUE_CAPACITY..=MAX_QUEUE_CAPACITY)
            .contains(&self.runtime.queue_capacity)
        {
            bail!(
                "runtime.queue_capacity must be between {MIN_QUEUE_CAPACITY} and {MAX_QUEUE_CAPACITY}"
            );
        }

        let mut seen = HashSet::new();
        for path in &self.collectors.file_integrity.paths {
            if !path.is_absolute() {
                bail!("file-integrity paths must be absolute: {}", path.display());
            }
            if !seen.insert(path) {
                bail!("duplicate file-integrity path: {}", path.display());
            }
        }

        if self.collectors.file_integrity.enabled
            && self.collectors.file_integrity.paths.is_empty()
        {
            bail!("file_integrity is enabled but no paths are configured");
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> SentinelConfig {
        SentinelConfig {
            schema_version: 1,
            runtime: RuntimeConfig::default(),
            collectors: CollectorsConfig::default(),
        }
    }

    #[test]
    fn accepts_safe_defaults() {
        assert!(valid_config().validate().is_ok());
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let mut config = valid_config();
        config.schema_version = 2;
        assert!(config.validate().unwrap_err().to_string().contains("schema_version"));
    }

    #[test]
    fn rejects_relative_data_directory() {
        let mut config = valid_config();
        config.runtime.data_dir = PathBuf::from("var/lib/linux-sentinel");
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_out_of_range_event_limit() {
        let mut config = valid_config();
        config.runtime.max_event_bytes = usize::MAX;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_enabled_fim_without_paths() {
        let mut config = valid_config();
        config.collectors.file_integrity.enabled = true;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_relative_fim_path() {
        let mut config = valid_config();
        config.collectors.file_integrity.paths.push(PathBuf::from("etc/ssh"));
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_fim_paths() {
        let mut config = valid_config();
        let path = PathBuf::from("/etc/ssh/sshd_config");
        config.collectors.file_integrity.paths = vec![path.clone(), path];
        assert!(config.validate().is_err());
    }
}
