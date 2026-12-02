//! Configuration for the build-space commands.
//!
//! The file format is deliberately small and flat:
//!
//! ```toml
//! roots = ["."]
//! excludes = ["/tmp/not-a-cargo-target"]
//! idle_days = 7
//! stale_days = 30
//! min_file_size = "16KiB"
//! audit = "/Users/me/Library/Application Support/ferun/audit.jsonl"
//! ```
//!
//! Age values accept non-negative integers (`7`) or day strings (`"7d"`).
//! Sizes accept non-negative integers (bytes) or binary strings (`"16KiB"`).
//! A configured size below the hard 16 KiB deduplication floor is clamped up
//! to that floor rather than silently allowing unsafe tiny clones.

use serde::Deserialize;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The hard lower bound for byte-for-byte deduplication candidates.
pub const HARD_MIN_FILE_SIZE: u64 = 16 * 1024;
/// Default age after which complete, unreferenced build state may be evicted.
pub const DEFAULT_IDLE_DAYS: u64 = 7;
/// Default age after which a target tree is report-only.
pub const DEFAULT_STALE_DAYS: u64 = 30;

/// Resolved configuration for one invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Roots to inspect. Relative paths are resolved against the config
    /// directory (or the current directory when there is no config file).
    pub roots: Vec<PathBuf>,
    /// Subtrees that must not be inspected or mutated.
    pub excludes: Vec<PathBuf>,
    /// Age in days after which unused build state is eligible for GC.
    pub idle_days: u64,
    /// Age in days after which a whole target is reported but never mutated.
    pub stale_days: u64,
    /// Minimum regular-file size considered for content deduplication.
    ///
    /// Always at least [`HARD_MIN_FILE_SIZE`].
    pub min_file_size: u64,
    /// Optional default audit log destination for `--apply`.
    pub audit: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            roots: vec![PathBuf::from(".")],
            excludes: Vec::new(),
            idle_days: DEFAULT_IDLE_DAYS,
            stale_days: DEFAULT_STALE_DAYS,
            min_file_size: HARD_MIN_FILE_SIZE,
            audit: None,
        }
    }
}

/// A configuration loading or validation failure.
#[derive(Debug)]
pub enum ConfigError {
    Io { path: PathBuf, source: io::Error },
    Parse { path: PathBuf, message: String },
    Invalid { path: PathBuf, message: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "cannot read config {}: {source}", path.display())
            }
            Self::Parse { path, message } => {
                write!(f, "invalid config {}: {message}", path.display())
            }
            Self::Invalid { path, message } => {
                write!(f, "invalid config {}: {message}", path.display())
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    roots: Option<Vec<PathBuf>>,
    excludes: Option<Vec<PathBuf>>,
    idle_days: Option<DayValue>,
    stale_days: Option<DayValue>,
    min_file_size: Option<SizeValue>,
    audit: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DayValue {
    Integer(i64),
    String(String),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SizeValue {
    Integer(i64),
    String(String),
}

impl Config {
    /// Load configuration, applying CLI roots when supplied.
    ///
    /// `cli_roots` are resolved against the current working directory.
    pub fn load(config_path: Option<&Path>, cli_roots: &[PathBuf]) -> Result<Self, ConfigError> {
        let cwd = std::env::current_dir().map_err(|source| ConfigError::Io {
            path: PathBuf::from("."),
            source,
        })?;
        let base_dir = config_path
            .and_then(Path::parent)
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| cwd.clone());

        let mut config = Self::default();
        if let Some(path) = config_path {
            let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let raw: RawConfig = toml::from_str(&text).map_err(|err| ConfigError::Parse {
                path: path.to_path_buf(),
                message: err.to_string(),
            })?;
            let config_display = path.to_path_buf();
            if let Some(roots) = raw.roots {
                config.roots = roots;
            }
            if let Some(excludes) = raw.excludes {
                config.excludes = excludes;
            }
            if let Some(value) = raw.idle_days {
                config.idle_days = parse_days(value).map_err(|message| ConfigError::Invalid {
                    path: config_display.clone(),
                    message: message.replace("VALUE", "idle_days"),
                })?;
            }
            if let Some(value) = raw.stale_days {
                config.stale_days = parse_days(value).map_err(|message| ConfigError::Invalid {
                    path: config_display.clone(),
                    message: message.replace("VALUE", "stale_days"),
                })?;
            }
            if let Some(value) = raw.min_file_size {
                let bytes = parse_size(value).map_err(|message| ConfigError::Invalid {
                    path: config_display.clone(),
                    message: message.replace("VALUE", "min_file_size"),
                })?;
                if bytes < HARD_MIN_FILE_SIZE {
                    config.min_file_size = HARD_MIN_FILE_SIZE;
                } else {
                    config.min_file_size = bytes;
                }
            }
            if let Some(audit) = raw.audit {
                config.audit = Some(resolve(&base_dir, &audit));
            }
        }

        if !cli_roots.is_empty() {
            config.roots = cli_roots
                .iter()
                .map(|p| resolve(&cwd, p))
                .collect::<Vec<_>>();
        } else {
            config.roots = config
                .roots
                .iter()
                .map(|p| resolve(&base_dir, p))
                .collect::<Vec<_>>();
        }
        config.excludes = config
            .excludes
            .iter()
            .map(|p| resolve(&base_dir, p))
            .collect::<Vec<_>>();
        if config.roots.is_empty() {
            config.roots.push(cwd);
        }
        config.min_file_size = config.min_file_size.max(HARD_MIN_FILE_SIZE);
        Ok(config)
    }
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn parse_days(value: DayValue) -> Result<u64, String> {
    match value {
        DayValue::Integer(value) => {
            if value < 0 {
                Err("VALUE must not be negative".to_owned())
            } else {
                Ok(value as u64)
            }
        }
        DayValue::String(value) => {
            let value = value.trim();
            if value.is_empty() {
                return Err("VALUE must not be empty".to_owned());
            }
            let digits = value
                .strip_suffix('d')
                .or_else(|| value.strip_suffix('D'))
                .unwrap_or(value);
            let parsed = digits.parse::<u64>().map_err(|_| {
                format!("VALUE must be days as an integer or \"Nd\", got {value:?}")
            })?;
            Ok(parsed)
        }
    }
}

fn parse_size(value: SizeValue) -> Result<u64, String> {
    match value {
        SizeValue::Integer(value) => {
            if value < 0 {
                Err("VALUE must not be negative".to_owned())
            } else {
                Ok(value as u64)
            }
        }
        SizeValue::String(value) => parse_size_string(&value),
    }
}

fn parse_size_string(value: &str) -> Result<u64, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("VALUE must not be empty".to_owned());
    }
    let split = trimmed
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '_'))
        .unwrap_or(trimmed.len());
    let (number, suffix) = trimmed.split_at(split);
    let number = number.replace('_', "");
    if number.is_empty() {
        return Err(format!("VALUE must start with a number, got {value:?}"));
    }
    let number = number
        .parse::<u64>()
        .map_err(|_| format!("VALUE has an invalid number in {value:?}"))?;
    let suffix = suffix.trim().to_ascii_lowercase();
    let multiplier = match suffix.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024_u64.saturating_mul(1024 * 1024 * 1024),
        _ => {
            return Err(format!(
                "VALUE has an unknown size suffix {suffix:?}; use B, KiB, MiB, GiB, or TiB"
            ));
        }
    };
    number
        .checked_mul(multiplier)
        .ok_or_else(|| "VALUE is too large".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn write_config(dir: &TempDir, text: &str) -> PathBuf {
        let path = dir.path().join("ferun.toml");
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
        path
    }

    #[test]
    fn defaults_are_documented_values() {
        let config = Config::load(None, &[]).unwrap();
        assert_eq!(config.idle_days, 7);
        assert_eq!(config.stale_days, 30);
        assert_eq!(config.min_file_size, 16 * 1024);
        assert_eq!(
            config.roots,
            vec![std::env::current_dir().unwrap().join(".")]
        );
    }

    #[test]
    fn zero_ages_are_preserved() {
        let dir = TempDir::new().unwrap();
        let path = write_config(&dir, "idle_days = 0\nstale_days = \"0d\"\n");
        let config = Config::load(Some(&path), &[]).unwrap();
        assert_eq!(config.idle_days, 0);
        assert_eq!(config.stale_days, 0);
    }

    #[test]
    fn parses_sizes_and_clamps_to_floor() {
        let dir = TempDir::new().unwrap();
        let path = write_config(&dir, "min_file_size = \"32KiB\"\n");
        let config = Config::load(Some(&path), &[]).unwrap();
        assert_eq!(config.min_file_size, 32 * 1024);

        let path = write_config(&dir, "min_file_size = 1\n");
        let config = Config::load(Some(&path), &[]).unwrap();
        assert_eq!(config.min_file_size, HARD_MIN_FILE_SIZE);
    }

    #[test]
    fn relative_paths_use_config_directory_and_cli_paths_use_cwd() {
        let dir = TempDir::new().unwrap();
        let path = write_config(
            &dir,
            "roots = [\"a\"]\nexcludes = [\"b\"]\naudit = \"audit.jsonl\"\n",
        );
        let config = Config::load(Some(&path), &[]).unwrap();
        assert_eq!(config.roots, vec![dir.path().join("a")]);
        assert_eq!(config.excludes, vec![dir.path().join("b")]);
        assert_eq!(config.audit, Some(dir.path().join("audit.jsonl")));

        let cli = vec![PathBuf::from("cli-root")];
        let config = Config::load(Some(&path), &cli).unwrap();
        assert_eq!(
            config.roots,
            vec![std::env::current_dir().unwrap().join("cli-root")]
        );
    }

    #[test]
    fn rejects_unknown_or_negative_values() {
        let dir = TempDir::new().unwrap();
        let path = write_config(&dir, "idle_days = -1\n");
        assert!(Config::load(Some(&path), &[]).is_err());
        let path = write_config(&dir, "surprise = true\n");
        assert!(Config::load(Some(&path), &[]).is_err());
    }

    #[test]
    fn parses_human_size_units() {
        assert_eq!(parse_size_string("16KiB").unwrap(), 16 * 1024);
        assert_eq!(parse_size_string("1 MiB").unwrap(), 1024 * 1024);
        assert_eq!(parse_size_string("2GB").unwrap(), 2 * 1024 * 1024 * 1024);
        assert!(parse_size_string("wat").is_err());
    }
}
