//! Semantic accessors for CLI reports and audit files.
//!
//! The v0.1 JSON schema is provisional. These helpers search for well-known
//! keys recursively and fall back to path-shaped strings, so a schema rename
//! produces a readable failure instead of a brittle compile-time dependency.

use std::fs;
use std::path::{Path, PathBuf};

use super::fsutil;
use super::json::{self, Json};

pub fn all_strings(value: &Json) -> Vec<String> {
    value.strings().into_iter().map(str::to_owned).collect()
}

pub fn path_like_strings(value: &Json) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for text in all_strings(value) {
        if looks_like_path(&text) {
            paths.push(PathBuf::from(text));
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

pub fn looks_like_path(value: &str) -> bool {
    value.contains("/target/")
        || value.contains("\\target\\")
        || value.ends_with("Cargo.toml")
        || value.ends_with(".rlib")
        || value.ends_with(".rmeta")
        || value.ends_with(".rcgu.o")
        || value.ends_with(".d")
        || value.ends_with(".txt")
        || value.ends_with(".rs")
}

/// Detects an explicit limitation instead of silently treating it as success.
pub fn limitation(value: &Json) -> Option<String> {
    const NEEDLES: &[&str] = &[
        "unsupported",
        "not supported",
        "unsupported filesystem",
        "cow unavailable",
        "reflink unavailable",
        "clonefile unavailable",
        "unavailable",
        "no-cow",
        "copy-on-write",
        "clone backend",
        "native clone",
        "apfs",
        "reflink",
        "clonefile",
    ];
    for text in all_strings(value) {
        let lowered = text.to_ascii_lowercase();
        if NEEDLES.iter().any(|needle| lowered.contains(needle)) {
            return Some(text);
        }
    }
    for key in value.all_keys() {
        let lowered = key.to_ascii_lowercase();
        if NEEDLES.iter().any(|needle| lowered.contains(needle)) {
            return Some(key.to_owned());
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct Audit {
    pub raw: String,
    pub entries: Vec<Json>,
}

impl Audit {
    pub fn read(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|error| format!("read audit file {}: {error}", path.display()))?;
        if raw.trim().is_empty() {
            return Err(format!("audit file {} is empty", path.display()));
        }
        let entries = parse_entries(&raw);
        Ok(Self { raw, entries })
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for entry in &self.entries {
            paths.extend(path_like_strings(entry));
        }
        if paths.is_empty() {
            // A line-oriented audit may not be JSON at all. Extract quoted or
            // whitespace-delimited path-shaped tokens so path assertions still
            // exercise the real audit content.
            for token in self.raw.split(|character: char| {
                character.is_whitespace() || character == '"' || character == '\''
            }) {
                if looks_like_path(token) {
                    paths.push(PathBuf::from(token.trim_end_matches(',')));
                }
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }

    pub fn mentions(&self, path: &Path) -> bool {
        self.paths()
            .iter()
            .any(|candidate| fsutil::same_path(candidate, path))
    }

    /// True when the audit names `path` or any ancestor directory it removed.
    /// Whole-unit and incremental evictions are recorded as the directory
    /// path, so individual files removed with that unit are attributed through
    /// the ancestor entry.
    pub fn mentions_or_ancestor(&self, path: &Path) -> bool {
        if self.mentions(path) {
            return true;
        }
        let paths = self.paths();
        for ancestor in path.ancestors().skip(1) {
            if paths
                .iter()
                .any(|candidate| fsutil::same_path(candidate, ancestor))
            {
                return true;
            }
        }
        false
    }

    pub fn actions(&self) -> Vec<String> {
        let mut actions = Vec::new();
        for entry in &self.entries {
            for key in ["action", "kind", "event", "operation", "status"] {
                if let Some(value) = entry.find_any(&[key]).and_then(Json::as_str) {
                    actions.push(value.to_owned());
                }
            }
        }
        actions
    }

    pub fn has_action(&self, needle: &str) -> bool {
        let needle = needle.to_ascii_lowercase();
        self.actions()
            .iter()
            .any(|action| action.to_ascii_lowercase().contains(&needle))
            || self.raw.to_ascii_lowercase().contains(&needle)
    }

    /// Logical bytes from a successful `dedupe-clone` record for `path`.
    ///
    /// A successful record is positive backend evidence that an actual clone
    /// happened. It is deliberately not inferred from unchanged destination
    /// bytes, which a no-op also satisfies.
    pub fn successful_clone_bytes(&self, path: &Path) -> Option<u64> {
        self.entries.iter().find_map(|entry| {
            let status = entry.get("status").and_then(Json::as_str)?;
            let action = entry.get("action").and_then(Json::as_str)?;
            let entry_path = entry.get("path").and_then(Json::as_str)?;
            if status != "ok" || (!action.contains("dedupe") && !action.contains("clone")) {
                return None;
            }
            if !fsutil::same_path(Path::new(entry_path), path) {
                return None;
            }
            entry.get("bytes").and_then(Json::as_u64)
        })
    }

    /// Source recorded for a successful dedupe-clone of `path`, if any.
    pub fn successful_clone_source(&self, path: &Path) -> Option<PathBuf> {
        self.entries.iter().find_map(|entry| {
            let status = entry.get("status").and_then(Json::as_str)?;
            let action = entry.get("action").and_then(Json::as_str)?;
            let entry_path = entry.get("path").and_then(Json::as_str)?;
            if status != "ok" || (!action.contains("dedupe") && !action.contains("clone")) {
                return None;
            }
            if !fsutil::same_path(Path::new(entry_path), path) {
                return None;
            }
            entry
                .get("source")
                .and_then(Json::as_str)
                .map(PathBuf::from)
        })
    }
}

fn parse_entries(raw: &str) -> Vec<Json> {
    if let Ok(value) = json::parse(raw.trim()) {
        return match value {
            Json::Array(values) => values,
            Json::Object(map) => {
                for key in ["entries", "events", "items", "changes", "evictions"] {
                    if let Some(Json::Array(values)) = map.get(key) {
                        return values.clone();
                    }
                }
                vec![Json::Object(map)]
            }
            other => vec![other],
        };
    }
    let mut entries = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(value) = json::parse(line) {
            entries.push(value);
        }
    }
    entries
}
