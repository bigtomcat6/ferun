//! Small shared helpers for reports and planning.

use crate::inventory::Category;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Convert a filesystem timestamp to Unix milliseconds when representable.
#[must_use]
pub fn system_time_to_unix_ms(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| duration.as_millis().try_into().ok())
}

/// Whole seconds since `then`, saturating at zero for future timestamps.
#[must_use]
pub fn age_secs(now: SystemTime, then: SystemTime) -> u64 {
    now.duration_since(then)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Whether `age` has reached `days` (zero days is always reached).
#[must_use]
pub fn older_than_days(now: SystemTime, then: SystemTime, days: u64) -> bool {
    age_secs(now, then) >= days.saturating_mul(24 * 60 * 60)
}

/// Stable public category names used in JSON reports.
#[must_use]
pub(crate) fn category_name(category: Category) -> &'static str {
    match category {
        Category::Incremental => "incremental",
        Category::Deps => "deps",
        Category::DepsObject => "deps-object",
        Category::BuildScript => "build-script",
        Category::BuildScriptObject => "build-script-object",
        Category::Object => "object",
        Category::TopLevel => "top-level",
        Category::Other => "other",
    }
}

/// Stable layout name for reports.
#[must_use]
pub(crate) fn layout_name(layout: crate::inventory::LayoutKind) -> &'static str {
    match layout {
        crate::inventory::LayoutKind::Legacy => "legacy",
        crate::inventory::LayoutKind::Modern => "modern",
        crate::inventory::LayoutKind::Mixed => "mixed",
        crate::inventory::LayoutKind::Empty => "empty",
        crate::inventory::LayoutKind::Unknown => "unknown",
    }
}

/// Whether a path is volatile Cargo cache metadata or Ferun-owned staging
/// rather than build content.
///
/// These files are still useful evidence to the inventory, but counting them as
/// storage artifacts (especially zero-length locks, cache tags, or an
/// interrupted native-clone staging pair) would make path-oriented fixtures and
/// dedupe counters misleading.
#[must_use]
pub fn is_volatile_path(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    if let Some(name) = name
        && (name.contains(".ferun-clone-v1.") || name.starts_with(".ferun-clone-v1"))
    {
        return true;
    }
    if matches!(
        name,
        Some(".cargo-lock")
            | Some(".cargo-build-lock")
            | Some(".cargo-artifact-lock")
            | Some("CACHEDIR.TAG")
            | Some(".DS_Store")
    ) {
        return true;
    }
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("lock"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn ages_and_thresholds_are_zero_friendly() {
        let now = SystemTime::now();
        let old = now - Duration::from_secs(8 * 24 * 60 * 60);
        assert!(older_than_days(now, old, 7));
        assert!(older_than_days(now, old, 0));
        assert!(!older_than_days(now, old, 9));
    }

    #[test]
    fn category_names_are_stable() {
        assert_eq!(category_name(Category::DepsObject), "deps-object");
        assert_eq!(category_name(Category::Incremental), "incremental");
    }
}
