//! Preflight-only stand-in for the pinned Leptos library.

pub use leptos_core::{core_marker, write_count};

pub fn marker(input: u32) -> u32 {
    core_marker(input) + 7
}

#[cfg(test)]
mod tests {
    #[test]
    fn marker_adds_seven() {
        assert_eq!(super::marker(3), 10);
    }
}
