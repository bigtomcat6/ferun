//! A real procedural macro with no external dependencies.
//!
//! Ferun must not treat proc-macro dylibs as ordinary source or delete them
//! while they are still referenced by a build unit. The expansion is
//! intentionally trivial so the test fixture stays offline and fast.

use proc_macro::TokenStream;

/// Expands to `41u64 + 1`; the binary uses it as part of its runtime assertion.
#[proc_macro]
pub fn answer(_input: TokenStream) -> TokenStream {
    "41u64 + 1".parse().expect("static token stream is valid")
}
