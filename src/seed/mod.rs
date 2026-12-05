//! Same-volume seed staging and the explicit hosted trial surface.
//!
//! This module is compiled only with the opt-in `hosted-trial` feature on
//! macOS/Linux. The reviewed `staging` transaction and `native_unix` backend
//! remain unwired from the default CLI. The sibling `proof` and `donor`
//! slices stay standalone until a proof collector and donor selector are
//! integrated. `whole_target` plans the whole-target clone and local prune set;
//! `trial` is the only caller that publishes it.

pub mod member_trial;
pub mod native_unix;
pub mod staging;
// The bounded member worker owns `member_trial`; `trial::run_seed` contains
// the exact call insertion point and the verified inputs it can pass.
pub mod trial;
pub mod whole_target;
