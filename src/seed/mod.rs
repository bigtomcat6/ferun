//! Same-volume seed staging and the production whole-target seed backend.
//!
//! This module is compiled by default on macOS. The reviewed `staging` transaction
//! and `native_unix` backend remain the only publication path. `whole_target`
//! plans the whole-target clone and local prune set; `entry` owns the seed
//! command.

pub mod entry;
pub mod member_trial;
pub mod native_unix;
pub(crate) mod rustup_proxy;
pub mod staging;
pub mod whole_target;
