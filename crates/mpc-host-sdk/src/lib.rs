//! Native Unix host endpoints for independently held, fixed two-party key packages.
#![forbid(unsafe_code)]
#![cfg(unix)]
mod backend;
mod checkpoints;
mod diagnostics;
mod recovery;
mod store;
pub mod transport;
mod types;
mod wallet;
pub use backend::verify;
pub use diagnostics::{Diagnostics, LogLevel};
pub use mpc_crypto::backup::WrappingKey;
pub use mpc_engine::SignPhase;
pub use store::EndpointStorage;
pub use transport::SessionControl;
pub use types::{Descriptor, Error, Permit, Profile, Role, Signature, Stage, Ticket};
pub use wallet::Wallet;
/// 此 Rust SDK 的发布版本，独立于 ABI 和存储格式。
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");
