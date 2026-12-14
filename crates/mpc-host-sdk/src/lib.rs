//! Native Unix host endpoints for independently held, fixed two-party key packages.
#![forbid(unsafe_code)]
#![cfg(unix)]
mod backend;
mod diagnostics;
mod store;
pub mod transport;
mod types;
mod version;
mod wallet;
pub use backend::verify;
pub use diagnostics::{Diagnostics, LogLevel};
pub use mpc_crypto::backup::WrappingKey;
pub use mpc_engine::SignPhase;
pub use store::EndpointStorage;
pub use transport::SessionControl;
pub use types::{Descriptor, Error, Permit, Profile, Role, Signature, Stage, Ticket};
pub use version::SDK_VERSION;
pub use wallet::Wallet;
