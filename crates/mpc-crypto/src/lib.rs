//! Native adapters for threshold cryptography.
#![forbid(unsafe_code)]

pub mod ed25519;
mod frost;
pub mod taproot;

#[cfg(feature = "dkls23")]
pub mod dkls23;

pub mod backup;
