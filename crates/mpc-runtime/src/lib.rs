//! Capabilities of the product runtime linked into this build.
#![forbid(unsafe_code)]

mod capabilities;

pub use capabilities::DKG_SUITES;

#[cfg(feature = "dkls23-lab")]
pub mod dkls23;

pub mod diagnostics;
