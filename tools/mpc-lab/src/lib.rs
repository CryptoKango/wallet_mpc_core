//! Host facilities shared by the independent two-party experiments.
#![forbid(unsafe_code)]

pub mod btc;

#[cfg(unix)]
pub mod host;
