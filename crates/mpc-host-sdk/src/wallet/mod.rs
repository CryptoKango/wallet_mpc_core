//! Lifecycle operations on one native 2-of-2 endpoint.
mod backup;
mod channel;
mod commit;
mod create;
mod endpoint;
mod recovery;
mod sign;
mod validate;

pub use endpoint::Wallet;
