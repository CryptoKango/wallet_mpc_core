//! Signed local state and exclusive storage for one endpoint.
mod filesystem;
mod record;
mod storage;
#[cfg(test)]
mod tests;

pub(crate) use record::{Request, Rotation, State};
pub use storage::EndpointStorage;
pub(crate) use storage::Store;
