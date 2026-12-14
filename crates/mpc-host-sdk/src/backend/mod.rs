//! Dispatch a single key package to the selected signature suite.
mod backup;
mod dkg;
mod key;
mod refresh;
mod sign;
mod verify;

pub(crate) use key::{Key, Party};
pub use verify::verify;
