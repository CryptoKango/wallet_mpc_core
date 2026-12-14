//! In-process host experiment. One runtime per role and fresh candidate group.
mod relay;
mod session;

pub use relay::SessionRelay;
pub use session::{Runtime, RuntimeError};
