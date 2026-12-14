//! Direct push relay for a single inherited two-party socket. A reader thread
//! drains large simultaneous sends. Each peer has a dedicated protocol executor.
mod checkpoints;
mod control;
mod pipe;
mod reader;
mod relay;

pub use checkpoints::MemoryCheckpoints;
pub use control::SessionControl;
pub(crate) use pipe::Cancelled;
pub use pipe::Pipe;
