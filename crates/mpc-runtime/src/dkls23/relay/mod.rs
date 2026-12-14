//! Session envelope for a private, authenticated, direct peer connection in the lab.
//! DKLs23 still performs its own protocol message authentication and round checks.
mod envelope;
#[cfg(test)]
mod tests;

pub use envelope::SessionRelay;
