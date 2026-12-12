pub use mpc_types::Role;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub session: u128,
    pub role: Role,
}

/// Public metadata only. The caller must bind the identity to the whole message.
/// Sequence numbers are per sender and start at one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub sequence: u32,
    pub identity: [u8; 32],
}
