//! Process-local discovery API. Suite numbers belong to this C ABI.

mod diagnostics;
mod discovery;
pub use diagnostics::{cndt_mpc_log_read, cndt_mpc_log_set_level};

pub use discovery::{
    CNDT_MPC_SUITE_DKLS23_SECP256K1, CNDT_MPC_SUITE_FROST_ED25519, CNDT_MPC_SUITE_FROST_TAPROOT,
    cndt_mpc_abi_version, cndt_mpc_supports_dkg,
};
