use mpc_types::Suite;

pub const CNDT_MPC_SUITE_DKLS23_SECP256K1: u32 = 1;
pub const CNDT_MPC_SUITE_FROST_ED25519: u32 = 2;
pub const CNDT_MPC_SUITE_FROST_TAPROOT: u32 = 3;

/// Returns the interface revision for these SDK discovery functions.
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `u32`。当前接口修订号 1。
// SAFETY: this library owns the cndt_mpc_ symbol namespace.
#[unsafe(no_mangle)]
pub extern "C" fn cndt_mpc_abi_version() -> u32 {
    1
}

/// Returns 1 if the build supports wallet creation with this suite, otherwise 0.
/// Capability discovery does not grant authorization to create a wallet.
///
/// # 入参
///
/// - `suite_id`（`u32`） 产品能力查询 ABI 的套件编号。
///
/// # 返回值
///
/// `u32`。支持该套件的钱包创建时为 1，否则为 0；未知编号返回 0。
// SAFETY: exported with a unique name and a scalar-only C signature.
#[unsafe(no_mangle)]
pub extern "C" fn cndt_mpc_supports_dkg(suite_id: u32) -> u32 {
    let suite = match suite_id {
        CNDT_MPC_SUITE_DKLS23_SECP256K1 => Some(Suite::Dkls23Secp256k1),
        CNDT_MPC_SUITE_FROST_ED25519 => Some(Suite::FrostEd25519),
        CNDT_MPC_SUITE_FROST_TAPROOT => Some(Suite::FrostTaproot),
        _ => None,
    };
    let supported = suite.is_some_and(|s| mpc_runtime::DKG_SUITES.contains(&s));
    crate::diagnostics::record_discovery(supported);
    u32::from(supported)
}
