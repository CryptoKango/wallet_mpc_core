use super::LabResult;
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, RngCore, SeedableRng};
use zeroize::Zeroizing;

/// 使用系统随机性初始化单次实验的 ChaCha20 随机数生成器。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `LabResult<ChaCha20Rng>`。成功返回以系统熵初始化的 ChaCha20 生成器；无法取熵时返回错误。
pub fn rng() -> LabResult<ChaCha20Rng> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|_| "OS entropy unavailable")?;
    Ok(ChaCha20Rng::from_seed(*seed))
}

/// 将公开实验结果编码为小写十六进制。
///
/// # 入参
///
/// - `bytes`（`&[u8]`） 需要编码为十六进制的公开字节。
///
/// # 返回值
///
/// `String`。小写十六进制字符串。
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
