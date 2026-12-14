//! Hardware A terminal output. Only allow-listed names, epochs and timing are displayed.
use mpc_host_sdk::Profile;
use serde_json::Value;
use std::time::Duration;

/// `profile: Profile` 为当前签名配置。返回 `&'static str`，与手机端链名称一致。
pub fn chain_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Evm => "EVM",
        Profile::Tron => "TRON",
        Profile::BtcEcdsa => "BTC SegWit",
        Profile::BtcTaproot => "BTC Taproot",
        Profile::Sol => "Solana",
        Profile::Sui => "Sui",
    }
}

/// `op: u8` 为 USB 操作码。返回 `&'static str`，未支持的操作统一显示为未知操作。
pub(crate) fn operation_name(op: u8) -> &'static str {
    match op {
        1 => "查询状态",
        2 => "校验本地分片",
        3 => "联合校验分片",
        4 => "备份并读回",
        5 => "校验备份",
        6 => "签名测试消息",
        7 => "验证上次签名",
        8 => "签名对账",
        9 => "R1 恢复硬件 A",
        10 => "R1 恢复手机 B",
        11 => "读取 SDK 日志",
        _ => "未知操作",
    }
}

pub(crate) enum Outcome<'a> {
    Success(&'a Value),
    Failed,
    ReplyFailed(&'a Value),
}

/// `profile: Option<Profile>` 为签名配置，非法编号传 None。
/// `operation: &'static str` 为固定操作名，`elapsed: Duration` 为 A 端实测耗时。
/// `outcome: Outcome` 区分执行失败与回执写入失败。
/// 返回 `String` 单行摘要，仅从回执读取整数代次，失败时不推断当前代次。
pub(crate) fn line(
    profile: Option<Profile>,
    operation: &'static str,
    elapsed: Duration,
    outcome: Outcome<'_>,
) -> String {
    let chain = profile.map_or("未知链", chain_name);
    let (status, row) = match outcome {
        Outcome::Success(row) => ("成功", Some(row)),
        Outcome::Failed => ("失败", None),
        Outcome::ReplyFailed(row) => ("执行成功，回执发送失败", Some(row)),
    };
    let mut line = format!(
        "[硬件 A] {chain} | {operation} | 结果 {status} | 耗时 {:.3} ms",
        elapsed.as_secs_f64() * 1000.0
    );
    if let Some(row) = row
        && let Some(epoch) = row["epoch"].as_u64()
    {
        use std::fmt::Write;
        if let Some(previous) = row["previousEpoch"].as_u64() {
            let _ = write!(line, " | epoch {previous} → {epoch}");
        } else {
            let _ = write!(line, " | epoch {epoch}");
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recovery_only_logs_public_epochs() {
        let row =
            json!({"previousEpoch": 2, "epoch": 3, "payload": "private", "logs": ["private"]});
        assert_eq!(
            line(
                Some(Profile::BtcTaproot),
                operation_name(10),
                Duration::from_micros(12345),
                Outcome::Success(&row)
            ),
            "[硬件 A] BTC Taproot | R1 恢复手机 B | 结果 成功 | 耗时 12.345 ms | epoch 2 → 3"
        );
    }

    #[test]
    fn failed_operations_do_not_claim_success_or_invent_an_epoch() {
        assert_eq!(
            line(None, operation_name(255), Duration::ZERO, Outcome::Failed),
            "[硬件 A] 未知链 | 未知操作 | 结果 失败 | 耗时 0.000 ms"
        );
        let row = json!({"epoch": 1, "signature": "private"});
        assert_eq!(
            line(
                Some(Profile::BtcEcdsa),
                operation_name(6),
                Duration::from_micros(80),
                Outcome::ReplyFailed(&row)
            ),
            "[硬件 A] BTC SegWit | 签名测试消息 | 结果 执行成功，回执发送失败 | 耗时 0.080 ms | epoch 1"
        );
    }
}
