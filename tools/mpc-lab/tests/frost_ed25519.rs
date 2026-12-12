#![cfg(unix)]

use ed25519_dalek::{Signature, VerifyingKey};
use std::process::Command;

/// 从公开实验报告提取带标签的定长十六进制字段。
///
/// # 入参
///
/// - `report`（`&str`） 子进程输出的公开实验报告。
/// - `prefix`（`&str`） 标识报告字段的行前缀。
///
/// # 返回值
///
/// `[u8; N]`。从指定报告字段解码的定长字节数组。
fn bytes<const N: usize>(report: &str, prefix: &str) -> [u8; N] {
    let hex = report
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .unwrap();
    assert_eq!(hex.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
}

/// 独立验证双进程生成的 Ed25519 签名绑定原始实验消息。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn both_processes_complete_and_signature_binds_the_fixture() {
    let output = Command::new(env!("CARGO_BIN_EXE_frost-ed25519-lab"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.lines().any(|line| line.starts_with("role=A ")));
    assert!(report.lines().any(|line| line.starts_with("role=B ")));
    let key = VerifyingKey::from_bytes(&bytes(&report, "public_key=")).unwrap();
    let signature = Signature::from_bytes(&bytes(&report, "signature="));
    key.verify_strict(
        b"CNDT MPC LAB: FROST Ed25519 two-party self-test v1",
        &signature,
    )
    .unwrap();
    assert!(key.verify_strict(b"modified message", &signature).is_err());
}
