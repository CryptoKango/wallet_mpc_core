//! Fresh DKLs23 shares and authenticated protocol messages on a private host socket.
#![forbid(unsafe_code)]
#[cfg(unix)]
mod participant;
#[cfg(unix)]
mod relay;
#[cfg(unix)]
mod spend;

/// 启动两个 DKLs23 参与方，汇总耗时和公开交易结果。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `std::process::ExitCode`。成功退出码表示实验完成；执行失败或平台不支持时为失败退出码。
#[cfg(unix)]
fn main() -> std::process::ExitCode {
    use mpc_lab::host::{hex, run_pair};
    let result = run_pair(participant::run, |report, slot| {
        let role = if slot == 1 { "A" } else { "B" };
        println!(
            "role={role} dkg_us={} sign_us={} second_sign_us={} sent_bytes={} max_payload_bytes={}",
            report.dkg.as_micros(),
            report.first.elapsed.as_micros(),
            report.second.elapsed.as_micros(),
            report.sent,
            report.largest
        );
        if slot == 1 {
            println!("public_key={}", hex(&report.public));
            println!("recovery_id={}", report.first.signature.1);
            println!(
                "transaction={}",
                bitcoin::consensus::encode::serialize_hex(&report.first.tx)
            );
            println!(
                "second_transaction={}",
                bitcoin::consensus::encode::serialize_hex(&report.second.tx)
            );
            println!("second_recovery_id={}", report.second.signature.1);
        }
    });
    if let Err(err) = result {
        eprintln!("DKLs23 experiment failed: {err}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

/// 在缺少 Unix 套接字支持的平台返回实验不可用。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `std::process::ExitCode`。成功退出码表示实验完成；执行失败或平台不支持时为失败退出码。
#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("dkls23-lab requires Unix socketpair support");
    std::process::ExitCode::FAILURE
}

#[cfg(all(test, unix))]
mod checkpoint_test;
