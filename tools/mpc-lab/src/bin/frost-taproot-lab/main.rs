//! One fresh two-party session per invocation, with a private inherited socket.
#![forbid(unsafe_code)]

#[cfg(unix)]
mod participant;
/// 启动两个 FROST taproot 参与方并输出实验的公开结果。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `mpc_lab::host::LabResult<()>`。实验正常结束返回 Ok(())；执行或进程通信失败时返回错误。
#[cfg(unix)]
fn run() -> mpc_lab::host::LabResult<()> {
    use mpc_lab::host::{hex, run_pair};
    run_pair(participant::run, |report, slot| {
        report.print_metrics(if slot == 1 { "A" } else { "B" });
        if slot == 1 {
            println!("internal_key={}", report.internal);
            println!("output_key={}", report.output);
            println!(
                "transaction={}",
                bitcoin::consensus::encode::serialize_hex(&report.tx)
            );
            println!("signature={}", hex(&report.signature));
        }
    })
}

/// 将双进程实验结果转换为命令行退出码。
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
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("experiment failed: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// 在缺少 Unix 套接字支持的平台报告实验不可用。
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
    eprintln!("frost-taproot-lab requires Unix socketpair support");
    std::process::ExitCode::FAILURE
}
