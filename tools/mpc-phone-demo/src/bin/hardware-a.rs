//! One-shot hardware A process. The launcher owns and cleans its private directory.
#[cfg(unix)]
use mpc_phone_demo::usb;
#[cfg(unix)]
use rand_core::{OsRng, RngCore};
#[cfg(unix)]
use std::{
    io::{self, Write},
    path::Path,
};

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let [_, mode, root] = args.as_slice() else {
        return Err("usage: hardware-a android|ios PRIVATE_DIRECTORY".into());
    };
    if mode != "android" && mode != "ios" {
        return Err("未知平台".into());
    }
    let mut entropy = [0; 4];
    OsRng
        .try_fill_bytes(&mut entropy)
        .map_err(|_| "系统熵不可用")?;
    let code = u32::from_ne_bytes(entropy) % 100_000_000;
    println!("电脑硬件 A · USB 临时测试\n配对码 {code:08}");
    if mode == "ios" {
        println!("启动 iproxy，在 iPhone 上输入配对码并点击开始后，在这里按回车。");
        io::stdin().read_line(&mut String::new())?;
    } else {
        println!("等待手机 B 通过 USB 接入，端口 {}。", usb::PORT)
    }
    io::stdout().flush()?;
    let s = usb::connection(mode == "android")?;
    usb::hardware_with(&s, Path::new(root), code, |result| {
        println!("A 已激活，请与手机 B 按链逐项核对（BTC 使用 regtest）。");
        let rows = result
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(std::slice::from_ref(result));
        for row in rows {
            let p = usb::profile(row["profile"].as_u64().ok_or("missing profile")? as u8)?;
            println!(
                "{} A 地址 {}\n组公钥 {}",
                mpc_phone_demo::chain_name(p),
                row["address"].as_str().ok_or("missing address")?,
                row["publicKey"].as_str().ok_or("missing public key")?
            );
        }
        Ok(())
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    eprintln!("The USB hardware simulator requires a Unix host.");
    std::process::exit(1);
}
