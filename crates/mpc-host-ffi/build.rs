/// 为 macOS 动态库设置相对于调用方 rpath 的安装名。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值。
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-arg-cdylib=-Wl,-install_name,@rpath/libcndt_mpc_host.dylib");
    }
}
