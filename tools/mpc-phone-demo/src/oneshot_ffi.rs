//! One-shot ABI retained for existing callers.
use crate::{session, usb};
use serde_json::json;
use std::{ffi::CStr, os::raw::c_char, os::unix::ffi::OsStrExt, path::Path};

/// Run both demo endpoints locally. id selects all six groups (0) or one
/// profile: EVM (1), TRON (2), BTC SegWit (3), BTC Taproot (4), SOL (5), SUI (6).
/// root is the caller's private temporary directory. cap must be at least
/// 4096 bytes for all groups or 2048 for a single group.
/// Returns the number of UTF-8 JSON bytes in out, without a NUL terminator.
/// Operation failures are JSON objects with an error field. A return of -1
/// indicates invalid buffers or insufficient capacity.
/// # Safety
/// root must be a valid terminated native path, out must own cap writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_demo_create(
    id: u8,
    root: *const c_char,
    out: *mut u8,
    cap: u32,
) -> i32 {
    if id == 0 && cap < 4096 {
        return -1;
    }
    unsafe {
        report(root, out, cap, |path| {
            usb::run_groups(id, path, |p, dir| {
                session::create(dir, p).map_err(str::to_owned)
            })
        })
    }
}

/// Run phone B over a paired USB tunnel. code is the numeric value of the
/// computer's eight-digit pairing code. id, root, out, cap and the return
/// value follow cndt_demo_create. This synchronous call can block on the peer.
/// # Safety
/// The caller must meet the same buffer requirements as cndt_demo_create.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_usb_phone(
    id: u8,
    code: u32,
    root: *const c_char,
    out: *mut u8,
    cap: u32,
) -> i32 {
    if id == 0 && cap < 4096 {
        return -1;
    }
    unsafe {
        report(root, out, cap, |path| {
            let stream = usb::connection(cfg!(target_os = "ios"))
                .map_err(|e| format!("USB 连接失败（检查转发及电脑 A）: {e}"))?;
            usb::phone_request(&stream, path, id, code)
        })
    }
}

unsafe fn report(
    root: *const c_char,
    out: *mut u8,
    cap: u32,
    op: impl FnOnce(&Path) -> Result<serde_json::Value, String> + std::panic::UnwindSafe,
) -> i32 {
    if root.is_null() || out.is_null() || cap < 2048 {
        return -1;
    }
    let result = std::panic::catch_unwind(|| {
        // SAFETY: Flutter keeps the path buffer alive until this function returns.
        let bytes = unsafe { CStr::from_ptr(root) }.to_bytes();
        op(Path::new(std::ffi::OsStr::from_bytes(bytes)))
    })
    .unwrap_or_else(|_| Err("原生示例执行失败".into()))
    .unwrap_or_else(|e| json!({"error":e}))
    .to_string();
    if result.len() > cap as usize {
        return -1;
    }
    // SAFETY: the result length was checked and out belongs exclusively to the caller.
    unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, result.len()) };
    result.len() as i32
}
