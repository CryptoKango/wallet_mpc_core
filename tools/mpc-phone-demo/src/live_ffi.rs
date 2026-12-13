//! Stateful example ABI. A failed wire operation invalidates the temporary session.
use crate::live::{self, Live};
use serde_json::{Value, json};
use std::{
    ffi::{CStr, c_char},
    os::unix::ffi::OsStrExt,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

static SESSION: Mutex<Option<(u64, Live)>> = Mutex::new(None);
static NEXT: AtomicU64 = AtomicU64::new(1);
const CAP: u32 = 8192;

/// Read only B's full native package in a newly created temporary demo group.
/// handle identifies the live session, profile is 1..6, epoch is the expected active generation.
/// For out=NULL and cap=0 return required byte length. Otherwise copy all bytes into out.
/// Returns -1 for invalid inputs, stale sessions/epochs or insufficient capacity, -2 if disabled.
/// No bytes are written on error. Caller must wipe its output buffer after viewing.
/// # Safety
/// A non-null out must be exclusively writable for cap bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_demo_phone_package(
    handle: u64,
    profile: u8,
    epoch: u64,
    out: *mut u8,
    cap: u32,
) -> i32 {
    #[cfg(not(feature = "demo-share-view"))]
    {
        let _ = (handle, profile, epoch, out, cap);
        -2
    }
    #[cfg(feature = "demo-share-view")]
    {
        std::panic::catch_unwind(|| {
            let session = SESSION.try_lock().ok()?;
            let (_, live) = session.as_ref().filter(|(id, _)| *id == handle)?;
            let bytes = live.phone_package(profile, epoch).ok()?;
            let len = i32::try_from(bytes.len()).ok()?;
            if out.is_null() {
                return (cap == 0).then_some(len);
            }
            if (cap as usize) < bytes.len() {
                return None;
            }
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
            Some(len)
        })
        .ok()
        .flatten()
        .unwrap_or(-1)
    }
}

/// Fill caller-owned out with f's UTF-8 JSON. Returns the byte count without NUL,
/// or -1 for invalid capacity. Successful replies are bounded before crossing the ABI.
/// # Safety
/// out must be exclusively writable for cap bytes.
unsafe fn output(
    out: *mut u8,
    cap: u32,
    f: impl FnOnce() -> Value + std::panic::UnwindSafe,
) -> i32 {
    if out.is_null() || cap < CAP {
        return -1;
    }
    let result = std::panic::catch_unwind(f)
        .unwrap_or_else(|_| {
            if let Err(std::sync::TryLockError::Poisoned(poison)) = SESSION.try_lock() {
                let mut guard = poison.into_inner();
                guard.take();
                SESSION.clear_poison();
            }
            live::error("原生会话异常".into(), true)
        })
        .to_string();
    if result.len() > cap as usize {
        return -1;
    }
    unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, result.len()) }
    result.len() as i32
}

/// Open all six temporary groups. mode 0 simulates both endpoints, mode 1 uses USB.
/// code is the numeric eight-digit pairing code (use 0 in local mode).
/// root is the private parent directory; out receives UTF-8 JSON without a NUL.
/// Returns the number of bytes containing handle and rows or error; -1 on buffer misuse.
/// # Safety
/// root must be NUL-terminated. out must own at least cap bytes (minimum 8192).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_demo_open(
    mode: u8,
    code: u32,
    root: *const c_char,
    out: *mut u8,
    cap: u32,
) -> i32 {
    if root.is_null() {
        return -1;
    }
    unsafe {
        output(out, cap, || {
            let Ok(mut session) = SESSION.try_lock() else {
                return live::error("会话忙".into(), false);
            };
            if mode > 1 || code > 99_999_999 || session.is_some() {
                return live::error("无效参数或已有活动会话".into(), false);
            }
            let path = Path::new(std::ffi::OsStr::from_bytes(CStr::from_ptr(root).to_bytes()));
            match Live::open(path, mode == 1, code) {
                Ok((live, rows)) => {
                    let id = NEXT.fetch_add(1, Ordering::Relaxed);
                    *session = Some((id, live));
                    json!({"handle":id,"rows":rows})
                }
                Err(e) => live::error(e, true),
            }
        })
    }
}

/// Use the handle returned by open. Select one active profile (1..6). op: 1 status, 2 local share, 3 pair, 4 backup,
/// 5 validate backup, 6 sign test vector, 7 verify, 8 reconcile, 9 replace A,
/// 10 replace B, 11 SDK diagnostics. Returns the byte count of public JSON in out,
/// or -1 on buffer misuse. closed=true invalidates the handle.
/// # Safety
/// out is exclusively writable for cap bytes (minimum 8192).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_demo_operation(
    handle: u64,
    profile: u8,
    op: u8,
    out: *mut u8,
    cap: u32,
) -> i32 {
    unsafe {
        output(out, cap, || {
            let Ok(mut session) = SESSION.try_lock() else {
                return live::error("会话忙".into(), false);
            };
            let Some((_, live)) = session.as_mut().filter(|(id, _)| *id == handle) else {
                return live::error("会话已关闭".into(), true);
            };
            if let Err(e) = live.check(profile, op) {
                return live::error(e, false);
            }
            match live.command(profile, op) {
                Ok(value) => value,
                Err(e) => {
                    session.take();
                    live::error(e, true)
                }
            }
        })
    }
}

/// Close handle from open and release its groups and private files. Returns
/// 0 on success, -1 for an unknown handle, -2 if a command is still running.
#[unsafe(no_mangle)]
pub extern "C" fn cndt_demo_close(handle: u64) -> i32 {
    let Ok(mut session) = SESSION.try_lock() else {
        return -2;
    };
    if session.as_ref().is_none_or(|(id, _)| *id != handle) {
        return -1;
    }
    session.take();
    0
}
