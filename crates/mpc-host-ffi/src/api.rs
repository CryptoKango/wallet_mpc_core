use crate::{
    command::{Reader, execute, profile},
    handles,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use mpc_host_sdk::{Error, Role, Signature, Wallet, WrappingKey};
use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
};

pub const CNDT_HOST_OK: i32 = 0;
pub const CNDT_HOST_INVALID: i32 = 1;
pub const CNDT_HOST_BUSY: i32 = 2;
pub const CNDT_HOST_STATE: i32 = 3;
pub const CNDT_HOST_UNAUTHORIZED: i32 = 4;
pub const CNDT_HOST_BACKUP_ERROR: i32 = 5;
pub const CNDT_HOST_CONFLICT: i32 = 6;
pub const CNDT_HOST_PROTOCOL: i32 = 7;
pub const CNDT_HOST_IO: i32 = 8;
pub const CNDT_HOST_BUFFER: i32 = 9;
pub const CNDT_HOST_PANIC: i32 = 10;
pub const CNDT_HOST_ENTROPY: i32 = 11;
pub const CNDT_HOST_DEVICE_KEY: i32 = 12;
pub const CNDT_HOST_STORAGE: i32 = 13;
pub const CNDT_HOST_PENDING: i32 = 14;
pub const CNDT_HOST_TIMEOUT: i32 = 15;
pub const CNDT_HOST_CANCELLED: i32 = 16;
pub(crate) use CNDT_HOST_BUSY as BUSY;
pub(crate) use CNDT_HOST_INVALID as INVALID;
pub(crate) use CNDT_HOST_STATE as STATE;

/// 将 Rust 错误映射为稳定的 C 状态码，保留 IO 错误文本在进程内。
///
/// # 入参
///
/// - `e`（`Error`） 待转换为 C 状态码的钱包错误。
///
/// # 返回值
///
/// `i32`。与钱包错误相对应的主机 ABI 状态码。
fn status(e: Error) -> i32 {
    match e {
        Error::Invalid => INVALID,
        Error::State => STATE,
        Error::Unauthorized => CNDT_HOST_UNAUTHORIZED,
        Error::Protocol => CNDT_HOST_PROTOCOL,
        Error::Conflict => CNDT_HOST_CONFLICT,
        Error::Backup => CNDT_HOST_BACKUP_ERROR,
        Error::Io(_) => CNDT_HOST_IO,
        Error::Entropy => CNDT_HOST_ENTROPY,
        Error::Timeout => CNDT_HOST_TIMEOUT,
        Error::Cancelled => CNDT_HOST_CANCELLED,
        Error::Pending => CNDT_HOST_PENDING,
        Error::DeviceKey => CNDT_HOST_DEVICE_KEY,
        Error::Storage(_) => CNDT_HOST_STORAGE,
    }
}
/// 捕获操作的错误和展开式 panic，转换为 C 状态码。
///
/// # 入参
///
/// - `f`（`impl FnOnce() -> Result<(), i32>`） 受 C ABI 边界保护的同步调用。
///
/// # 返回值
///
/// `i32`。成功为 0，普通失败保留闭包返回的状态码，捕获展开式 panic 时返回 PANIC。
pub(crate) fn boundary(f: impl FnOnce() -> Result<(), i32>) -> i32 {
    catch_unwind(AssertUnwindSafe(f))
        .map(|r| r.err().unwrap_or(0))
        .unwrap_or(CNDT_HOST_PANIC)
}
/// 检查长度上限和空指针条件；调用方保证非空区间在本次调用期间可读。
///
/// # 入参
///
/// - `p`（`*const u8`） 调用方拥有的输入缓冲区；长度为零时允许为空。
/// - `n`（`u32`） 调用方保证可读的字节数。
///
/// # 返回值
///
/// `Result<&'a [u8], i32>`。成功返回仅在本次调用期间有效的字节视图；超长或非空输入使用空指针时返回 INVALID。 长度为零时返回空切片。
unsafe fn input<'a>(p: *const u8, n: u32) -> Result<&'a [u8], i32> {
    if n > 1_048_576 {
        return Err(INVALID);
    }
    if n == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return Err(INVALID);
    }
    // SAFETY: caller guarantees n valid, immutable bytes for the call.
    Ok(unsafe { std::slice::from_raw_parts(p, n as usize) })
}

/// Native host ABI version.
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `u32`。当前接口修订号 1。
#[unsafe(no_mangle)]
pub extern "C" fn cndt_host_abi_version() -> u32 {
    1
}

/// Open an exclusively owned per-role directory. Roles 1 and 2 mean hardware and phone.
///
/// # 入参
///
/// - `dir`（`*const u8`） 本端独占的状态目录路径，按 dir_len 读取原始字节。
/// - `dir_len`（`u32`） 目录路径字节数，范围 1 至 4096。
/// - `role`（`u8`） 角色编号，1 为硬件、2 为手机。
/// - `identity_seed`（`*const u8`） 用于构造本端身份签名密钥的 32 字节种子。
/// - `device_key`（`*const u8`） 本设备封装长期协议包的 32 字节密钥。
/// - `issuer`（`*const u8`） 验证 CNDT 创建许可的受信 Ed25519 公钥。
/// - `out`（`*mut u64`） 输出参数，成功时写入一个非零端点句柄。
///
/// # 返回值
///
/// `i32`。成功为 0，同时写入句柄；目录占用、身份不匹配或参数无效等情况返回对应状态码。
///
/// # Safety
/// dir is readable for dir_len bytes. The three key pointers each address 32 readable bytes.
/// out is aligned, writable and exclusive for one u64. Native code owns the credentials.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_host_open(
    dir: *const u8,
    dir_len: u32,
    role: u8,
    identity_seed: *const u8,
    device_key: *const u8,
    issuer: *const u8,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        if out.is_null() || dir_len == 0 || dir_len > 4096 {
            return Err(INVALID);
        }
        let role = match role {
            crate::CNDT_HOST_ROLE_HARDWARE => Role::Hardware,
            crate::CNDT_HOST_ROLE_PHONE => Role::Phone,
            _ => return Err(INVALID),
        };
        // SAFETY: caller supplies the indicated native buffers, consumed synchronously.
        let (path, id, key, issuer) = unsafe {
            (
                input(dir, dir_len)?,
                input(identity_seed, 32)?,
                input(device_key, 32)?,
                input(issuer, 32)?,
            )
        };
        let w = Wallet::open(
            Path::new(OsStr::from_bytes(path)),
            role,
            SigningKey::from_bytes(id.try_into().map_err(|_| INVALID)?),
            WrappingKey::new(key.try_into().map_err(|_| INVALID)?),
            VerifyingKey::from_bytes(issuer.try_into().map_err(|_| INVALID)?)
                .map_err(|_| INVALID)?,
        )
        .map_err(status)?;
        let handle = handles::insert(w)?;
        // SAFETY: caller owns the aligned output scalar.
        unsafe { out.write(handle) };
        Ok(())
    })
}

/// Execute one native command. Successful nonempty output is retained until read.
///
/// # 入参
///
/// - `handle`（`u64`） 由 cndt_host_open 返回的本端有效句柄。
/// - `op`（`u32`） 主机 ABI 的命令编号。
/// - `fd`（`i32`） 双端操作使用的已连接 Unix 流描述符，调用方保留所有权；本地命令可传 -1。
/// - `data`（`*const u8`） 按 op 的契约编码的请求缓冲区，长度为 len 字节。
/// - `len`（`u32`） 输入缓冲区的字节数。
///
/// # 返回值
///
/// `i32`。成功为 0，非空命令结果暂存在句柄中供 read 读取；BUSY 表示另有调用或上次结果尚未取走。
///
/// # Safety
/// data is immutable and readable for len bytes (null permitted for zero).
/// A connected Unix stream fd is exclusively reserved for each bilateral operation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_host_call(
    handle: u64,
    op: u32,
    fd: i32,
    data: *const u8,
    len: u32,
) -> i32 {
    boundary(|| {
        // SAFETY: the input lifetime is limited to this call.
        let b = unsafe { input(data, len)? };
        handles::with(handle, |slot| {
            if slot.output.is_some() {
                return Err(BUSY);
            }
            let out = execute(slot.wallet.as_mut().ok_or(INVALID)?, op, fd, b).map_err(status)?;
            if !out.is_empty() {
                slot.output = Some(out);
            }
            Ok(())
        })
    })
}

/// Read a command result. BUFFER reports the required capacity and preserves the result.
///
/// # 入参
///
/// - `handle`（`u64`） 由 cndt_host_open 返回的本端有效句柄。
/// - `out`（`*mut u8`） 输出缓冲区，容量为 capacity 字节；传空指针和零容量可查询所需大小。
/// - `capacity`（`u32`） 调用方可接收的最大字节数。
/// - `size`（`*mut u32`） 输出参数，成功时写入实际字节数，缓冲区不足时写入所需容量。
///
/// # 返回值
///
/// `i32`。成功为 0 并取走结果；BUFFER 表示容量不足，仍可重读；STATE 表示没有待取结果。
///
/// # Safety
/// size is aligned, exclusively writable for one u32. out is writable for capacity bytes,
/// nonoverlapping with size. A null out with zero capacity is a size query.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_host_read(
    handle: u64,
    out: *mut u8,
    capacity: u32,
    size: *mut u32,
) -> i32 {
    boundary(|| {
        if size.is_null() {
            return Err(INVALID);
        }
        handles::with(handle, |slot| {
            let data = slot.output.as_ref().ok_or(STATE)?;
            let n = u32::try_from(data.len()).map_err(|_| STATE)?;
            // SAFETY: size points to the caller's exclusive scalar.
            unsafe { size.write(n) };
            if capacity < n {
                return Err(CNDT_HOST_BUFFER);
            }
            if out.is_null() {
                return Err(INVALID);
            }
            // SAFETY: the caller-provided capacity covers n, with no overlap with SDK-owned memory.
            unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
            slot.output = None;
            Ok(())
        })
    })
}
/// 释放端点句柄及未读取的结果；正在执行操作的端点返回 BUSY。
///
/// # 入参
///
/// - `handle`（`u64`） 由 cndt_host_open 返回的本端有效句柄。
///
/// # 返回值
///
/// `i32`。成功为 0；操作进行中返回 BUSY，句柄无效或重复关闭返回 INVALID。
#[unsafe(no_mangle)]
pub extern "C" fn cndt_host_close(handle: u64) -> i32 {
    boundary(|| handles::close(handle))
}

/// Derive the permit digest for a trusted native issuer. Does not issue or authorize a permit.
///
/// # 入参
///
/// - `form`（`*const u8`） 按主机 PermitForm 布局编码的许可内容。
/// - `len`（`u32`） 输入缓冲区的字节数。
/// - `out`（`*mut u8`） 输出参数，成功时写入 32 字节许可摘要。
///
/// # 返回值
///
/// `i32`。成功为 0 并写入摘要，格式或指针无效返回 INVALID。
///
/// # Safety
/// form is readable for len bytes. out is writable for 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_host_permit_digest(form: *const u8, len: u32, out: *mut u8) -> i32 {
    boundary(|| {
        if out.is_null() {
            return Err(INVALID);
        }
        // SAFETY: form is borrowed for this call.
        let mut r = Reader(unsafe { input(form, len)? });
        let permit = r.permit().map_err(status)?;
        if !r.0.is_empty() {
            return Err(INVALID);
        }
        let digest = permit.commitment().map_err(status)?;
        // SAFETY: the output is 32 bytes from caller-provided storage.
        unsafe { std::ptr::copy_nonoverlapping(digest.as_ptr(), out, 32) };
        Ok(())
    })
}

/// Verify a public 65-byte host signature result without opening an endpoint.
///
/// # 入参
///
/// - `p`（`u8`） 主机 ABI 的链签名配置编号。
/// - `key`（`*const u8`） 用于验签的组公钥，长度由 key_len 给出。
/// - `key_len`（`u32`） 验签公钥的字节数。
/// - `message`（`*const u8`） 该配置的签名输入；SOL 接受 1 至 65535 字节原始消息，其他配置要求 32 字节摘要。
/// - `msg_len`（`u32`） 签名消息或摘要的字节数。
/// - `signature`（`*const u8`） 64 字节签名及尾随的 1 字节恢复编号；无恢复编号时尾字节为 255。
///
/// # 返回值
///
/// `i32`。验签通过为 0，格式无效或签名未通过验证返回对应非零状态码。
///
/// # Safety
/// key and message are readable for their lengths. signature points to 65 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_host_verify(
    p: u8,
    key: *const u8,
    key_len: u32,
    message: *const u8,
    msg_len: u32,
    signature: *const u8,
) -> i32 {
    boundary(|| {
        // SAFETY: all buffers are exclusively read for the duration of this call.
        let (pk, msg, sig) = unsafe {
            (
                input(key, key_len)?,
                input(message, msg_len)?,
                input(signature, 65)?,
            )
        };
        mpc_host_sdk::verify(
            profile(p).map_err(status)?,
            pk,
            msg,
            &Signature {
                bytes: sig[..64].to_vec(),
                recovery_id: (sig[64] != 255).then_some(sig[64]),
            },
        )
        .map_err(status)
    })
}

/// 无入参。返回以 NUL 结尾的 SDK 发布版本。指针为动态库静态只读内存，卸载前有效，禁止释放。
#[unsafe(no_mangle)]
pub extern "C" fn cndt_host_sdk_version() -> *const std::ffi::c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}
/// handle（u64）为本地端点，millis（u32）为非零总通信时限毫秒。返回 OK 或参数、句柄、忙错误。
#[unsafe(no_mangle)]
pub extern "C" fn cndt_host_set_timeout_ms(handle: u64, millis: u32) -> i32 {
    boundary(|| {
        handles::with(handle, |slot| {
            slot.wallet
                .as_mut()
                .ok_or(INVALID)?
                .set_timeout_ms(millis)
                .map_err(status)
        })
    })
}
/// handle（u64）为正在通信的端点。返回 OK 表示已发出中断，未在通信返回 STATE，完成结果以工作线程为准。
#[unsafe(no_mangle)]
pub extern "C" fn cndt_host_cancel(handle: u64) -> i32 {
    boundary(|| {
        if handles::control(handle)?
            .cancel()
            .map_err(|_| CNDT_HOST_IO)?
        {
            Ok(())
        } else {
            Err(STATE)
        }
    })
}
