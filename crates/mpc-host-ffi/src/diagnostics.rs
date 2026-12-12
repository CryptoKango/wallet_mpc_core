use crate::{
    CNDT_HOST_BUFFER,
    api::{INVALID, boundary},
    handles,
};
use mpc_host_sdk::LogLevel;

pub const CNDT_HOST_LOG_OFF: u32 = 0;
pub const CNDT_HOST_LOG_INFO: u32 = 1;
pub const CNDT_HOST_LOG_DEBUG: u32 = 2;

/// Enable endpoint diagnostics. OFF clears queued records. Each newly opened endpoint starts OFF.
///
/// # 入参
///
/// - `handle`（`u64`） 由 cndt_host_open 返回的本端有效句柄。
/// - `level`（`u32`） 日志过滤级别（0 关闭、1 INFO、2 DEBUG）。
///
/// # 返回值
///
/// `i32`。成功为 0；级别或句柄无效时返回 1。
#[unsafe(no_mangle)]
pub extern "C" fn cndt_host_log_set_level(handle: u64, level: u32) -> i32 {
    boundary(|| {
        let level = LogLevel::from_code(level).ok_or(INVALID)?;
        handles::diagnostics(handle)?.set_level(level);
        Ok(())
    })
}

/// Read one UTF-8 record even while a wallet operation is running. OK with size 0 means empty.
/// BUFFER reports the required byte count without consuming a record. No trailing NUL.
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
/// `i32`。0 表示成功（size 为 0 表示队列为空）；9 表示容量不足并保留记录；1 表示参数无效。
///
/// # Safety
/// size is an aligned, writable u32. out covers capacity writable bytes disjoint from size.
/// A null out is allowed with zero capacity. Use one reader per endpoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_host_log_read(
    handle: u64,
    out: *mut u8,
    capacity: u32,
    size: *mut u32,
) -> i32 {
    boundary(|| {
        if size.is_null() || (out.is_null() && capacity != 0) {
            return Err(INVALID);
        }
        let logs = handles::diagnostics(handle)?;
        match logs.next_line(capacity as usize) {
            Ok(line) => {
                let bytes = line.as_deref().unwrap_or_default().as_bytes();
                // SAFETY: length is bounded by capacity; null out is never used for a copy.
                unsafe {
                    size.write(bytes.len() as u32);
                    if !bytes.is_empty() {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
                    }
                }
                Ok(())
            }
            Err(needed) => {
                // SAFETY: caller provides an exclusive aligned output scalar.
                unsafe { size.write(needed as u32) };
                Err(CNDT_HOST_BUFFER)
            }
        }
    })
}
