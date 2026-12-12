//! Discovery logging for the product ABI, independent of Unix host wallet handles.
use mpc_runtime::diagnostics::{Diagnostics, LogLevel, Operation, Phase};
use std::sync::LazyLock;

static LOG: LazyLock<Diagnostics> = LazyLock::new(|| Diagnostics::new(None));

/// 记录本次能力查询是否受支持，日志不包含调用方传入的原始编号。
///
/// # 入参
///
/// - `supported`（`bool`） 当前构建是否支持查询的套件。
///
/// # 返回值
///
/// `()`。无返回值。
pub(crate) fn record_discovery(supported: bool) {
    LOG.record(
        Operation::Discover,
        if supported {
            Phase::Supported
        } else {
            Phase::Unsupported
        },
        None,
    );
}

/// Local discovery diagnostics: 0 off and clear, 1 info, 2 debug. Returns 0 OK or 1 invalid.
///
/// # 入参
///
/// - `level`（`u32`） 日志过滤级别（0 关闭、1 INFO、2 DEBUG）。
///
/// # 返回值
///
/// `i32`。成功为 0；未知级别返回 1。
#[unsafe(no_mangle)]
pub extern "C" fn cndt_mpc_log_set_level(level: u32) -> i32 {
    let Some(level) = LogLevel::from_code(level) else {
        return 1;
    };
    LOG.set_level(level);
    0
}

/// Read one local discovery record. 0 OK (size 0 means empty), 1 invalid, 9 buffer too small.
/// Records are UTF-8 without trailing NUL. A size query does not consume the record.
///
/// # 入参
///
/// - `out`（`*mut u8`） 输出缓冲区，容量为 capacity 字节；传空指针和零容量可查询所需大小。
/// - `capacity`（`u32`） 调用方可接收的最大字节数。
/// - `size`（`*mut u32`） 输出参数，成功时写入实际字节数，缓冲区不足时写入所需容量。
///
/// # 返回值
///
/// `i32`。0 表示成功（size 为 0 表示队列为空）；9 表示容量不足并保留记录；1 表示参数无效。
///
/// # Safety
/// size is an exclusive aligned writable u32. out covers capacity writable bytes disjoint from
/// size, and may be null for zero capacity. Use one reader per loaded product library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cndt_mpc_log_read(out: *mut u8, capacity: u32, size: *mut u32) -> i32 {
    if size.is_null() || (out.is_null() && capacity != 0) {
        return 1;
    }
    match LOG.next_line(capacity as usize) {
        Ok(line) => {
            let bytes = line.as_deref().unwrap_or_default().as_bytes();
            // SAFETY: size and out are valid for these writes; no copy is made for an empty queue.
            unsafe {
                size.write(bytes.len() as u32);
                if !bytes.is_empty() {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
                }
            }
            0
        }
        Err(needed) => {
            // SAFETY: caller provided one exclusive output scalar.
            unsafe { size.write(needed as u32) };
            9
        }
    }
}
