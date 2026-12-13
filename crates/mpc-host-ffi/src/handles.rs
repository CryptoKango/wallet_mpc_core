use crate::api::{BUSY, INVALID, STATE};
use mpc_host_sdk::{Diagnostics, Wallet};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

#[derive(Default)]
pub(crate) struct Slot {
    pub wallet: Option<Wallet>,
    pub output: Option<Vec<u8>>,
}
struct Handle {
    slot: Mutex<Slot>,
    logs: Diagnostics,
    control: mpc_host_sdk::SessionControl,
}
static TABLE: LazyLock<Mutex<BTreeMap<u64, Arc<Handle>>>> = LazyLock::new(Default::default);
static NEXT: AtomicU64 = AtomicU64::new(1);
/// 分配单调递增句柄，以有界注册表持有端点及其独立日志读取器。
///
/// # 入参
///
/// - `wallet`（`Wallet`） 执行本次命令的本端钱包。
///
/// # 返回值
///
/// `Result<u64, i32>`。成功返回新句柄；注册表已满返回 BUSY。
pub(crate) fn insert(wallet: Wallet) -> Result<u64, i32> {
    let mut table = TABLE.lock().map_err(|_| STATE)?;
    if table.len() >= 256 {
        return Err(BUSY);
    }
    let id = NEXT
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| STATE)?;
    table.insert(
        id,
        Arc::new(Handle {
            control: wallet.session_control(),
            logs: wallet.diagnostics(),
            slot: Mutex::new(Slot {
                wallet: Some(wallet),
                output: None,
            }),
        }),
    );
    Ok(id)
}
/// 取得单个端点的独占访问；并发调用立即返回 BUSY。
///
/// # 入参
///
/// - `id`（`u64`） 注册表中的主机端点句柄。
/// - `f`（`impl FnOnce(&mut Slot) -> Result<T, i32>`） 在端点槽上执行的闭包。
///
/// # 返回值
///
/// `Result<T, i32>`。成功返回闭包的结果；无效句柄、占用或闭包失败时返回对应状态码。
pub(crate) fn with<T>(id: u64, f: impl FnOnce(&mut Slot) -> Result<T, i32>) -> Result<T, i32> {
    let handle = TABLE
        .lock()
        .map_err(|_| STATE)?
        .get(&id)
        .cloned()
        .ok_or(INVALID)?;
    let mut slot = handle.slot.try_lock().map_err(|_| BUSY)?;
    if slot.wallet.is_none() {
        return Err(INVALID);
    }
    f(&mut slot)
}
/// 复制端点日志读取器，协议操作占用钱包锁时也可读取。
///
/// # 入参
///
/// - `id`（`u64`） 注册表中的主机端点句柄。
///
/// # 返回值
///
/// `Result<Diagnostics, i32>`。成功返回可独立读取的诊断队列；不存在的句柄返回 INVALID。
pub(crate) fn diagnostics(id: u64) -> Result<Diagnostics, i32> {
    TABLE
        .lock()
        .map_err(|_| STATE)?
        .get(&id)
        .map(|h| h.logs.clone())
        .ok_or(INVALID)
}
/// 撤销空闲句柄并释放端点；重复关闭返回无效句柄。
///
/// # 入参
///
/// - `id`（`u64`） 注册表中的主机端点句柄。
///
/// # 返回值
///
/// `Result<(), i32>`。成功为 Ok(())；句柄不存在时返回 INVALID，正在执行命令时返回 BUSY。
pub(crate) fn close(id: u64) -> Result<(), i32> {
    let mut table = TABLE.lock().map_err(|_| STATE)?;
    let handle = table.get(&id).ok_or(INVALID)?;
    match handle.slot.try_lock() {
        Ok(mut slot) => {
            slot.wallet.take();
        }
        Err(std::sync::TryLockError::WouldBlock) => return Err(BUSY),
        Err(std::sync::TryLockError::Poisoned(lock)) => {
            lock.into_inner().wallet.take();
        }
    }
    table.remove(&id);
    Ok(())
}

/// id（u64）为本地句柄。返回可独立于工作锁使用的 SessionControl，失效句柄返回 INVALID。
pub(crate) fn control(id: u64) -> Result<mpc_host_sdk::SessionControl, i32> {
    TABLE
        .lock()
        .map_err(|_| STATE)?
        .get(&id)
        .map(|h| h.control.clone())
        .ok_or(INVALID)
}
