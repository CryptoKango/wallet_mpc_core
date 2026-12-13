use std::{
    io,
    net::Shutdown,
    os::unix::net::UnixStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

struct Active {
    socket: UnixStream,
    cancelled: Arc<AtomicBool>,
}

/// 可从控制线程中断同一端点当前的通信。不会修改持久化结果。
#[derive(Clone, Default)]
pub struct SessionControl(Arc<Mutex<Option<Active>>>);
pub(super) struct Registration {
    control: SessionControl,
    pub cancelled: Arc<AtomicBool>,
}
impl SessionControl {
    /// &self 为本端控制器。返回是否对活动连接发出取消，系统调用失败返回 IO 错误。
    pub fn cancel(&self) -> io::Result<bool> {
        let active = self
            .0
            .lock()
            .map_err(|_| io::Error::other("control lock"))?;
        let Some(current) = active.as_ref() else {
            return Ok(false);
        };
        current.cancelled.store(true, Ordering::Release);
        current.socket.shutdown(Shutdown::Both)?;
        Ok(true)
    }
    /// &self 为控制器，socket（&UnixStream）为独占协议连接。返回绑定生命周期的注册或 IO 错误。
    pub(super) fn register(&self, socket: &UnixStream) -> io::Result<Registration> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| io::Error::other("control lock"))?;
        if guard.is_some() {
            return Err(io::Error::other("session busy"));
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        *guard = Some(Active {
            socket: socket.try_clone()?,
            cancelled: cancelled.clone(),
        });
        Ok(Registration {
            control: self.clone(),
            cancelled,
        })
    }
}
impl Drop for Registration {
    /// &mut self 为当前连接注册项。销毁时解除绑定，返回 ()。
    fn drop(&mut self) {
        if let Ok(mut guard) = self.control.0.lock() {
            guard.take();
        }
    }
}
