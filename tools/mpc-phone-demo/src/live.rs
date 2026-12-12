//! Interactive development session; one USB connection carries bounded operation codes.
use crate::{operations::Group, usb};
use serde_json::{Value, json};
use std::{
    io::Read,
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    path::Path,
    sync::mpsc,
    thread,
    time::Duration,
};
use tempfile::TempDir;

pub(crate) struct Live {
    socket: TcpStream,
    groups: Vec<Group>,
    _dir: TempDir,
}

/// Set bounded read/write times on s during active protocol operations.
fn timeout(s: &TcpStream) -> Result<(), String> {
    s.set_nodelay(true)
        .and_then(|_| s.set_read_timeout(Some(Duration::from_secs(75))))
        .and_then(|_| s.set_write_timeout(Some(Duration::from_secs(75))))
        .map_err(|e| e.to_string())
}

/// Start A locally for a simulation or connect to the independent hardware simulator.
impl Live {
    /// Create private directories under base. usb_mode selects paired device or
    /// local simulation; code is the pairing number. Returns the session and six public rows.
    pub fn open(base: &Path, usb_mode: bool, code: u32) -> Result<(Self, Value), String> {
        let dir = tempfile::tempdir_in(base).map_err(|e| e.to_string())?;
        let mut local = None;
        let sock = if usb_mode {
            usb::connection(cfg!(target_os = "ios")).map_err(|e| format!("USB 连接: {e}"))?
        } else {
            let listener =
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
            let sock = TcpStream::connect(listener.local_addr().map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            let (peer, addr) = listener.accept().map_err(|e| e.to_string())?;
            if addr != sock.local_addr().map_err(|e| e.to_string())? {
                return Err("模拟端点不匹配".into());
            }
            timeout(&peer)?;
            let a = tempfile::tempdir_in(base).map_err(|e| e.to_string())?;
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                usb::hardware_with(&peer, a.path(), code, |rows| {
                    tx.send(rows.clone()).map_err(|e| e.to_string())
                })
            });
            local = Some(rx);
            sock
        };
        timeout(&sock)?;
        let (mut rows, groups) = usb::phone_start(&sock, dir.path(), 0, code, true)?;
        if let Some(rx) = local {
            let a = rx
                .recv_timeout(Duration::from_secs(75))
                .map_err(|e| e.to_string())?;
            if a != rows {
                return Err("本机双端公开结果不一致".into());
            }
            for row in rows.as_array_mut().ok_or("地址列表无效")? {
                row["hardware"] = row["address"].clone();
            }
        }
        Ok((
            Self {
                socket: sock,
                groups,
                _dir: dir,
            },
            rows,
        ))
    }
    /// Validate profile id and op without sending bytes. Errors leave the stream usable.
    pub fn check(&self, id: u8, op: u8) -> Result<(), String> {
        let index = usize::from(id.checked_sub(1).ok_or("未知配置")?);
        self.groups
            .get(index)
            .ok_or("未知配置")?
            .check(op)
            .map_err(|e| e.to_string())
    }
    /// Send op for profile id and return the local receipt after peer acknowledgment.
    pub fn command(&mut self, id: u8, op: u8) -> Result<Value, String> {
        self.check(id, op)?;
        usb::put(&self.socket, &[id, op])?;
        let row = self.groups[usize::from(id - 1)]
            .execute(&self.socket, op)
            .map_err(|e| e.to_string())?;
        if usb::bytes::<1>(&self.socket)? != [1] {
            return Err("电脑端未确认完成".into());
        }
        Ok(row)
    }
}
impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

/// Dispatch commands from s on A's groups. EOF closes normally; failures abort the session.
pub(crate) fn serve(mut s: &TcpStream, groups: &mut [Group]) -> Result<(), String> {
    loop {
        s.set_read_timeout(Some(Duration::from_secs(900)))
            .map_err(|e| e.to_string())?;
        let mut id = [0];
        if s.read(&mut id).map_err(|e| e.to_string())? == 0 {
            return Ok(());
        }
        timeout(s)?;
        let op = usb::bytes::<1>(s)?[0];
        let index = usize::from(id[0].checked_sub(1).ok_or("未知配置")?);
        let group = groups.get_mut(index).ok_or("未知配置")?;
        let result = group.execute(s, op).map_err(|e| e.to_string())?;
        eprintln!(
            "硬件 A 已完成操作 {op}，配置 {}，epoch {}",
            id[0], result["epoch"]
        );
        usb::put(s, &[1])?;
    }
}

/// Format a public error with the handle lifetime flag for the Flutter caller.
pub(crate) fn error(message: String, closed: bool) -> Value {
    json!({"error":message,"closed":closed})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_groups_keep_their_keys_across_both_replacements() {
        let parent = tempfile::tempdir().unwrap();
        let (mut live, rows) = Live::open(parent.path(), false, 0).unwrap();
        for id in 1..=6 {
            assert!(live.command(id, 7).is_err());
            let original = &rows[id as usize - 1];
            for op in [1, 2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 6, 10, 5, 6, 7, 8, 11] {
                let row = live.command(id, op).unwrap();
                assert_eq!(row["address"], original["address"]);
                assert_eq!(row["publicKey"], original["publicKey"]);
                if op == 9 || op == 10 {
                    assert_eq!(row["epoch"], if op == 9 { 2 } else { 3 });
                    assert!(live.check(id, 8).is_err());
                }
                if (6..=8).contains(&op) {
                    assert_eq!(row["verified"], true);
                    assert_eq!(row["signature"].as_str().unwrap().len(), 128);
                }
            }
        }
    }
}
