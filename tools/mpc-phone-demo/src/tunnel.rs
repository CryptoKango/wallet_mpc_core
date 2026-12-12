//! One trusted USB tunnel, reused between SDK operations. Zero-length records
//! half-close only the current operation. No MPC payload is logged or decoded.
use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    os::unix::net::UnixStream,
    thread,
};

const CHUNK: usize = 16 * 1024;
const LIMIT: usize = 8 * 1024 * 1024;

fn send(mut native: &UnixStream, mut usb: &TcpStream) -> io::Result<()> {
    let mut buf = [0u8; CHUNK];
    loop {
        let n = native.read(&mut buf)?;
        usb.write_all(&(n as u32).to_be_bytes())?;
        if n == 0 {
            return Ok(());
        }
        usb.write_all(&buf[..n])?;
    }
}

fn receive(mut usb: &TcpStream, mut native: &UnixStream) -> io::Result<()> {
    let mut buf = [0u8; CHUNK];
    let mut remaining = LIMIT;
    loop {
        let mut size = [0; 4];
        usb.read_exact(&mut size)?;
        let n = u32::from_be_bytes(size) as usize;
        if n == 0 {
            // The SDK also closes its one-operation socket on successful completion.
            return match native.shutdown(Shutdown::Write) {
                Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
                other => other,
            };
        }
        if n > CHUNK || n > remaining {
            return Err(io::Error::other("invalid USB record"));
        }
        remaining -= n;
        usb.read_exact(&mut buf[..n])?;
        native.write_all(&buf[..n])?;
    }
}

pub(crate) fn exchange<T>(
    usb: &TcpStream,
    op: impl FnOnce(UnixStream) -> Result<T, mpc_host_sdk::Error>,
    stage: &'static str,
) -> Result<T, String> {
    let (endpoint, bridge) = UnixStream::pair().map_err(|e| e.to_string())?;
    let abort = || {
        let _ = usb.shutdown(Shutdown::Both);
        let _ = bridge.shutdown(Shutdown::Both);
    };
    thread::scope(|scope| {
        let tx = scope.spawn(|| {
            let result = send(&bridge, usb);
            if result.is_err() {
                abort()
            }
            result
        });
        let rx = scope.spawn(|| {
            let result = receive(usb, &bridge);
            if result.is_err() {
                abort()
            }
            result
        });
        let result = op(endpoint);
        if result.is_err() {
            abort()
        }
        let sent = tx.join().map_err(|_| "USB 发送线程退出")?;
        let received = rx.join().map_err(|_| "USB 接收线程退出")?;
        let value = result.map_err(|e| format!("{stage}: {e}"))?;
        sent.and(received)
            .map_err(|e| format!("{stage} USB: {e}"))?;
        Ok(value)
    })
}
