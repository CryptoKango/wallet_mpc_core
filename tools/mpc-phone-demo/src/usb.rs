//! Developer-only loopback transport forwarded by adb reverse or USB iproxy.
use crate::{
    address,
    hardware_log::{self, Outcome},
    operations::Group,
    session, tunnel,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use mpc_host_sdk::{Permit, Profile, Role, Stage};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    path::Path,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const PORT: u16 = 31416;
const MAGIC: &[u8; 8] = b"CNDTUSB1";

pub fn profile(id: u8) -> Result<Profile, String> {
    Ok(match id {
        1 => Profile::Evm,
        2 => Profile::Tron,
        3 => Profile::BtcEcdsa,
        4 => Profile::BtcTaproot,
        5 => Profile::Sol,
        6 => Profile::Sui,
        _ => return Err("未知签名配置".into()),
    })
}

/// Selector zero requests every fixed purpose in order. A single-profile selector
/// retains the original directory layout and public JSON object.
pub(crate) fn run_groups(
    selection: u8,
    root: &Path,
    mut run: impl FnMut(Profile, &Path) -> Result<Value, String>,
) -> Result<Value, String> {
    if selection != 0 {
        return run(profile(selection)?, root);
    }
    let mut results = Vec::new();
    for p in [
        Profile::Evm,
        Profile::Tron,
        Profile::BtcEcdsa,
        Profile::BtcTaproot,
        Profile::Sol,
        Profile::Sui,
    ] {
        let directory = root.join(format!("profile-{}", p as u8));
        results.push(run(p, &directory).map_err(|e| format!("{p:?}: {e}"))?);
    }
    Ok(Value::Array(results))
}

pub fn connection(listen: bool) -> io::Result<TcpStream> {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);
    let stream = if listen {
        accept(TcpListener::bind(addr)?)?
    } else {
        TcpStream::connect_timeout(&addr.into(), Duration::from_secs(6))?
    };
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(75)))?;
    stream.set_write_timeout(Some(Duration::from_secs(75)))?;
    Ok(stream)
}

fn accept(listener: TcpListener) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        match listener.accept() {
            Ok((conn, _)) => {
                // Darwin can inherit O_NONBLOCK from the listening socket.
                conn.set_nonblocking(false)?;
                return Ok(conn);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(80))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(e) => return Err(e),
        }
    }
}

pub(crate) fn bytes<const N: usize>(mut s: &TcpStream) -> Result<[u8; N], String> {
    let mut b = [0; N];
    s.read_exact(&mut b)
        .map_err(|e| format!("USB 读取 {N} 字节失败: {e}"))?;
    Ok(b)
}
pub(crate) fn put(mut s: &TcpStream, b: &[u8]) -> Result<(), String> {
    s.write_all(b).map_err(|e| format!("USB 写入失败: {e}"))
}

pub fn hardware(s: &TcpStream, root: &Path, code: u32) -> Result<Value, String> {
    hardware_with(s, root, code, |_| Ok(()))
}

/// Report A's own public addresses before serving optional interactive operations.
pub fn hardware_with(
    s: &TcpStream,
    root: &Path,
    code: u32,
    ready: impl FnOnce(&Value) -> Result<(), String>,
) -> Result<Value, String> {
    let version = bytes::<8>(s)?;
    let live = &version == b"CNDTUSB2";
    if !live && &version != MAGIC {
        return Err("USB 版本不一致".into());
    }
    if u32::from_be_bytes(bytes(s)?) != code {
        put(s, &[0])?;
        return Err("配对码不匹配".into());
    }
    let selection = bytes::<1>(s)?[0];
    let issuer = SigningKey::from_bytes(&*session::secret()?);
    put(s, &[1])?;
    put(s, &issuer.verifying_key().to_bytes())?;
    let mut groups = Vec::new();
    let rows = run_groups(selection, root, |p, dir| {
        let started = Instant::now();
        let result = hardware_group(s, dir, p, &issuer);
        let outcome = match &result {
            Ok((row, _)) => Outcome::Success(row),
            Err(_) => Outcome::Failed,
        };
        eprintln!(
            "{}",
            hardware_log::line(Some(p), "DKG 创建并激活", started.elapsed(), outcome)
        );
        let (row, group) = result?;
        if live {
            groups.push(group);
        }
        Ok(row)
    })?;
    ready(&rows)?;
    if live {
        crate::live::serve(s, &mut groups)?;
    }
    Ok(rows)
}

fn hardware_group(
    s: &TcpStream,
    root: &Path,
    p: Profile,
    issuer: &SigningKey,
) -> Result<(Value, Group), String> {
    eprintln!("[硬件 A] {} | 开始创建密钥组", hardware_log::chain_name(p));
    let (wallet, recovery) = session::endpoint(
        &root.join("hardware"),
        Role::Hardware,
        issuer.verifying_key(),
    )?;
    eprintln!("A 已初始化，等待 B 的身份与挑战");
    let permit = Permit {
        profile: p,
        identities: [wallet.identity(), bytes(s)?],
        challenges: [wallet.challenge(), bytes(s)?],
        expires_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "时钟错误")?
            .as_secs()
            + 120,
    };
    let sig = issuer
        .sign(&permit.commitment().map_err(|e| e.to_string())?)
        .to_bytes();
    put(s, &permit.identities[0])?;
    put(s, &permit.challenges[0])?;
    put(s, &permit.expires_unix.to_be_bytes())?;
    put(s, &sig)?;
    eprintln!("创建许可已发出，开始 DKG");
    lifecycle(
        s,
        Group::new(
            wallet,
            recovery,
            root.into(),
            Role::Hardware,
            issuer.verifying_key(),
        ),
        &permit,
        &sig,
    )
}
pub fn phone(s: &TcpStream, root: &Path, p: Profile, code: u32) -> Result<Value, String> {
    phone_request(s, root, p as u8, code)
}

pub fn phone_request(
    s: &TcpStream,
    root: &Path,
    selection: u8,
    code: u32,
) -> Result<Value, String> {
    Ok(phone_start(s, root, selection, code, false)?.0)
}

pub(crate) fn phone_start(
    s: &TcpStream,
    root: &Path,
    selection: u8,
    code: u32,
    live: bool,
) -> Result<(Value, Vec<Group>), String> {
    put(s, if live { b"CNDTUSB2" } else { MAGIC })?;
    put(s, &code.to_be_bytes())?;
    put(s, &[selection])?;
    if bytes::<1>(s)? != [1] {
        return Err("电脑拒绝配对码".into());
    }
    let issuer = VerifyingKey::from_bytes(&bytes(s)?).map_err(|_| "测试签发公钥无效")?;
    let mut groups = Vec::new();
    let rows = run_groups(selection, root, |p, dir| {
        let (row, group) = phone_group(s, dir, p, issuer)?;
        if live {
            groups.push(group);
        }
        Ok(row)
    })?;
    Ok((rows, groups))
}

fn phone_group(
    s: &TcpStream,
    root: &Path,
    p: Profile,
    issuer: VerifyingKey,
) -> Result<(Value, Group), String> {
    let (wallet, recovery) = session::endpoint(&root.join("phone"), Role::Phone, issuer)?;
    put(s, &wallet.identity())?;
    put(s, &wallet.challenge())?;
    let permit = Permit {
        profile: p,
        identities: [bytes(s)?, wallet.identity()],
        challenges: [bytes(s)?, wallet.challenge()],
        expires_unix: u64::from_be_bytes(bytes(s)?),
    };
    lifecycle(
        s,
        Group::new(wallet, recovery, root.into(), Role::Phone, issuer),
        &permit,
        &bytes(s)?,
    )
}

fn lifecycle(
    s: &TcpStream,
    mut group: Group,
    permit: &Permit,
    sig: &[u8; 64],
) -> Result<(Value, Group), String> {
    let wallet = &mut group.wallet;
    let recovery = &group.credential;
    let root = &group.dir;
    let created = tunnel::exchange(s, |pipe| wallet.create(pipe, permit, sig, recovery), "DKG")?;
    let backup = session::readback(wallet, recovery, &root.join("local-backup"))?;
    tunnel::exchange(s, |pipe| wallet.commit(pipe, &backup, recovery), "激活")?;
    let (stage, d) = wallet.status().map_err(|e| e.to_string())?;
    if stage != Stage::Active || d != created {
        return Err("本端活动组校验失败".into());
    }
    let addr = address::encode(d.profile, &d.public_key)?;
    put(s, b"ACTIVE")?;
    if &bytes::<6>(s)? != b"ACTIVE" {
        return Err("对端尚未确认激活".into());
    }
    Ok((
        json!({"address":addr,"profile":d.profile as u8,"epoch":d.epoch,"publicKey":hex::encode(d.public_key)}),
        group,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_stream_waits_for_delayed_phone_data() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (ready, wait) = std::sync::mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(move || {
                let mut peer = TcpStream::connect(addr).unwrap();
                wait.recv().unwrap();
                thread::sleep(Duration::from_millis(50));
                peer.write_all(b"B").unwrap();
            });
            let stream = accept(listener).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            ready.send(()).unwrap();
            assert_eq!(bytes::<1>(&stream).unwrap(), *b"B");
        });
    }
}
