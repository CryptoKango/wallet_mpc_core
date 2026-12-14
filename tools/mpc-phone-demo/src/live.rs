//! Interactive development session; one USB connection carries bounded operation codes.
use crate::{
    hardware_log::{self, Outcome},
    operations::Group,
    usb,
};
use serde_json::{Value, json};
use std::{
    io::Read,
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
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
    /// `id` 为 1..6 的配置，`epoch` 为页面核对过的代次。返回手机 B 当前已激活且校验通过的原生备份明文。
    #[cfg(feature = "demo-share-view")]
    pub(crate) fn phone_package(
        &self,
        id: u8,
        epoch: u64,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let group = self
            .groups
            .get(usize::from(id.checked_sub(1).ok_or("未知配置")?))
            .ok_or("未知配置")?;
        let (stage, descriptor) = group.wallet.status().map_err(|e| e.to_string())?;
        if stage != mpc_host_sdk::Stage::Active
            || descriptor.profile as u8 != id
            || descriptor.epoch != epoch
        {
            return Err("测试分片代次已变化".into());
        }
        let blob = group.wallet.backup().map_err(|e| e.to_string())?;
        group
            .wallet
            .validate_backup(&blob, &group.credential)
            .map_err(|e| e.to_string())?;
        group
            .credential
            .view_demo_backup(&blob)
            .map_err(|e| e.to_string())
    }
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

/// `s: &TcpStream` 为已配对连接，`groups: &mut [Group]` 为按配置排列的 A 端密钥组。
/// 返回 `Result<(), String>`，正常断开为 Ok，读取、执行或回执写入失败时返回错误并结束会话。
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
        let started = Instant::now();
        let profile = usb::profile(id[0]).ok();
        let report = |outcome| {
            eprintln!(
                "{}",
                hardware_log::line(
                    profile,
                    hardware_log::operation_name(op),
                    started.elapsed(),
                    outcome
                )
            );
        };
        let row = id[0]
            .checked_sub(1)
            .and_then(|index| groups.get_mut(usize::from(index)))
            .ok_or_else(|| "未知配置".to_owned())
            .and_then(|group| group.execute(s, op).map_err(|e| e.to_string()))
            .inspect_err(|_| report(Outcome::Failed))?;
        usb::put(s, &[1]).inspect_err(|_| report(Outcome::ReplyFailed(&row)))?;
        report(Outcome::Success(&row));
    }
}

/// Format a public error with the handle lifetime flag for the Flutter caller.
pub(crate) fn error(message: String, closed: bool) -> Value {
    json!({"error":message,"closed":closed})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rebuild B's upstream objects from the displayed bytes and return the recovered group public key.
    #[cfg(feature = "demo-share-view")]
    fn restored_public(id: u8, raw: &[u8]) -> Vec<u8> {
        use k256::elliptic_curve::group::GroupEncoding;
        fn frost_public<C: frost_core::Ciphersuite>(raw: &[u8]) -> Vec<u8> {
            use frost_core::keys::{KeyPackage, PublicKeyPackage, VerifyingShare};
            let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
            let local = KeyPackage::<C>::deserialize(&raw[4..4 + len]).unwrap();
            let public = PublicKeyPackage::<C>::deserialize(&raw[4 + len..]).unwrap();
            assert!(local.identifier() == &2u16.try_into().unwrap());
            assert!(
                Some(&VerifyingShare::from(*local.signing_share()))
                    == public.verifying_shares().get(local.identifier())
            );
            assert!(local.verifying_key() == public.verifying_key());
            public.verifying_key().serialize().unwrap()
        }
        match id {
            1..=3 => {
                let share = sl_dkls23::keygen::Keyshare::from_bytes(raw).unwrap();
                assert!(share.party_id == 1 && share.threshold == 2);
                assert!(
                    k256::ProjectivePoint::GENERATOR * share.s_i() == share.big_s(share.party_id)
                );
                share.public_key().to_bytes().to_vec()
            }
            4 => frost_public::<frost_secp256k1_tr::Secp256K1Sha256TR>(raw),
            _ => frost_public::<frost_ed25519::Ed25519Sha512>(raw),
        }
    }

    #[test]
    fn six_groups_keep_their_keys_across_both_replacements() {
        let parent = tempfile::tempdir().unwrap();
        let (mut live, rows) = Live::open(parent.path(), false, 0).unwrap();
        for id in 1..=6 {
            assert!(live.command(id, 7).is_err());
            let original = &rows[id as usize - 1];
            let initial = live.command(id, 2).unwrap();
            let mut generation = initial["generationId"].clone();
            for op in [1, 2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 6, 10, 5, 6, 7, 8, 11] {
                let row = live.command(id, op).unwrap();
                assert_eq!(row["address"], original["address"]);
                assert_eq!(row["publicKey"], original["publicKey"]);
                if matches!(op, 1..=3 | 9 | 10) {
                    assert_eq!(row["shareRole"], "B");
                    assert_eq!(row["groupId"], initial["groupId"]);
                    for key in ["groupId", "generationId", "ownerPublicKey"] {
                        assert_eq!(hex::decode(row[key].as_str().unwrap()).unwrap().len(), 32);
                    }
                    assert_eq!(
                        row["ownerPublicKey"] == initial["ownerPublicKey"],
                        row["epoch"] != 3
                    );
                    if op == 9 || op == 10 {
                        assert_ne!(row["generationId"], generation);
                        generation = row["generationId"].clone();
                    }
                    assert_eq!(row["generationId"], generation);
                }
                if op == 2 || op == 3 {
                    assert_eq!(row["shareCheck"], if op == 2 { "local" } else { "pair" });
                }
                #[cfg(feature = "demo-share-view")]
                if matches!(op, 2 | 9 | 10) {
                    let epoch = row["epoch"].as_u64().unwrap();
                    assert!(live.phone_package(id, epoch - 1).is_err());
                    let raw = live.phone_package(id, epoch).unwrap();
                    assert_eq!(
                        hex::encode(restored_public(id, &raw)),
                        original["publicKey"]
                    );
                }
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
