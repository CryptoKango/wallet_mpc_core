#![cfg(unix)]
use ed25519_dalek::{Signer, SigningKey};
use mpc_host_sdk::{
    Descriptor, Diagnostics, Error, LogLevel, Permit, Profile, Role, Signature, Stage, Ticket,
    Wallet, WrappingKey, verify,
};
use rand_core::{OsRng, RngCore};
use std::{
    fs,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

#[path = "cases/faults.rs"]
mod faults;

struct Sandbox(PathBuf);
impl Sandbox {
    /// 为两个测试端点建立独立的临时目录。
    ///
    /// # 入参
    ///
    /// 无。
    ///
    /// # 返回值
    ///
    /// `Self`。负责回收独立测试目录的沙箱。
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "cndt-host-test-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Sandbox {
    /// 清理本用例生成的本地状态文件。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    ///
    /// # 返回值
    ///
    /// `()`。无返回值。
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
/// 从固定测试字节生成可复现的身份密钥。
///
/// # 入参
///
/// - `byte`（`u8`） 生成测试身份的固定字节。
///
/// # 返回值
///
/// `SigningKey`。从固定测试字节派生的 Ed25519 身份签名密钥。
fn signer(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}
/// 以指定角色、身份和封装密钥打开测试钱包。
///
/// # 入参
///
/// - `path`（`&Path`） 测试钱包的私有状态目录。
/// - `role`（`Role`） 在组内使用的逻辑角色（硬件 A 或手机 B）。
/// - `id`（`u8`） 区分测试端点身份的合成字节。
///
/// # 返回值
///
/// `Wallet`。已用测试凭据打开的钱包，打开失败时测试终止。
fn open(path: &Path, role: Role, id: u8) -> Wallet {
    Wallet::open(
        path,
        role,
        signer(id),
        WrappingKey::new([id + 32; 32]),
        signer(9).verifying_key(),
    )
    .unwrap()
}
/// 通过一对专用套接字并行执行两端调用，分别返回结果。
///
/// # 入参
///
/// - `a`（`impl FnOnce(UnixStream) -> A + Send`） 第一端在专用连接上执行的测试操作。
/// - `b`（`impl FnOnce(UnixStream) -> B`） 第二端在专用连接上执行的测试操作。
///
/// # 返回值
///
/// `(A, B)`。按 A、B 顺序返回两个参与方各自的调用结果。
fn pair<A: Send, B: Send>(
    a: impl FnOnce(UnixStream) -> A + Send,
    b: impl FnOnce(UnixStream) -> B,
) -> (A, B) {
    let (left, right) = UnixStream::pair().unwrap();
    thread::scope(|s| {
        let worker = s.spawn(|| a(left));
        let other = b(right);
        (worker.join().unwrap(), other)
    })
}
/// 将两端各自读回的备份交给提交屏障。
///
/// # 入参
///
/// - `a`（`&mut Wallet`） 硬件 A 的测试钱包。
/// - `b`（`&mut Wallet`） 手机 B 的测试钱包。
/// - `ra`（`&WrappingKey`） 硬件 A 的备份恢复凭证。
/// - `rb`（`&WrappingKey`） 手机 B 的备份恢复凭证。
///
/// # 返回值
///
/// `()`。无返回值。
fn commit(a: &mut Wallet, b: &mut Wallet, ra: &WrappingKey, rb: &WrappingKey) {
    let ba = a.backup().unwrap();
    let bb = b.backup().unwrap();
    let (a, b) = pair(|s| a.commit(s, &ba, ra), |s| b.commit(s, &bb, rb));
    a.unwrap();
    b.unwrap();
}
/// 要求双方返回相同签名，并验证修改消息后验签失败。
///
/// # 入参
///
/// - `a`（`&mut Wallet`） 硬件 A 的测试钱包。
/// - `b`（`&mut Wallet`） 手机 B 的测试钱包。
/// - `d`（`&Descriptor`） 包含组公钥、角色身份和代次的描述符。
/// - `id`（`u64`） 本次签名请求号。
/// - `msg`（`&[u8]`） 双方约定的测试签名输入。
///
/// # 返回值
///
/// `Signature`。已通过双端一致性检查及验签的公开签名。
fn sign_pair(a: &mut Wallet, b: &mut Wallet, d: &Descriptor, id: u64, msg: &[u8]) -> Signature {
    let (a, b) = pair(
        |s| a.sign(s, d.epoch, id, msg, [7; 32]),
        |s| b.sign(s, d.epoch, id, msg, [7; 32]),
    );
    let a = a.unwrap();
    assert_eq!(a, b.unwrap());
    verify(d.profile, &d.public_key, msg, &a).unwrap();
    assert!(verify(d.profile, &d.public_key, &[0; 32], &a).is_err());
    a
}
/// 按出现顺序核对方法埋点，允许其间穿插双端收发和状态提交事件。
///
/// # 入参
///
/// - `logs`（`&Diagnostics`） 本次实验端点的诊断队列。
/// - `methods`（`&[&str]`） 预期依次出现的方法名。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
fn assert_method_order(logs: &Diagnostics, methods: &[&str]) {
    let mut lines = std::iter::from_fn(|| logs.next_line(256).unwrap());
    for method in methods {
        let marker = format!("phase=Method({method})");
        assert!(lines.any(|line| line.contains(&marker)), "missing {marker}");
    }
}

/// 验证指定套件在丢失任一角色后仍可刷新、复核公钥并再次签名。
///
/// # 入参
///
/// - `profile`（`Profile`） 选择链用途和密码学套件的签名配置。
/// - `lost`（`Role`） 恢复演练中要替换的逻辑角色。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
fn lifecycle(profile: Profile, lost: Role) {
    let sandbox = Sandbox::new();
    let a_path = sandbox.0.join("a");
    let b_path = sandbox.0.join("b");
    let mut a = open(&a_path, Role::Hardware, 1);
    let mut b = open(&b_path, Role::Phone, 2);
    let permit = Permit {
        profile,
        identities: [a.identity(), b.identity()],
        challenges: [a.challenge(), b.challenge()],
        expires_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 90,
    };
    let sig = signer(9).sign(&permit.commitment().unwrap()).to_bytes();
    let ra = WrappingKey::new([61; 32]);
    let rb = WrappingKey::new([62; 32]);
    assert!(matches!(
        a.create(UnixStream::pair().unwrap().0, &permit, &[0; 64], &ra),
        Err(Error::Unauthorized)
    ));
    let logs = a.diagnostics();
    logs.set_level(LogLevel::Debug);
    let (x, y) = pair(
        |s| a.create(s, &permit, &sig, &ra),
        |s| b.create(s, &permit, &sig, &rb),
    );
    let original = x.unwrap();
    assert_eq!(original, y.unwrap());
    let uses_frost = matches!(profile, Profile::BtcTaproot | Profile::Sol | Profile::Sui);
    if uses_frost {
        assert_method_order(
            &logs,
            &[
                "frost::FirstRound::start",
                "frost::FirstRound::advance",
                "frost::SecondRound::finish",
            ],
        );
    } else {
        assert_method_order(&logs, &["dkls23::Participant::generate"]);
    }
    assert_method_order(&logs, &["Wallet::stage_key", "Store::write"]);
    logs.set_level(LogLevel::Off);
    assert!(
        a.sign(UnixStream::pair().unwrap().0, 1, 1, &[0; 32], [0; 32])
            .is_err()
    );
    let backup_a = a.backup().unwrap();
    let backup_b = b.backup().unwrap();
    for (wallet, own, other, credential, wrong) in [
        (&a, &backup_a, &backup_b, &ra, &rb),
        (&b, &backup_b, &backup_a, &rb, &ra),
    ] {
        assert_eq!(wallet.validate_backup(own, credential).unwrap(), original);
        let mut corrupt = own.clone();
        corrupt[0] ^= 1;
        for (ciphertext, key) in [(own, wrong), (&corrupt, credential), (other, wrong)] {
            assert!(matches!(
                wallet.validate_backup(ciphertext, key),
                Err(Error::Backup)
            ));
        }
        assert_eq!(
            wallet.status().unwrap(),
            (Stage::Candidate, original.clone())
        );
    }
    let backup = if lost == Role::Hardware {
        backup_a
    } else {
        backup_b
    };
    if profile == Profile::Sol {
        interrupt_commit(&mut a, &mut b, &ra, &rb);
    }
    commit(&mut a, &mut b, &ra, &rb);
    assert_eq!(a.validate_share().unwrap(), original);
    assert_eq!(b.validate_share().unwrap(), original);
    logs.set_level(LogLevel::Debug);
    let (proof_a, proof_b) = pair(|s| a.validate_pair(s, 1), |s| b.validate_pair(s, 1));
    assert_eq!(proof_a.unwrap(), proof_b.unwrap());
    let msg = if profile == Profile::Sol {
        &b"raw SOL message of arbitrary length"[..]
    } else {
        &[11; 32]
    };
    let completed = if profile == Profile::Sol {
        interrupt_result(&mut a, &mut b, &b_path, msg);
        None
    } else {
        Some(sign_pair(&mut a, &mut b, &original, 1, msg))
    };
    let (ra_sig, rb_sig) = pair(
        |s| a.reconcile_sign(s, 1, 1, msg, [7; 32]),
        |s| b.reconcile_sign(s, 1, 1, msg, [7; 32]),
    );
    let signed = ra_sig.unwrap();
    assert_eq!(rb_sig.unwrap(), signed);
    if let Some(previous) = completed {
        assert_eq!(previous, signed);
    }
    drop(a);
    drop(b);
    let mut a = open(&a_path, Role::Hardware, 1);
    let mut b = open(&b_path, Role::Phone, 2);
    assert_eq!(signed, sign_pair(&mut a, &mut b, &original, 1, msg));
    assert!(matches!(
        a.sign(UnixStream::pair().unwrap().0, 1, 1, &[12; 32], [7; 32]),
        Err(Error::Conflict)
    ));
    let mut survivor = if lost == Role::Hardware {
        drop(a);
        b
    } else {
        drop(b);
        a
    };
    fs::remove_dir_all(if lost == Role::Hardware {
        &a_path
    } else {
        &b_path
    })
    .unwrap();
    let mut replacement = open(&sandbox.0.join("replacement"), lost, 3);
    let ticket = survivor
        .authorize_recovery(1, replacement.identity(), replacement.challenge())
        .unwrap();
    assert_eq!(survivor.status().unwrap().0, Stage::Recovering);
    let ticket = Ticket::from_bytes(&ticket.to_bytes().unwrap()).unwrap();
    assert!(
        replacement
            .import_recovery(&ticket, &backup, &WrappingKey::new([99; 32]))
            .is_err()
    );
    let mut forged = ticket.clone();
    forged.signature[0] ^= 1;
    assert!(matches!(
        replacement.import_recovery(&forged, &backup, &ra),
        Err(Error::Unauthorized)
    ));
    let mut corrupt = backup.clone();
    corrupt[30] ^= 1;
    let credential = if lost == Role::Hardware { &ra } else { &rb };
    assert!(
        replacement
            .import_recovery(&ticket, &corrupt, credential)
            .is_err()
    );
    replacement
        .import_recovery(&ticket, &backup, credential)
        .unwrap();
    assert!(
        replacement
            .sign(UnixStream::pair().unwrap().0, 1, 2, msg, [7; 32])
            .is_err()
    );
    let new_key = WrappingKey::new([90; 32]);
    let survivor_key = if lost == Role::Hardware { &rb } else { &ra };
    let (x, y) = pair(
        |s| survivor.refresh_recovery(s, survivor_key),
        |s| replacement.refresh_recovery(s, &new_key),
    );
    let next = x.unwrap();
    assert_eq!(next, y.unwrap());
    assert_eq!(next.epoch, 2);
    assert_eq!(original.group, next.group);
    assert_eq!(original.public_key, next.public_key);
    assert_ne!(original.generation, next.generation);
    assert!(
        replacement
            .commit(UnixStream::pair().unwrap().0, &backup, credential)
            .is_err()
    );
    commit(&mut survivor, &mut replacement, survivor_key, &new_key);
    sign_pair(&mut survivor, &mut replacement, &next, 2, msg);
    assert!(
        replacement
            .sign(UnixStream::pair().unwrap().0, 1, 3, msg, [7; 32])
            .is_err()
    );
}
/// 模拟 EVM 钱包丢失U 盾，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn dkls_evm_recovers_hardware() {
    lifecycle(Profile::Evm, Role::Hardware)
}
/// 模拟 TRON 钱包丢失手机，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn dkls_tron_recovers_phone() {
    lifecycle(Profile::Tron, Role::Phone)
}
/// 模拟 BTC 钱包丢失手机，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn dkls_btc_recovers_phone() {
    lifecycle(Profile::BtcEcdsa, Role::Phone)
}
/// 模拟 TAPROOT 钱包丢失U 盾，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn frost_taproot_recovers_hardware() {
    lifecycle(Profile::BtcTaproot, Role::Hardware)
}
/// 模拟 TAPROOT 钱包丢失手机，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn frost_taproot_recovers_phone() {
    lifecycle(Profile::BtcTaproot, Role::Phone)
}
/// 模拟 SOL 钱包丢失U 盾，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn frost_sol_recovers_hardware() {
    lifecycle(Profile::Sol, Role::Hardware)
}
/// 模拟 SUI 钱包丢失手机，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn frost_sui_recovers_phone() {
    lifecycle(Profile::Sui, Role::Phone)
}

/// 模拟 EVM 钱包丢失手机，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn dkls_evm_recovers_phone() {
    lifecycle(Profile::Evm, Role::Phone);
}
/// 模拟 TRON 钱包丢失U 盾，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn dkls_tron_recovers_hardware() {
    lifecycle(Profile::Tron, Role::Hardware);
}
/// 模拟 BTC 钱包丢失U 盾，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn dkls_btc_recovers_hardware() {
    lifecycle(Profile::BtcEcdsa, Role::Hardware);
}
/// 模拟 SOL 钱包丢失手机，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn frost_sol_recovers_phone() {
    lifecycle(Profile::Sol, Role::Phone);
}
/// 模拟 SUI 钱包丢失U 盾，验证 R1 之后原组公钥仍可验签。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn frost_sui_recovers_hardware() {
    lifecycle(Profile::Sui, Role::Hardware);
}

// Proxy a single direction of a real exchange; the other direction is transparent.
/// 在双端之间插入受控转发器，按测试指定位置截断消息。
///
/// # 入参
///
/// - `first`（`impl FnOnce(UnixStream) -> A + Send`） 第一端在专用连接上执行的测试操作。
/// - `second`（`impl FnOnce(UnixStream) -> B`） 第二端在专用连接上执行的测试操作。
/// - `forward`（`impl FnMut(usize, &[u8]) -> bool + Send`） 根据帧序号与内容决定是否转发的测试回调。
///
/// # 返回值
///
/// `(A, B)`。按 first、second 顺序返回经测试代理连接的双方结果。
fn proxy<A: Send, B>(
    first: impl FnOnce(UnixStream) -> A + Send,
    second: impl FnOnce(UnixStream) -> B,
    mut forward: impl FnMut(usize, &[u8]) -> bool + Send,
) -> (A, B) {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    let (local, left) = UnixStream::pair().unwrap();
    let (right, remote) = UnixStream::pair().unwrap();
    let mut reader = left.try_clone().unwrap();
    let mut writer = right.try_clone().unwrap();
    thread::scope(|scope| {
        scope.spawn(move || {
            let mut index = 0;
            loop {
                let mut header = [0; 4];
                if reader.read_exact(&mut header).is_err() {
                    break;
                }
                let n = u32::from_be_bytes(header) as usize;
                assert!(n <= 512 * 1024);
                let mut data = vec![0; n];
                if reader.read_exact(&mut data).is_err() {
                    break;
                }
                index += 1;
                if forward(index, &data)
                    && writer
                        .write_all(&header)
                        .and_then(|_| writer.write_all(&data))
                        .is_err()
                {
                    break;
                }
            }
            let _ = writer.shutdown(Shutdown::Write);
        });
        scope.spawn(move || {
            let (mut rd, mut wr) = (right, left);
            let _ = std::io::copy(&mut rd, &mut wr);
            let _ = wr.shutdown(Shutdown::Write);
        });
        let worker = scope.spawn(|| first(local));
        let second = second(remote);
        (worker.join().unwrap(), second)
    })
}

/// 截断准备回执，验证双方重试提交后均进入活动状态。
///
/// # 入参
///
/// - `a`（`&mut Wallet`） 硬件 A 的测试钱包。
/// - `b`（`&mut Wallet`） 手机 B 的测试钱包。
/// - `ra`（`&WrappingKey`） 硬件 A 的备份恢复凭证。
/// - `rb`（`&WrappingKey`） 手机 B 的备份恢复凭证。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
fn interrupt_commit(a: &mut Wallet, b: &mut Wallet, ra: &WrappingKey, rb: &WrappingKey) {
    let ba = a.backup().unwrap();
    let bb = b.backup().unwrap();
    // B misses A's persisted prepare acknowledgement. A can already commit.
    let (x, y) = proxy(
        |s| a.commit(s, &ba, ra),
        |s| b.commit(s, &bb, rb),
        |index, _| index != 4,
    );
    assert!(x.is_err() && y.is_err());
    assert_eq!(a.status().unwrap().0, Stage::Active);
    assert_eq!(b.status().unwrap().0, Stage::Prepared);
}

/// 在占位提交后注入结果写入故障，验证能用对端已签结果对账。
///
/// # 入参
///
/// - `a`（`&mut Wallet`） 硬件 A 的测试钱包。
/// - `b`（`&mut Wallet`） 手机 B 的测试钱包。
/// - `b_path`（`&Path`） 手机测试端点的状态目录。
/// - `msg`（`&[u8]`） 双方约定的测试签名输入。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
fn interrupt_result(a: &mut Wallet, b: &mut Wallet, b_path: &Path, msg: &[u8]) {
    let fault = b_path.join("group.pending");
    // Once B has durably reserved, prevent only its subsequent atomic result write.
    let (y, x) = proxy(
        |s| b.sign(s, 1, 1, msg, [7; 32]),
        |s| a.sign(s, 1, 1, msg, [7; 32]),
        |_, data| {
            if data == b"reserved" {
                fs::create_dir(&fault).unwrap();
            }
            true
        },
    );
    assert!(x.is_err() && matches!(y, Err(Error::Storage(_))));
    fs::remove_dir(fault).unwrap();
    assert!(matches!(
        b.sign(UnixStream::pair().unwrap().0, 1, 1, msg, [7; 32]),
        Err(Error::Conflict)
    ));
}

/// 让对端停在握手阶段，验证可并发读取进度并观察断连的错误类别。
///
/// # 入参
///
/// 无。
///
/// # 返回值
///
/// `()`。无返回值；断言失败时测试失败。
#[test]
fn read_progress_while_create_is_waiting_for_peer() {
    use mpc_host_sdk::LogLevel;
    use std::io::Read;

    let sandbox = Sandbox::new();
    let mut a = open(&sandbox.0.join("a"), Role::Hardware, 1);
    let b = open(&sandbox.0.join("b"), Role::Phone, 2);
    let permit = Permit {
        profile: Profile::BtcTaproot,
        identities: [a.identity(), b.identity()],
        challenges: [a.challenge(), b.challenge()],
        expires_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 90,
    };
    let signature = signer(9).sign(&permit.commitment().unwrap()).to_bytes();
    let logs = a.diagnostics();
    logs.set_level(LogLevel::Debug);
    let (socket, mut stalled_peer) = UnixStream::pair().unwrap();
    let worker =
        thread::spawn(move || a.create(socket, &permit, &signature, &WrappingKey::new([61; 32])));
    // Wait for the challenge frame's header. The worker cannot finish its handshake.
    let mut header = [0; 4];
    stalled_peer
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    stalled_peer.read_exact(&mut header).unwrap();
    let mut lines = Vec::new();
    while let Some(line) = logs.next_line(256).unwrap() {
        lines.push(line);
    }
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with("role=hardware op=Create phase=AuthenticatingPeer"))
    );
    drop(stalled_peer);
    assert!(worker.join().unwrap().is_err());
    while let Some(line) = logs.next_line(256).unwrap() {
        lines.push(line);
    }
    assert!(lines.last().unwrap().contains("op=Create phase=Failed(Io)"));
    assert_eq!(b.diagnostics().next_line(0), Ok(None));
}
