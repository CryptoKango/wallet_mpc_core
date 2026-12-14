use crate::{
    Sandbox, commit, interrupt_commit, interrupt_result, open, pair, proxy, sign_pair, signer,
};
use ed25519_dalek::Signer;
use mpc_host_sdk::{Descriptor, Error, Permit, Profile, Role, Stage, Wallet, WrappingKey};
use std::{
    fs,
    os::unix::net::UnixStream,
    path::PathBuf,
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

struct Pair {
    dir: Sandbox,
    a: Wallet,
    b: Wallet,
    ra: WrappingKey,
    rb: WrappingKey,
}
impl Pair {
    /// 无入参。返回尚未创建钱包的两个独立测试端点。
    fn new() -> Self {
        let dir = Sandbox::new();
        let a = open(&dir.0.join("a"), Role::Hardware, 1);
        let b = open(&dir.0.join("b"), Role::Phone, 2);
        Self {
            dir,
            a,
            b,
            ra: WrappingKey::new([61; 32]),
            rb: WrappingKey::new([62; 32]),
        }
    }
    /// &mut self 为双端夹具。签发新许可并返回 A、B 各自创建结果。
    fn create(&mut self) -> (Result<Descriptor, Error>, Result<Descriptor, Error>) {
        let p = Permit {
            profile: Profile::Sol,
            identities: [self.a.identity(), self.b.identity()],
            challenges: [self.a.challenge(), self.b.challenge()],
            expires_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 120,
        };
        let sig = signer(9).sign(&p.commitment().unwrap()).to_bytes();
        pair(
            |s| self.a.create(s, &p, &sig, &self.ra),
            |s| self.b.create(s, &p, &sig, &self.rb),
        )
    }
    /// 无入参。返回已激活的两端夹具和一致的描述符。
    fn active() -> (Self, Descriptor) {
        let mut p = Self::new();
        let (a, b) = p.create();
        let d = a.unwrap();
        assert_eq!(d, b.unwrap());
        commit(&mut p.a, &mut p.b, &p.ra, &p.rb);
        (p, d)
    }
}

/// 无入参。断言打开后的端点跟随已锁目录而不跟随路径替换，返回 ()。
#[test]
fn locked_directory_survives_path_replacement() {
    let (p, d) = Pair::active();
    let original = p.dir.0.join("a");
    fs::rename(&original, p.dir.0.join("moved")).unwrap();
    fs::create_dir(&original).unwrap();
    assert_eq!(p.a.validate_share().unwrap(), d);
    assert!(open(&original, Role::Hardware, 1).status().is_err());
}

/// 无入参。断言本机密钥错误无法重开候选，返回 ()。
#[test]
fn invalid_device_key_fails_before_activation() {
    let mut p = Pair::new();
    let (a, b) = p.create();
    assert_eq!(a.unwrap(), b.unwrap());
    drop(p.a);
    let path = p.dir.0.join("a");
    assert!(matches!(
        Wallet::open(
            &path,
            Role::Hardware,
            signer(1),
            WrappingKey::new([222; 32]),
            signer(9).verifying_key()
        ),
        Err(Error::DeviceKey)
    ));
    assert_eq!(
        open(&path, Role::Hardware, 1).status().unwrap().0,
        Stage::Candidate
    );
}

/// 无入参。断言句柄拒绝在其生命周期内被替换成旧的有效签名记录，返回 ()。
#[test]
fn live_record_rollback_is_rejected() {
    let mut p = Pair::new();
    let (a, b) = p.create();
    assert_eq!(a.unwrap(), b.unwrap());
    let path = p.dir.0.join("a/group.v1");
    let old = fs::read(&path).unwrap();
    commit(&mut p.a, &mut p.b, &p.ra, &p.rb);
    fs::write(path, old).unwrap();
    assert!(matches!(p.a.status(), Err(Error::Conflict)));
}

/// 无入参。验证存活端重新审批、重启、旧票据失效和替换后签名，返回 ()。
#[test]
fn replace_recovery_is_conditional_and_durable() {
    let (mut p, original) = Pair::active();
    let mut first = open(&p.dir.0.join("first"), Role::Phone, 3);
    let mut next = open(&p.dir.0.join("next"), Role::Phone, 4);
    let backup = p.b.backup().unwrap();
    let old =
        p.a.authorize_recovery(1, first.identity(), first.challenge())
            .unwrap();
    let id = p.a.recovery_id().unwrap();
    assert!(first.import_recovery(&old, &backup, &p.ra).is_err());
    assert!(
        p.a.authorize_recovery(1, next.identity(), next.challenge())
            .is_err()
    );
    assert!(
        p.a.replace_recovery(1, [0; 32], next.identity(), next.challenge())
            .is_err()
    );
    let ticket =
        p.a.replace_recovery(1, id, next.identity(), next.challenge())
            .unwrap();
    drop(p.a);
    p.a = open(&p.dir.0.join("a"), Role::Hardware, 1);
    let current = p.a.recovery_id().unwrap();
    assert_ne!(id, current);
    assert!(
        p.a.replace_recovery(1, current, old.replacement, old.challenge)
            .is_err()
    );
    // A superseded ticket may still decrypt its own backup offline, but cannot refresh.
    first.import_recovery(&old, &backup, &p.rb).unwrap();
    let (x, y) = pair(
        |s| p.a.refresh_recovery(s, &p.ra),
        |s| first.refresh_recovery(s, &p.rb),
    );
    assert!(x.is_err() && y.is_err());
    next.import_recovery(&ticket, &backup, &p.rb).unwrap();
    assert!(next.recovery_id().is_err());
    let (x, y) = pair(
        |s| p.a.refresh_recovery(s, &p.ra),
        |s| next.refresh_recovery(s, &p.rb),
    );
    let updated = x.unwrap();
    assert_eq!(updated, y.unwrap());
    assert_eq!(original.public_key, updated.public_key);
    assert!(
        p.a.replace_recovery(2, current, old.replacement, old.challenge)
            .is_err()
    );
    commit(&mut p.a, &mut next, &p.ra, &p.rb);
    sign_pair(&mut p.a, &mut next, &updated, 1, b"after replacement");
}

/// 无入参。验证结果写入失败后，重启和新请求均不能覆盖原记录，返回 ()。
#[test]
fn pending_result_blocks_new_sign_until_reconciled() {
    use mpc_host_sdk::SignPhase;
    let (mut p, d) = Pair::active();
    let msg = b"pending";
    interrupt_result(&mut p.a, &mut p.b, &p.dir.0.join("b"), msg);
    drop(p.b);
    p.b = open(&p.dir.0.join("b"), Role::Phone, 2);
    assert_eq!(p.a.sign_status(1).unwrap(), Some((1, SignPhase::Stored)));
    assert_eq!(p.b.sign_status(1).unwrap(), Some((1, SignPhase::Reserved)));
    for wallet in [&mut p.a, &mut p.b] {
        assert!(matches!(
            wallet.sign(UnixStream::pair().unwrap().0, 1, 2, b"next", [7; 32]),
            Err(Error::Pending)
        ));
    }
    let (x, y) = pair(
        |s| p.a.abandon_sign(s, 1, 1, msg, [7; 32]),
        |s| p.b.abandon_sign(s, 1, 1, msg, [7; 32]),
    );
    assert!(x.is_err() && y.is_err());
    let (x, y) = pair(
        |s| p.a.reconcile_sign(s, 1, 1, msg, [7; 32]),
        |s| p.b.reconcile_sign(s, 1, 1, msg, [7; 32]),
    );
    assert_eq!(x.unwrap(), y.unwrap());
    sign_pair(&mut p.a, &mut p.b, &d, 2, b"next");
}

/// 无入参。发生单端占位时允许双方显式封存，禁止复用原请求号，返回 ()。
#[test]
fn one_reservation_can_be_retired_but_never_replayed() {
    let (mut p, d) = Pair::active();
    let fault = p.dir.0.join("b/group.pending");
    fs::create_dir(&fault).unwrap();
    let (x, y) = pair(
        |s| p.a.sign(s, 1, 1, b"test", [7; 32]),
        |s| p.b.sign(s, 1, 1, b"test", [7; 32]),
    );
    assert!(x.is_err() && y.is_err());
    fs::remove_dir(fault).unwrap();
    assert!(p.a.sign_status(1).unwrap().is_some());
    assert_eq!(p.b.sign_status(1).unwrap(), None);
    let (x, y) = pair(
        |s| p.a.abandon_sign(s, 1, 1, b"test", [7; 32]),
        |s| p.b.abandon_sign(s, 1, 1, b"test", [7; 32]),
    );
    x.unwrap();
    y.unwrap();
    for wallet in [&mut p.a, &mut p.b] {
        assert_eq!(
            wallet.sign_status(1).unwrap(),
            Some((1, mpc_host_sdk::SignPhase::Abandoned))
        );
        assert!(matches!(
            wallet.sign(UnixStream::pair().unwrap().0, 1, 1, b"test", [7; 32]),
            Err(Error::Conflict)
        ));
    }
    sign_pair(&mut p.a, &mut p.b, &d, 2, b"next");
}

/// 无入参。单端落盘失败时双方都不得报告成功，显式中止后须用新许可，返回 ()。
#[test]
fn failed_dkg_write_requires_explicit_abort() {
    let mut p = Pair::new();
    let fault = p.dir.0.join("b/group.pending");
    fs::create_dir(&fault).unwrap();
    let (x, y) = p.create();
    assert!(x.is_err() && matches!(y, Err(Error::Storage(_))));
    fs::remove_dir(fault).unwrap();
    drop(p.a);
    p.a = open(&p.dir.0.join("a"), Role::Hardware, 1);
    let (stage, d) = p.a.status().unwrap();
    assert_eq!(stage, Stage::Candidate);
    assert!(p.a.abort_creation([0; 32]).is_err());
    let old = p.a.challenge();
    p.a.abort_creation(d.generation).unwrap();
    assert_ne!(p.a.challenge(), old);
    p.a.abort_creation(d.generation).unwrap();
    assert!(p.a.backup().is_err() && p.a.validate_share().is_err());
    drop(p.a);
    p.a = open(&p.dir.0.join("a"), Role::Hardware, 1);
    assert_eq!(p.a.status().unwrap().0, Stage::Aborted);
    let (x, y) = p.create();
    let new = x.unwrap();
    assert_eq!(new, y.unwrap());
    assert_ne!(new.group, d.group);
    interrupt_commit(&mut p.a, &mut p.b, &p.ra, &p.rb);
    assert!(p.a.abort_creation(new.generation).is_err());
    assert!(p.b.abort_creation(new.generation).is_err());
    commit(&mut p.a, &mut p.b, &p.ra, &p.rb);
}

/// 无入参。断言总时限可以中断等待对端的操作，返回 ()。
#[test]
fn deadline_is_bounded() {
    let (mut p, _) = Pair::active();
    assert!(p.a.set_timeout_ms(0).is_err());
    p.a.set_timeout_ms(65).unwrap();
    let (stream, _peer) = UnixStream::pair().unwrap();
    assert!(matches!(p.a.validate_pair(stream, 1), Err(Error::Timeout)));
    assert_eq!(p.a.status().unwrap().0, Stage::Active);
}

/// 无入参。验证并发取消唤醒等待线程，且不会影响后续的会话，返回 ()。
#[test]
fn cancellation_is_scoped_to_current_operation() {
    use std::io::Read;
    let (mut p, d) = Pair::active();
    let control = p.a.session_control();
    assert!(!control.cancel().unwrap());
    let (stream, mut peer) = UnixStream::pair().unwrap();
    thread::scope(|scope| {
        let worker = scope.spawn(|| p.a.validate_pair(stream, 1));
        peer.read_exact(&mut [0; 4]).unwrap();
        assert!(control.cancel().unwrap());
        assert!(matches!(worker.join().unwrap(), Err(Error::Cancelled)));
    });
    assert!(!control.cancel().unwrap());
    sign_pair(&mut p.a, &mut p.b, &d, 1, b"fresh");
}

/// 无入参。双方进入提交协议后即使本端 Prepare 写入失败也禁止单端中止，返回 ()。
#[test]
fn commit_interruption_disables_aborting_candidate() {
    let mut p = Pair::new();
    let (x, y) = p.create();
    let d = x.unwrap();
    assert_eq!(d, y.unwrap());
    let ba = p.a.backup().unwrap();
    let bb = p.b.backup().unwrap();
    let path = p.dir.0.join("b/group.v1");
    drop(p.b);
    p.b = Wallet::open_with_storage(
        Box::new(FailPrepare {
            path,
            attempt: Default::default(),
        }),
        Role::Phone,
        signer(2),
        WrappingKey::new([34; 32]),
        signer(9).verifying_key(),
    )
    .unwrap();
    let (x, y) = pair(|s| p.b.commit(s, &bb, &p.rb), |s| p.a.commit(s, &ba, &p.ra));
    assert!(matches!(x, Err(Error::Storage(_))) && y.is_err());
    drop(p.b);
    p.b = open(&p.dir.0.join("b"), Role::Phone, 2);
    assert_eq!(p.b.status().unwrap().0, Stage::Candidate);
    assert_eq!(p.a.status().unwrap().0, Stage::Prepared);
    assert!(p.b.abort_creation(d.generation).is_err());
    commit(&mut p.a, &mut p.b, &p.ra, &p.rb);
}
struct FailPrepare {
    path: PathBuf,
    attempt: std::sync::atomic::AtomicUsize,
}
impl mpc_host_sdk::EndpointStorage for FailPrepare {
    /// &self 指向已有测试记录。limit（usize）为上限，返回记录或读取错误。
    fn load(&self, limit: usize) -> std::io::Result<Option<Vec<u8>>> {
        let data = fs::read(&self.path)?;
        assert!(data.len() <= limit);
        Ok(Some(data))
    }
    /// &self 为故障注入器，record 为签名记录字节。第一次写入成功，第二次返回模拟错误。
    fn save(&self, record: &[u8]) -> std::io::Result<()> {
        if self
            .attempt
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            == 1
        {
            return Err(std::io::Error::other("simulated prepare failure"));
        }
        fs::write(&self.path, record)
    }
}

/// 无入参。双方结果均未持久化时不会自动释放请求号，返回 ()。
#[test]
fn interrupted_backend_requires_explicit_retirement() {
    let (mut p, d) = Pair::active();
    let (x, y) = proxy(
        |s| p.a.sign(s, 1, 1, b"lost", [7; 32]),
        |s| p.b.sign(s, 1, 1, b"lost", [7; 32]),
        |index, _| index != 3,
    );
    assert!(x.is_err() && y.is_err());
    for wallet in [&p.a, &p.b] {
        assert_eq!(
            wallet.sign_status(1).unwrap(),
            Some((1, mpc_host_sdk::SignPhase::Reserved))
        );
    }
    let (x, y) = pair(
        |s| p.a.reconcile_sign(s, 1, 1, b"lost", [7; 32]),
        |s| p.b.reconcile_sign(s, 1, 1, b"lost", [7; 32]),
    );
    assert!(x.is_err() && y.is_err());
    let (x, y) = pair(
        |s| p.a.abandon_sign(s, 1, 1, b"lost", [7; 32]),
        |s| p.b.abandon_sign(s, 1, 1, b"lost", [7; 32]),
    );
    x.unwrap();
    y.unwrap();
    sign_pair(&mut p.a, &mut p.b, &d, 2, b"next");
}
