use mpc_host_sdk::{
    Descriptor, Error, Permit, Profile, Signature, Stage, Ticket, Wallet, WrappingKey,
};
use std::os::{
    fd::{FromRawFd, OwnedFd},
    unix::net::UnixStream,
};

pub const CNDT_HOST_CHALLENGE: u32 = 1;
pub const CNDT_HOST_CREATE: u32 = 2;
pub const CNDT_HOST_BACKUP: u32 = 3;
pub const CNDT_HOST_COMMIT: u32 = 4;
pub const CNDT_HOST_STATUS: u32 = 5;
pub const CNDT_HOST_VALIDATE: u32 = 6;
pub const CNDT_HOST_SIGN: u32 = 7;
pub const CNDT_HOST_AUTHORIZE_RECOVERY: u32 = 8;
pub const CNDT_HOST_IMPORT_RECOVERY: u32 = 9;
pub const CNDT_HOST_REFRESH_RECOVERY: u32 = 10;
pub const CNDT_HOST_RECONCILE_SIGN: u32 = 11;
pub const CNDT_HOST_VALIDATE_PAIR: u32 = 12;
pub const CNDT_HOST_VALIDATE_BACKUP: u32 = 13;
pub const CNDT_HOST_RECOVERY_ID: u32 = 14;
pub const CNDT_HOST_REPLACE_RECOVERY: u32 = 15;
pub const CNDT_HOST_SIGN_STATUS: u32 = 16;
pub const CNDT_HOST_ABANDON_SIGN: u32 = 17;
pub const CNDT_HOST_ABORT_CREATION: u32 = 18;
pub const CNDT_HOST_STAGE_ABORTED: u8 = 5;
pub const CNDT_HOST_SIGN_RESERVED: u8 = 1;
pub const CNDT_HOST_SIGN_STORED: u8 = 2;
pub const CNDT_HOST_SIGN_COMPLETED: u8 = 3;
pub const CNDT_HOST_SIGN_ABANDONED: u8 = 4;

pub(crate) struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    /// 消费固定长度的前缀，输入不足时拒绝本条命令。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<[u8; N], Error>`。成功返回读出的 N 个字节并推进游标，剩余输入不足返回 Invalid。
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (prefix, rest) = self.0.split_at_checked(N).ok_or(Error::Invalid)?;
        self.0 = rest;
        prefix.try_into().map_err(|_| Error::Invalid)
    }
    /// 消费并解码一个大端 64 位无符号整数。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<u64, Error>`。成功返回大端解码的整数，输入不足 8 字节返回 Invalid。
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    /// 确认当前请求已恰好读完，拒绝尾随字节。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<(), Error>`。已读完返回 Ok(())，存在尾随字节返回 Invalid。
    fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
    /// 按字段顺序读取创建许可，签名和有效期校验由钱包执行。
    ///
    /// # 入参
    ///
    /// - `&mut self` 独占借用当前实例。
    ///
    /// # 返回值
    ///
    /// `Result<Permit, Error>`。成功返回解析后的许可表单；缺字段或未知配置返回 Invalid。
    pub(crate) fn permit(&mut self) -> Result<Permit, Error> {
        Ok(Permit {
            profile: profile(self.array::<1>()?[0])?,
            identities: [self.array()?, self.array()?],
            challenges: [self.array()?, self.array()?],
            expires_unix: self.u64()?,
        })
    }
}
/// 把主机 ABI 配置编号转换为已知签名配置。
///
/// # 入参
///
/// - `p`（`u8`） 主机 ABI 的链签名配置编号。
///
/// # 返回值
///
/// `Result<Profile, Error>`。成功返回对应的主机签名配置，未知编号返回 Invalid。
pub(crate) fn profile(p: u8) -> Result<Profile, Error> {
    match p {
        CNDT_HOST_PROFILE_EVM => Ok(Profile::Evm),
        CNDT_HOST_PROFILE_TRON => Ok(Profile::Tron),
        CNDT_HOST_PROFILE_BTC_ECDSA => Ok(Profile::BtcEcdsa),
        CNDT_HOST_PROFILE_BTC_TAPROOT => Ok(Profile::BtcTaproot),
        CNDT_HOST_PROFILE_SOL => Ok(Profile::Sol),
        CNDT_HOST_PROFILE_SUI => Ok(Profile::Sui),
        _ => Err(Error::Invalid),
    }
}
/// 复制调用方的文件描述符并确认对端已连接，原描述符仍由宿主持有。
///
/// # 入参
///
/// - `fd`（`i32`） 双端操作使用的已连接 Unix 流描述符，调用方保留所有权。
///
/// # 返回值
///
/// `Result<UnixStream, Error>`。成功返回拥有重复描述符的 Unix 流；无效或未连接的描述符返回 IO 错误。
fn channel(fd: i32) -> Result<UnixStream, Error> {
    // SAFETY: fcntl returns an error for an invalid fd and creates a new owned fd on success.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: this is the new descriptor just returned by fcntl.
    let socket = UnixStream::from(unsafe { OwnedFd::from_raw_fd(dup) });
    socket.peer_addr()?;
    Ok(socket)
}
/// 按主机字节契约写出密钥组的公开描述符。
///
/// # 入参
///
/// - `d`（`&Descriptor`） 包含组公钥、角色身份和代次的描述符。
///
/// # 返回值
///
/// `Vec<u8>`。按主机 ABI 顺序拼接的公开描述符字节。
fn descriptor(d: &Descriptor) -> Vec<u8> {
    let mut data = vec![d.profile as u8];
    data.extend(d.epoch.to_be_bytes());
    data.extend(d.group);
    data.extend(d.generation);
    for id in d.identities {
        data.extend(id);
    }
    data.extend(&d.public_key);
    data
}
/// 将紧凑签名与恢复编号封装为主机 ABI 的公开签名结果。
///
/// # 入参
///
/// - `s`（`Signature`） 待编码的公开签名结果。
///
/// # 返回值
///
/// `Vec<u8>`。64 字节签名加 1 字节恢复编号；无恢复编号时尾字节为 255。
pub(crate) fn signature_bytes(s: Signature) -> Vec<u8> {
    let mut v = s.bytes;
    v.push(s.recovery_id.unwrap_or(255));
    v
}
/// 解析一条同步原生命令，将校验过的字段交给对应的钱包操作。
///
/// # 入参
///
/// - `wallet`（`&mut Wallet`） 执行本次命令的本端钱包。
/// - `op`（`u32`） 主机 ABI 的命令编号。
/// - `fd`（`i32`） 双端操作使用的已连接 Unix 流描述符，调用方保留所有权；本地命令可传 -1。
/// - `bytes`（`&[u8]`） 按命令布局编码的完整请求数据域。
///
/// # 返回值
///
/// `Result<Vec<u8>, Error>`。成功返回命令输出，无输出命令返回空向量；命令解析或钱包操作失败返回对应错误。
pub(crate) fn execute(
    wallet: &mut Wallet,
    op: u32,
    fd: i32,
    bytes: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut r = Reader(bytes);
    match op {
        CNDT_HOST_CHALLENGE => {
            r.end()?;
            Ok([wallet.identity(), wallet.challenge()].concat())
        }
        CNDT_HOST_CREATE => {
            let permit = r.permit()?;
            let signature = r.array()?;
            let credential = WrappingKey::new(r.array()?);
            r.end()?;
            Ok(descriptor(&wallet.create(
                channel(fd)?,
                &permit,
                &signature,
                &credential,
            )?))
        }
        CNDT_HOST_BACKUP => {
            r.end()?;
            wallet.backup()
        }
        CNDT_HOST_COMMIT => {
            let key = WrappingKey::new(r.array()?);
            wallet.commit(channel(fd)?, r.0, &key)?;
            Ok(Vec::new())
        }
        CNDT_HOST_STATUS => {
            r.end()?;
            let (stage, d) = wallet.status()?;
            let mut out = vec![match stage {
                Stage::Candidate => 1,
                Stage::Prepared => 2,
                Stage::Active => 3,
                Stage::Recovering => 4,
                Stage::Aborted => CNDT_HOST_STAGE_ABORTED,
            }];
            out.extend(descriptor(&d));
            Ok(out)
        }
        CNDT_HOST_VALIDATE_BACKUP => {
            let key = WrappingKey::new(r.array()?);
            Ok(descriptor(&wallet.validate_backup(r.0, &key)?))
        }
        CNDT_HOST_VALIDATE_PAIR => {
            let epoch = r.u64()?;
            r.end()?;
            Ok(descriptor(&wallet.validate_pair(channel(fd)?, epoch)?))
        }
        CNDT_HOST_VALIDATE => {
            r.end()?;
            Ok(descriptor(&wallet.validate_share()?))
        }
        CNDT_HOST_RECOVERY_ID => {
            r.end()?;
            Ok(wallet.recovery_id()?.to_vec())
        }
        CNDT_HOST_REPLACE_RECOVERY => {
            let epoch = r.u64()?;
            let old = r.array()?;
            let new = r.array()?;
            let challenge = r.array()?;
            r.end()?;
            wallet
                .replace_recovery(epoch, old, new, challenge)?
                .to_bytes()
        }
        CNDT_HOST_ABORT_CREATION => {
            let generation = r.array()?;
            r.end()?;
            wallet.abort_creation(generation)?;
            Ok(Vec::new())
        }
        CNDT_HOST_SIGN_STATUS => {
            let epoch = r.u64()?;
            r.end()?;
            let mut out = vec![0; 9];
            if let Some((id, phase)) = wallet.sign_status(epoch)? {
                out[0] = phase as u8;
                out[1..].copy_from_slice(&id.to_be_bytes());
            }
            Ok(out)
        }
        CNDT_HOST_SIGN | CNDT_HOST_RECONCILE_SIGN | CNDT_HOST_ABANDON_SIGN => {
            let epoch = r.u64()?;
            let id = r.u64()?;
            let context = r.array()?;
            let pipe = channel(fd)?;
            if op == CNDT_HOST_ABANDON_SIGN {
                wallet.abandon_sign(pipe, epoch, id, r.0, context)?;
                return Ok(Vec::new());
            }
            let sig = if op == CNDT_HOST_SIGN {
                wallet.sign(pipe, epoch, id, r.0, context)?
            } else {
                wallet.reconcile_sign(pipe, epoch, id, r.0, context)?
            };
            Ok(signature_bytes(sig))
        }
        CNDT_HOST_AUTHORIZE_RECOVERY => {
            let epoch = r.u64()?;
            let replacement = r.array()?;
            let challenge = r.array()?;
            r.end()?;
            wallet
                .authorize_recovery(epoch, replacement, challenge)?
                .to_bytes()
        }
        CNDT_HOST_IMPORT_RECOVERY => {
            let key = WrappingKey::new(r.array()?);
            let len = u32::from_be_bytes(r.array()?) as usize;
            let (t, b) = r.0.split_at_checked(len).ok_or(Error::Invalid)?;
            wallet.import_recovery(&Ticket::from_bytes(t)?, b, &key)?;
            Ok(Vec::new())
        }
        CNDT_HOST_REFRESH_RECOVERY => {
            let key = WrappingKey::new(r.array()?);
            r.end()?;
            Ok(descriptor(&wallet.refresh_recovery(channel(fd)?, &key)?))
        }
        _ => Err(Error::Invalid),
    }
}
pub const CNDT_HOST_PROFILE_EVM: u8 = 1;
pub const CNDT_HOST_PROFILE_TRON: u8 = 2;
pub const CNDT_HOST_PROFILE_BTC_ECDSA: u8 = 3;
pub const CNDT_HOST_PROFILE_BTC_TAPROOT: u8 = 4;
pub const CNDT_HOST_PROFILE_SOL: u8 = 5;
pub const CNDT_HOST_PROFILE_SUI: u8 = 6;
pub const CNDT_HOST_ROLE_HARDWARE: u8 = 1;
pub const CNDT_HOST_ROLE_PHONE: u8 = 2;
