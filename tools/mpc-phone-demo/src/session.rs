use crate::address;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use mpc_host_sdk::{Permit, Profile, Role, Stage, Wallet, WrappingKey};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::net::UnixStream,
    path::Path,
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub(crate) fn secret() -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut key = Zeroizing::new([0; 32]);
    OsRng
        .try_fill_bytes(key.as_mut())
        .map_err(|_| "系统熵不可用")?;
    Ok(key)
}

/// A and B own separate directories, identities, device keys and recovery credentials.
pub(crate) fn endpoint(
    dir: &Path,
    role: Role,
    issuer: VerifyingKey,
) -> Result<(Wallet, WrappingKey), &'static str> {
    let wallet = Wallet::open(
        dir,
        role,
        SigningKey::from_bytes(&*secret()?),
        WrappingKey::new(*secret()?),
        issuer,
    )
    .map_err(|_| "端点初始化失败")?;
    Ok((wallet, recovery_key(role)?))
}

/// `role` 为本端角色。返回新生成的恢复凭证；仅联调构建中的 B 可查看其新建备份。
pub(crate) fn recovery_key(role: Role) -> Result<WrappingKey, &'static str> {
    #[cfg(feature = "demo-share-view")]
    if role == Role::Phone {
        return WrappingKey::fresh_demo_view_key().map_err(|_| "系统熵不可用");
    }
    let _ = role;
    Ok(WrappingKey::new(*secret()?))
}

pub(crate) fn readback(
    wallet: &Wallet,
    key: &WrappingKey,
    path: &Path,
) -> Result<Vec<u8>, &'static str> {
    fs::write(path, wallet.backup().map_err(|_| "生成备份失败")?).map_err(|_| "备份写入失败")?;
    let bytes = fs::read(path).map_err(|_| "备份读回失败")?;
    wallet
        .validate_backup(&bytes, key)
        .map_err(|_| "备份校验失败")?;
    Ok(bytes)
}

/// Run one temporary, locally authorized two-party session and return only public results.
pub fn create(root: &Path, profile: Profile) -> Result<Value, &'static str> {
    let issuer = SigningKey::from_bytes(&*secret()?);
    let (mut a, ra) = endpoint(
        &root.join("hardware"),
        Role::Hardware,
        issuer.verifying_key(),
    )?;
    let (mut b, rb) = endpoint(&root.join("phone"), Role::Phone, issuer.verifying_key())?;
    let permit = Permit {
        profile,
        identities: [a.identity(), b.identity()],
        challenges: [a.challenge(), b.challenge()],
        expires_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "系统时间无效")?
            .as_secs()
            + 120,
    };
    let signature = issuer
        .sign(&permit.commitment().map_err(|_| "创建许可无效")?)
        .to_bytes();
    let (left, right) = UnixStream::pair().map_err(|_| "建立模拟连接失败")?;
    let (da, db) = thread::scope(|s| {
        let worker = s.spawn(|| a.create(left, &permit, &signature, &ra));
        let phone = b.create(right, &permit, &signature, &rb);
        Ok::<_, &'static str>((
            worker
                .join()
                .map_err(|_| "A 端线程失败")?
                .map_err(|_| "A 端 DKG 失败")?,
            phone.map_err(|_| "B 端 DKG 失败")?,
        ))
    })?;
    if da != db {
        return Err("双端公开描述符不一致");
    }
    let ba = readback(&a, &ra, &root.join("backup-a"))?;
    let bb = readback(&b, &rb, &root.join("backup-b"))?;
    let (left, right) = UnixStream::pair().map_err(|_| "建立提交连接失败")?;
    thread::scope(|s| {
        let worker = s.spawn(|| a.commit(left, &ba, &ra));
        let phone = b.commit(right, &bb, &rb);
        worker
            .join()
            .map_err(|_| "A 端线程失败")?
            .map_err(|_| "A 端提交失败")?;
        phone.map_err(|_| "B 端提交失败")
    })?;
    let (sa, a) = a.status().map_err(|_| "读取 A 端状态失败")?;
    let (sb, b) = b.status().map_err(|_| "读取 B 端状态失败")?;
    if sa != Stage::Active || sb != Stage::Active || a != da || b != db {
        return Err("双端激活校验失败");
    }
    let hardware = address::encode(a.profile, &a.public_key)?;
    let phone = address::encode(b.profile, &b.public_key)?;
    if hardware != phone {
        return Err("双端地址不一致");
    }
    Ok(
        json!({"hardware":hardware,"phone":phone,"publicKey":hex::encode(&b.public_key),"epoch":b.epoch,"profile":profile as u8}),
    )
}
