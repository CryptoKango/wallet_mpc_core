//! Two isolated host wallets per profile. Only public output may enter the report.
#![cfg(unix)]

use bitcoin::{
    Address, CompressedPublicKey, Network, base58, key::TweakedPublicKey, secp256k1::PublicKey,
};
use blake2::{Blake2b, digest::consts::U32};
use ed25519_dalek::{Signer, SigningKey};
use mpc_host_sdk::{Descriptor, Permit, Profile, Role, Stage, Wallet, WrappingKey};
use mpc_lab::host::hex;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use std::{
    os::unix::net::UnixStream,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// 从测试端点的组公钥编码收款地址。
///
/// # 入参
/// - `profile` 指定链和签名方式，BTC 采用 regtest。
/// - `key` 为该端 DKG 返回的公钥，Taproot 已含空树 tweak。
///
/// # 返回值
/// 地址字符串。若 SDK 返回与配置不符的公钥格式，则测试失败。
fn address(profile: Profile, key: &[u8]) -> String {
    match profile {
        Profile::Evm | Profile::Tron => {
            let uncompressed = PublicKey::from_slice(key).unwrap().serialize_uncompressed();
            let hash = Keccak256::digest(&uncompressed[1..]);
            let account = &hash[12..];
            if profile == Profile::Evm {
                format!("0x{}", hex(account))
            } else {
                base58::encode_check(&[&[0x41], account].concat())
            }
        }
        Profile::BtcEcdsa => Address::p2wpkh(
            &CompressedPublicKey::from_slice(key).unwrap(),
            Network::Regtest,
        )
        .to_string(),
        Profile::BtcTaproot => {
            let (output, _) = PublicKey::from_slice(key).unwrap().x_only_public_key();
            Address::p2tr_tweaked(
                TweakedPublicKey::dangerous_assume_tweaked(output),
                Network::Regtest,
            )
            .to_string()
        }
        Profile::Sol | Profile::Sui => {
            let key: &[u8; 32] = key.try_into().unwrap();
            if profile == Profile::Sol {
                base58::encode(key)
            } else {
                let digest = Blake2b::<U32>::new()
                    .chain_update([0])
                    .chain_update(key)
                    .finalize();
                format!("0x{}", hex(&digest))
            }
        }
    }
}

/// 为单个逻辑角色打开空钱包并准备独立的恢复凭证。
///
/// # 入参
/// - `root` 为该测试专用的临时目录。
/// - `role` 指定硬件或手机端。
/// - `issuer` 是测试许可签发方，其公钥被配置为本地信任锚。
///
/// # 返回值
/// 本端的钱包实例与新生成的恢复凭证。
fn endpoint(root: &Path, role: Role, issuer: &SigningKey) -> (Wallet, WrappingKey) {
    let mut material = [[0u8; 32]; 3];
    for bytes in &mut material {
        OsRng.fill_bytes(bytes);
    }
    let [identity, device, recovery] = material;
    let dir = root.join(match role {
        Role::Hardware => "hardware",
        Role::Phone => "phone",
    });
    let wallet = Wallet::open(
        &dir,
        role,
        SigningKey::from_bytes(&identity),
        WrappingKey::new(device),
        issuer.verifying_key(),
    )
    .unwrap();
    (wallet, WrappingKey::new(recovery))
}

/// 从本端公开描述符生成报告；地址单独由本端公钥计算。
///
/// # 入参
/// - `d` 为本端 create 的返回值。
/// - `stage` 为同一端点读取的当前状态。
///
/// # 返回值
/// 包含全部描述符字段、地址和本端阶段的 JSON 对象。
fn public_result(d: &Descriptor, stage: Stage) -> Value {
    json!({
        "group": hex(&d.group), "generation": hex(&d.generation), "epoch": d.epoch,
        "profile": d.profile as u8, "identities": d.identities.map(|id| hex(&id)),
        "public_key": hex(&d.public_key), "stage": format!("{stage:?}"),
        "address": address(d.profile, &d.public_key),
    })
}

/// 并发执行一次 2-of-2 DKG，比对两端的公开结果与候选状态。
///
/// # 入参
/// - `profile` 指定本次实验独立创建的链配置。
///
/// # 返回值
/// 本配置的硬件、手机两份公开结果；两端不一致则测试失败。
fn simulate(profile: Profile) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let issuer = SigningKey::from_bytes(&[9; 32]); // Synthetic local issuer only.
    let (mut a, ra) = endpoint(dir.path(), Role::Hardware, &issuer);
    let (mut b, rb) = endpoint(dir.path(), Role::Phone, &issuer);
    let permit = Permit {
        profile,
        identities: [a.identity(), b.identity()],
        challenges: [a.challenge(), b.challenge()],
        expires_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 120,
    };
    let signature = issuer.sign(&permit.commitment().unwrap()).to_bytes();
    let (left, right) = UnixStream::pair().unwrap();
    let (hardware, phone) = std::thread::scope(|threads| {
        let worker = threads.spawn(|| a.create(left, &permit, &signature, &ra));
        let phone = b.create(right, &permit, &signature, &rb).unwrap();
        (worker.join().unwrap().unwrap(), phone)
    });
    assert_eq!(hardware.group, permit.commitment().unwrap());
    assert_eq!(hardware.identities, permit.identities);
    assert_eq!(hardware.profile, profile);
    assert_eq!(hardware.epoch, 1);
    assert_eq!(a.status().unwrap(), (Stage::Candidate, hardware.clone()));
    assert_eq!(b.status().unwrap(), (Stage::Candidate, phone.clone()));
    let hardware = public_result(&hardware, Stage::Candidate);
    let phone = public_result(&phone, Stage::Candidate);
    assert_eq!(hardware, phone);
    json!({"chain_profile": format!("{profile:?}"), "hardware_A": hardware, "phone_B": phone})
}

/// 输出五链六种配置的两端 DKG 结果，可用 CNDT_DKG_REPORT 指定 JSON 输出路径。
///
/// # 入参
/// 无。
///
/// # 返回值
/// 无；输出完整的公开报告，任一配置不匹配时测试失败。
#[test]
fn five_chain_dkg_public_results() {
    let records = [
        Profile::Evm,
        Profile::Tron,
        Profile::BtcEcdsa,
        Profile::BtcTaproot,
        Profile::Sol,
        Profile::Sui,
    ]
    .map(simulate);
    let report = serde_json::to_string_pretty(
        &json!({"threshold": 2, "participants": 2, "btc_network": "regtest", "results": records}),
    )
    .unwrap();
    if let Some(path) = std::env::var_os("CNDT_DKG_REPORT") {
        std::fs::write(path, &report).unwrap();
    }
    println!("{report}");
}

/// 用固定公钥验证六种显示地址的编码，避免两端使用相同错误规则仍然通过。
///
/// # 入参
/// 无。secp256k1 使用生成元的压缩编码，Ed25519 使用 RFC 8032 测试公钥。
///
/// # 返回值
/// 无；地址与独立计算的期望值不一致时测试失败。
#[test]
fn address_vectors() {
    use bitcoin::hex::FromHex;
    let secp = Vec::from_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
        .unwrap();
    let ed =
        Vec::from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    for (profile, key, expected) in [
        (
            Profile::Evm,
            &secp,
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
        ),
        (Profile::Tron, &secp, "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC"),
        (
            Profile::BtcEcdsa,
            &secp,
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        ),
        (
            Profile::BtcTaproot,
            &secp,
            "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6",
        ),
        (
            Profile::Sol,
            &ed,
            "FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z",
        ),
        (
            Profile::Sui,
            &ed,
            "0x304af458e90e97c841685b8cbbc59b909f3e2cf150df590ada4c81452c29737d",
        ),
    ] {
        assert_eq!(address(profile, key), expected, "{profile:?}");
    }
}
