use crate::types::{Error, Profile, Result, Signature};
use ed25519_dalek::VerifyingKey;
use secp256k1::{Message, PublicKey, Secp256k1, schnorr};

/// 按链配置校验输入长度与签名，ECDSA 同时核对恢复出的公钥。
///
/// # 入参
///
/// - `profile`（`Profile`） 选择链用途和密码学套件的签名配置。
/// - `public`（`&[u8]`） 用于校验的预期组公钥。
/// - `msg`（`&[u8]`） 该配置的签名输入；SOL 接受 1 至 65535 字节原始消息，其他配置要求 32 字节摘要。
/// - `sig`（`&Signature`） 待验证的公开签名及可选恢复编号。
///
/// # 返回值
///
/// `Result<()>`。验证通过返回 Ok(())；格式错误返回 Invalid，验签或 ECDSA 公钥恢复校验失败返回 Protocol。
pub fn verify(profile: Profile, public: &[u8], msg: &[u8], sig: &Signature) -> Result<()> {
    let expected_len = if matches!(profile, Profile::Sol | Profile::Sui) {
        32
    } else {
        33
    };
    if public.len() != expected_len
        || msg.is_empty()
        || msg.len() > 65535
        || (profile != Profile::Sol && msg.len() != 32)
    {
        return Err(Error::Invalid);
    }
    let secp = Secp256k1::verification_only();
    let bytes: &[u8; 64] = sig
        .bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    match profile {
        Profile::Sol | Profile::Sui => {
            if sig.recovery_id.is_some() || (profile == Profile::Sui && msg.len() != 32) {
                return Err(Error::Invalid);
            }
            VerifyingKey::from_bytes(public.try_into().map_err(|_| Error::Invalid)?)
                .and_then(|k| k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(bytes)))
                .map_err(|_| Error::Protocol)
        }
        _ => {
            let public = PublicKey::from_slice(public).map_err(|_| Error::Invalid)?;
            let msg = Message::from_digest(msg.try_into().map_err(|_| Error::Invalid)?);
            if profile == Profile::BtcTaproot {
                if sig.recovery_id.is_some() {
                    return Err(Error::Invalid);
                }
                let s = schnorr::Signature::from_slice(bytes).map_err(|_| Error::Invalid)?;
                secp.verify_schnorr(&s, &msg, &public.x_only_public_key().0)
                    .map_err(|_| Error::Protocol)
            } else {
                use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
                let id = RecoveryId::from_i32(sig.recovery_id.ok_or(Error::Invalid)?.into())
                    .map_err(|_| Error::Invalid)?;
                let s =
                    RecoverableSignature::from_compact(bytes, id).map_err(|_| Error::Invalid)?;
                secp.verify_ecdsa(&msg, &s.to_standard(), &public)
                    .map_err(|_| Error::Protocol)?;
                if secp.recover_ecdsa(&msg, &s).map_err(|_| Error::Protocol)? != public {
                    return Err(Error::Protocol);
                }
                Ok(())
            }
        }
    }
}
