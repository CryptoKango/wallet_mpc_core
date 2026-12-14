use super::{Key, Party};
use crate::types::{Descriptor, Profile, Result};
use mpc_crypto::backup::WrappingKey;
use mpc_crypto::{dkls23 as dk, ed25519 as ed, taproot as tr};

impl Key {
    /// 用指定封装密钥和绑定值为本端协议包创建认证密文。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `key`（`&WrappingKey`） 用于认证封装或解封本端协议包的密钥。
    /// - `binding`（`&[u8; 32]`） 绑定组描述符、角色和封装用途的 32 字节认证数据。
    ///
    /// # 返回值
    ///
    /// `Result<Vec<u8>>`。成功返回将本端协议包按用途认证加密后的字节；序列化、取熵或加密失败返回错误。
    pub(crate) fn seal(&self, key: &WrappingKey, binding: &[u8; 32]) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Ecdsa(k) => k.backup(key, binding)?,
            Self::Ed(k) => k.backup(key, binding)?,
            Self::Tap(k) => k.backup(key, binding)?,
        })
    }
    /// 按描述符选择套件并解封密文，核对角色及预期组公钥。
    ///
    /// # 入参
    ///
    /// - `d`（`&Descriptor`） 包含组公钥、角色身份和代次的描述符。
    /// - `p`（`Party<'_>`） 本端角色、身份签名密钥和已登记的对端身份。
    /// - `key`（`&WrappingKey`） 用于认证封装或解封本端协议包的密钥。
    /// - `binding`（`&[u8; 32]`） 绑定组描述符、角色和封装用途的 32 字节认证数据。
    /// - `blob`（`&[u8]`） 待认证解封的协议包密文。
    ///
    /// # 返回值
    ///
    /// `Result<Self>`。成功返回经认证并复核的本端协议包；错误凭证、绑定值、角色或组公钥会导致失败。
    pub(crate) fn open(
        d: &Descriptor,
        p: Party<'_>,
        key: &WrappingKey,
        binding: &[u8; 32],
        blob: &[u8],
    ) -> Result<Self> {
        Ok(match d.profile {
            Profile::Sol | Profile::Sui => Self::Ed(ed::CandidateKey::restore(
                p.role as u16,
                key,
                binding,
                blob,
                &d.public_key,
            )?),
            Profile::BtcTaproot => Self::Tap(tr::CandidateKey::restore(
                p.role as u16,
                key,
                binding,
                blob,
                &d.public_key,
            )?),
            _ => Self::Ecdsa(dk::Candidate::restore(
                p.dk()?,
                key,
                binding,
                blob,
                &d.public_key,
            )?),
        })
    }
}
