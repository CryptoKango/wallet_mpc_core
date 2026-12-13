//! Sealed local key packages. The caller supplies an independent 256-bit wrapping key
//! and the SHA-256 binding of a trusted manifest, role and storage purpose.
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, KeyInit},
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("backup authentication failed or key package is invalid")]
    Invalid,
    #[error("system entropy unavailable")]
    Entropy,
}

pub struct WrappingKey {
    key: Zeroizing<[u8; 32]>,
    #[cfg(feature = "demo-share-view")]
    demo_binding: Option<std::sync::OnceLock<[u8; 32]>>,
}
impl WrappingKey {
    /// 以调用方提供的 32 字节密钥创建封装密钥，实例释放时清零。
    ///
    /// # 入参
    ///
    /// - `key`（`[u8; 32]`） 调用方提供的 256 位封装密钥材料。
    ///
    /// # 返回值
    ///
    /// `Self`。持有该密钥材料并在释放时清零的封装密钥对象。
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
            #[cfg(feature = "demo-share-view")]
            demo_binding: None,
        }
    }
    /// 无入参。为一次联调生成独立随机凭证；返回可查看该凭证首次封装用途的密钥，取熵失败返回 Entropy。
    #[cfg(feature = "demo-share-view")]
    pub fn fresh_demo_view_key() -> Result<Self, Error> {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut key[..])
            .map_err(|_| Error::Entropy)?;
        Ok(Self {
            key,
            demo_binding: Some(std::sync::OnceLock::new()),
        })
    }

    /// `blob` 是此测试凭证创建的备份密文。返回经认证的完整协议包，释放时清零。
    /// 普通凭证、未参与过封装的凭证和认证失败均返回 Invalid。
    #[cfg(feature = "demo-share-view")]
    pub fn view_demo_backup(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let binding = self
            .demo_binding
            .as_ref()
            .and_then(|slot| slot.get())
            .ok_or(Error::Invalid)?;
        self.open(binding, blob)
    }
    /// 使用新鲜 nonce 加密密钥包，将角色和用途绑定值作为认证数据。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `binding`（`&[u8; 32]`） 绑定组描述符、角色和封装用途的 32 字节认证数据。
    /// - `data`（`&[u8]`） 待认证加密的协议包明文。
    ///
    /// # 返回值
    ///
    /// `Result<Vec<u8>, Error>`。成功返回 nonce、密文与认证标签的拼接；取熵或加密失败返回错误。
    pub(crate) fn seal(&self, binding: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut nonce = [0; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Entropy)?;
        let mut buf = Zeroizing::new(data.to_vec());
        let tag = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), binding, &mut buf)
            .map_err(|_| Error::Invalid)?;
        #[cfg(feature = "demo-share-view")]
        if let Some(slot) = &self.demo_binding
            && slot.get_or_init(|| *binding) != binding
        {
            return Err(Error::Invalid);
        }
        Ok([nonce.as_slice(), buf.as_slice(), tag.as_slice()].concat())
    }
    /// 限定密文长度并校验认证标签，仅在成功后返回释放时清零的明文。
    ///
    /// # 入参
    ///
    /// - `&self` 共享借用当前实例。
    /// - `binding`（`&[u8; 32]`） 绑定组描述符、角色和封装用途的 32 字节认证数据。
    /// - `blob`（`&[u8]`） 待认证解封的协议包密文。
    ///
    /// # 返回值
    ///
    /// `Result<Zeroizing<Vec<u8>>, Error>`。成功返回释放时清零的明文；长度或认证标签无效返回 Invalid。
    pub(crate) fn open(
        &self,
        binding: &[u8; 32],
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !(40..=512 * 1024).contains(&blob.len()) {
            return Err(Error::Invalid);
        }
        let (nonce, rest) = blob.split_at(24);
        let (cipher, tag) = rest.split_at(rest.len() - 16);
        let mut buf = Zeroizing::new(cipher.to_vec());
        XChaCha20Poly1305::new((&*self.key).into())
            .decrypt_in_place_detached(XNonce::from_slice(nonce), binding, &mut buf, tag.into())
            .map_err(|_| Error::Invalid)?;
        Ok(buf)
    }
}

#[cfg(all(test, feature = "demo-share-view"))]
mod tests {
    use super::*;

    #[test]
    fn only_a_fresh_demo_key_can_read_its_own_bound_backup() {
        let normal = WrappingKey::new([17; 32]);
        let demo = WrappingKey::fresh_demo_view_key().unwrap();
        let other = WrappingKey::fresh_demo_view_key().unwrap();
        let binding = [42; 32];
        let normal_blob = normal.seal(&binding, b"fixture").unwrap();
        assert!(normal.view_demo_backup(&normal_blob).is_err());
        let mut blob = demo.seal(&binding, b"fixture").unwrap();
        assert!(demo.view_demo_backup(&blob).unwrap().as_slice() == b"fixture");
        assert!(demo.view_demo_backup(&normal_blob).is_err());
        assert!(other.view_demo_backup(&blob).is_err());
        assert!(demo.seal(&[0; 32], b"other purpose").is_err());
        blob[24] ^= 1;
        assert!(demo.view_demo_backup(&blob).is_err());
    }
}
