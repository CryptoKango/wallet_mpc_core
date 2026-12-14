use super::{EndpointStorage, Rotation, Store};
use crate::types::{Descriptor, Profile, Role, Signature, Stage, encode, hash};
use ed25519_dalek::{Signer, SigningKey};
use std::io;

struct Legacy(Vec<u8>);
impl EndpointStorage for Legacy {
    /// &self 为只读夹具，limit 是读取上限字节数。返回旧版记录。
    fn load(&self, limit: usize) -> io::Result<Option<Vec<u8>>> {
        assert!(self.0.len() <= limit);
        Ok(Some(self.0.clone()))
    }
    /// &self 为只读夹具，_record 是请求写入的数据。返回只读错误。
    fn save(&self, _record: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}
/// 无入参。验证 v1 已签名结果不能被误判为完成对账，返回 ()。
#[test]
fn legacy_result_requires_confirmation() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let d = Descriptor {
        group: [1; 32],
        generation: [2; 32],
        epoch: 1,
        profile: Profile::Sol,
        identities: [[3; 32], [4; 32]],
        public_key: vec![5; 32],
    };
    let request = (
        7u64,
        [6u8; 32],
        Some(Signature {
            bytes: vec![8; 64],
            recovery_id: None,
        }),
    );
    let body = encode(&(
        Stage::Active,
        d,
        Role::Hardware,
        vec![1u8],
        vec![2u8],
        [[3u8; 32]; 2],
        None::<Rotation>,
        Some(request),
    ))
    .unwrap();
    let sig = key.sign(&hash(b"disk-state", &[&body]));
    let store = Store::new(Box::new(Legacy(
        [sig.to_bytes().as_slice(), &body].concat(),
    )));
    let state = store.read(&key).unwrap().unwrap();
    assert!(!state.journal.settled);
    assert!(state.journal.commit_started);
    assert_eq!(state.last.unwrap().id, 7);
}
