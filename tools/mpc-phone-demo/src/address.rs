use bitcoin::{
    Address, CompressedPublicKey, Network, base58, key::TweakedPublicKey, secp256k1::PublicKey,
};
use blake2::{Blake2b, digest::consts::U32};
use mpc_host_sdk::Profile;
use sha3::{Digest, Keccak256};

/// Encode the public group key for the chosen profile; BTC uses regtest.
pub fn encode(profile: Profile, key: &[u8]) -> Result<String, &'static str> {
    const INVALID: &str = "组公钥格式不匹配";
    Ok(match profile {
        Profile::Evm | Profile::Tron => {
            let public = PublicKey::from_slice(key)
                .map_err(|_| INVALID)?
                .serialize_uncompressed();
            let digest = Keccak256::digest(&public[1..]);
            if profile == Profile::Evm {
                format!("0x{}", hex::encode(&digest[12..]))
            } else {
                base58::encode_check(&[&[0x41], &digest[12..]].concat())
            }
        }
        Profile::BtcEcdsa => Address::p2wpkh(
            &CompressedPublicKey::from_slice(key).map_err(|_| INVALID)?,
            Network::Regtest,
        )
        .to_string(),
        Profile::BtcTaproot => {
            let (output, _) = PublicKey::from_slice(key)
                .map_err(|_| INVALID)?
                .x_only_public_key();
            Address::p2tr_tweaked(
                TweakedPublicKey::dangerous_assume_tweaked(output),
                Network::Regtest,
            )
            .to_string()
        }
        Profile::Sol | Profile::Sui => {
            let ed: &[u8; 32] = key.try_into().map_err(|_| INVALID)?;
            if profile == Profile::Sol {
                base58::encode(ed)
            } else {
                format!(
                    "0x{}",
                    hex::encode(
                        Blake2b::<U32>::new()
                            .chain_update([0])
                            .chain_update(ed)
                            .finalize()
                    )
                )
            }
        }
    })
}
