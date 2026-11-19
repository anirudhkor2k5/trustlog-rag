//! Ed25519 key management, batch signatures and the signed witness (latest chain head).

use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::canonical::{from_hex32, sha256};

pub const SIGNING_KEY_FILE: &str = "signing_key.hex";
pub const PUBLIC_KEY_FILE: &str = "public_key.hex";
pub const WITNESS_FILE: &str = "witness.json";

pub fn key_id(vk: &VerifyingKey) -> String {
    hex::encode(sha256(vk.as_bytes()))[..16].to_string()
}

pub fn generate() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub fn load_or_create(keys_dir: &Path) -> Result<SigningKey> {
    fs::create_dir_all(keys_dir)?;
    let sk_path = keys_dir.join(SIGNING_KEY_FILE);
    let sk = if sk_path.exists() {
        let bytes = from_hex32(fs::read_to_string(&sk_path)?.trim()).context("bad signing key file")?;
        SigningKey::from_bytes(&bytes)
    } else {
        let sk = generate();
        fs::write(&sk_path, hex::encode(sk.to_bytes()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600));
        }
        sk
    };
    fs::write(keys_dir.join(PUBLIC_KEY_FILE), hex::encode(sk.verifying_key().to_bytes()))?;
    Ok(sk)
}

/// The pinned public key used by verifiers (never needs the private key).
pub fn load_public(keys_dir: &Path) -> Result<VerifyingKey> {
    let p = keys_dir.join(PUBLIC_KEY_FILE);
    let s = fs::read_to_string(&p).with_context(|| format!("missing public key {}", p.display()))?;
    let bytes = from_hex32(s.trim())?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| anyhow!("invalid public key: {e}"))
}

pub fn sign_hex(sk: &SigningKey, batch_hash_hex: &str) -> Result<String> {
    let h = from_hex32(batch_hash_hex)?;
    Ok(hex::encode(sk.sign(&h).to_bytes()))
}

pub fn verify_hex(vk: &VerifyingKey, batch_hash_hex: &str, sig_hex: &str) -> bool {
    let (Ok(h), Ok(sig)) = (from_hex32(batch_hash_hex), hex::decode(sig_hex)) else {
        return false;
    };
    let Ok(sig_bytes): Result<[u8; 64], _> = sig.try_into() else {
        return false;
    };
    vk.verify(&h, &Signature::from_bytes(&sig_bytes)).is_ok()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Witness {
    pub batch_id: i64,
    pub batch_hash: String,
    pub signature: String,
    pub key_id: String,
    pub updated_at: String,
}

pub fn write_witness(keys_dir: &Path, w: &Witness) -> Result<()> {
    fs::write(keys_dir.join(WITNESS_FILE), serde_json::to_string_pretty(w)?)?;
    Ok(())
}

pub fn read_witness(keys_dir: &Path) -> Option<Witness> {
    let s = fs::read_to_string(keys_dir.join(WITNESS_FILE)).ok()?;
    serde_json::from_str(&s).ok()
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
