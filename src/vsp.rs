//! VaultSpec Pass client protocol, version 1 (pass-FE `spec/protocol.md`).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, SigningKey as DsaSigningKey, VerifyingKey as DsaVerifyingKey};
use ml_kem::{Decapsulate, EncapsulationKey, KeyExport, MlKem768};
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};
use unicode_normalization::UnicodeNormalization;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

use crate::encoding::{b64, random, unb64};

pub const VERSION: u32 = 1;

pub use crate::error::Error;

fn unb64_key(s: &str) -> Result<Vec<u8>, Error> {
    unb64(s).map_err(|_| Error::InvalidKey("bad base64"))
}

fn array32(bytes: &[u8], what: &'static str) -> Result<[u8; 32], Error> {
    bytes.try_into().map_err(|_| Error::InvalidKey(what))
}

// ─── Password → keys ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    pub alg: KdfAlg,
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KdfAlg {
    Argon2id,
}

pub const DEFAULT_KDF: Kdf = Kdf { alg: KdfAlg::Argon2id, m: 65536, t: 3, p: 4 };

/// NFC, then UTF-8.
pub fn normalize_password(password: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(password.nfc().collect::<String>().into_bytes())
}

/// masterKey = Argon2id(password, salt, m, t, p, 32 bytes, version 0x13).
pub fn derive_master_key(password: &str, salt: &[u8], kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|_| Error::Kdf)?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(&normalize_password(password), salt, out.as_mut())
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}

/// HKDF-SHA256 with an empty salt.
pub fn hkdf(ikm: &[u8], info: &str) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm).expand(info.as_bytes(), out.as_mut()).expect("32 bytes is a valid HKDF length");
    out
}

pub fn derive_auth_key(master: &[u8]) -> Zeroizing<[u8; 32]> { hkdf(master, "vsp:v1:auth") }
pub fn derive_enc_key(master: &[u8]) -> Zeroizing<[u8; 32]> { hkdf(master, "vsp:v1:enc") }
pub fn derive_recovery_auth_key(recovery: &[u8]) -> Zeroizing<[u8; 32]> { hkdf(recovery, "vsp:v1:recovery-auth") }

// ─── Envelopes ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub n: String,
    pub c: String,
}

pub mod aad {
    pub const ACCOUNT_KEY_PASSWORD: &str = "vsp:v1:account-key:password";
    pub const ACCOUNT_KEY_RECOVERY: &str = "vsp:v1:account-key:recovery";
    pub const PRIVATE_KEYS: &str = "vsp:v1:private-keys";
    pub fn vault_key(vault: &str, user: &str) -> String { format!("vsp:v1:vault-key:{vault}:{user}") }
    pub fn vault(vault: &str) -> String { format!("vsp:v1:vault:{vault}") }
    pub fn item(vault: &str, item: &str) -> String { format!("vsp:v1:item:{vault}:{item}") }
    pub fn attachment(id: &str) -> String { format!("vsp:v1:attachment:{id}") }
}

fn cipher(key: &[u8]) -> Result<Aes256Gcm, Error> {
    if key.len() != 32 {
        return Err(Error::Decrypt("bad key length"));
    }
    Aes256Gcm::new_from_slice(key).map_err(|_| Error::Decrypt("bad key length"))
}

fn gcm_encrypt(key: &[u8], nonce: &[u8; 12], data: &[u8], aad: &str) -> Result<Vec<u8>, Error> {
    cipher(key)?
        .encrypt(&Nonce::from(*nonce), Payload { msg: data, aad: aad.as_bytes() })
        .map_err(|_| Error::Decrypt("encrypt failed"))
}

fn gcm_decrypt(key: &[u8], nonce: &[u8], data: &[u8], aad: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| Error::Decrypt("bad nonce"))?;
    cipher(key)?
        .decrypt(&Nonce::from(nonce), Payload { msg: data, aad: aad.as_bytes() })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt("authentication failed"))
}

pub fn seal(key: &[u8], plaintext: &[u8], aad: &str) -> Result<Envelope, Error> {
    seal_with_nonce(key, plaintext, aad, &random())
}

/// Seals with a given nonce. Only for test vectors: a nonce must never repeat under one key.
pub fn seal_with_nonce(key: &[u8], plaintext: &[u8], aad: &str, nonce: &[u8; 12]) -> Result<Envelope, Error> {
    Ok(Envelope { v: VERSION, n: b64(nonce), c: b64(&gcm_encrypt(key, nonce, plaintext, aad)?) })
}

pub fn open(key: &[u8], envelope: &Envelope, aad: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    if envelope.v != VERSION {
        return Err(Error::Decrypt("unsupported envelope version"));
    }
    let n = unb64(&envelope.n).map_err(|_| Error::Decrypt("bad base64"))?;
    let c = unb64(&envelope.c).map_err(|_| Error::Decrypt("bad base64"))?;
    gcm_decrypt(key, &n, &c, aad)
}

pub fn encrypt_json<T: Serialize>(key: &[u8], value: &T, aad: &str) -> Result<Envelope, Error> {
    let json = Zeroizing::new(serde_json::to_vec(value).map_err(|e| Error::Json(e.to_string()))?);
    seal(key, &json, aad)
}

pub fn decrypt_json<T: DeserializeOwned>(key: &[u8], envelope: &Envelope, aad: &str) -> Result<T, Error> {
    serde_json::from_slice(&open(key, envelope, aad)?).map_err(|e| Error::Json(e.to_string()))
}

// ─── Attachments (protocol §6) ───────────────────────────────────────────────

pub const ATTACHMENT_OVERHEAD: usize = 29;
pub const ATTACHMENT_MAX_BYTES: usize = 25 * 1024 * 1024;

pub fn encrypt_attachment(file_key: &[u8], data: &[u8], id: &str) -> Result<Vec<u8>, Error> {
    encrypt_attachment_with_nonce(file_key, data, id, &random())
}

pub fn encrypt_attachment_with_nonce(file_key: &[u8], data: &[u8], id: &str, nonce: &[u8; 12]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(data.len() + ATTACHMENT_OVERHEAD);
    out.push(1);
    out.extend_from_slice(nonce);
    out.extend(gcm_encrypt(file_key, nonce, data, &aad::attachment(id))?);
    Ok(out)
}

pub fn decrypt_attachment(file_key: &[u8], blob: &[u8], id: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    if blob.len() < ATTACHMENT_OVERHEAD || blob[0] != 1 {
        return Err(Error::Decrypt("unsupported file format"));
    }
    gcm_decrypt(file_key, &blob[1..13], &blob[13..], &aad::attachment(id))
}

// ─── X-Wing (draft-connolly-cfrg-xwing-kem) ──────────────────────────────────

pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
pub const XWING_CIPHERTEXT_LEN: usize = 1120;
const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

struct XwingExpanded {
    dk_m: ml_kem::DecapsulationKey<MlKem768>,
    sk_x: StaticSecret,
    pk_x: XPublic,
}

fn xwing_expand(seed: &[u8; 32]) -> XwingExpanded {
    let mut e = Zeroizing::new([0u8; 96]);
    let mut xof = Shake256::default();
    xof.update(seed);
    xof.finalize_xof().read(e.as_mut());
    let mut kem_seed = ml_kem::Seed::default();
    kem_seed.copy_from_slice(&e[..64]);
    let dk_m = ml_kem::DecapsulationKey::<MlKem768>::from_seed(kem_seed);
    let sk_x = StaticSecret::from(array32(&e[64..96], "x25519").expect("32 bytes"));
    let pk_x = XPublic::from(&sk_x);
    XwingExpanded { dk_m, sk_x, pk_x }
}

fn xwing_combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_m);
    Digest::update(&mut h, ss_x);
    Digest::update(&mut h, ct_x);
    Digest::update(&mut h, pk_x);
    Digest::update(&mut h, XWING_LABEL);
    h.finalize().into()
}

pub fn xwing_public_key(seed: &[u8; 32]) -> Vec<u8> {
    let x = xwing_expand(seed);
    let mut out = x.dk_m.encapsulation_key().to_bytes().to_vec();
    out.extend_from_slice(x.pk_x.as_bytes());
    out
}

/// Returns (shared secret, ciphertext).
pub fn xwing_encapsulate(pk: &[u8]) -> Result<([u8; 32], Vec<u8>), Error> {
    xwing_encapsulate_derand(pk, &Zeroizing::new(random::<64>()))
}

/// Encapsulates with a given 64-byte eseed. Only for test vectors.
pub fn xwing_encapsulate_derand(pk: &[u8], eseed: &[u8; 64]) -> Result<([u8; 32], Vec<u8>), Error> {
    if pk.len() != XWING_PUBLIC_KEY_LEN {
        return Err(Error::InvalidKey("bad X-Wing public key"));
    }
    let key = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(&pk[..1184])
        .map_err(|_| Error::InvalidKey("bad ML-KEM public key"))?;
    let ek_m = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| Error::InvalidKey("bad ML-KEM public key"))?;
    let pk_x = XPublic::from(array32(&pk[1184..], "x25519")?);
    let ek_x = StaticSecret::from(array32(&eseed[32..64], "x25519")?);
    let ct_x = XPublic::from(&ek_x);
    let ss_x = ek_x.diffie_hellman(&pk_x);
    let mut m = ml_kem::B32::default();
    m.copy_from_slice(&eseed[..32]);
    let (ct_m, ss_m) = ek_m.encapsulate_deterministic(&m);
    let ss = xwing_combine(&ss_m, ss_x.as_bytes(), ct_x.as_bytes(), pk_x.as_bytes());
    let mut ct = ct_m.to_vec();
    ct.extend_from_slice(ct_x.as_bytes());
    Ok((ss, ct))
}

pub fn xwing_decapsulate(seed: &[u8; 32], ct: &[u8]) -> Result<[u8; 32], Error> {
    if ct.len() != XWING_CIPHERTEXT_LEN {
        return Err(Error::Decrypt("bad X-Wing ciphertext"));
    }
    let x = xwing_expand(seed);
    let ct_m = ml_kem::Ciphertext::<MlKem768>::try_from(&ct[..1088]).map_err(|_| Error::Decrypt("bad ML-KEM ciphertext"))?;
    let ct_x = array32(&ct[1088..], "x25519").map_err(|_| Error::Decrypt("bad X25519 ciphertext"))?;
    let ss_m = x.dk_m.decapsulate(&ct_m);
    let ss_x = x.sk_x.diffie_hellman(&XPublic::from(ct_x));
    Ok(xwing_combine(&ss_m, ss_x.as_bytes(), &ct_x, x.pk_x.as_bytes()))
}

// ─── User keys ───────────────────────────────────────────────────────────────

/// The three 32-byte seeds a user's key pairs are made from.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKeys {
    pub xwing: Zeroizing<[u8; 32]>,
    pub ed25519: Zeroizing<[u8; 32]>,
    pub mldsa65: Zeroizing<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeys {
    pub xwing: Vec<u8>,
    pub ed25519: [u8; 32],
    pub mldsa65: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysJson {
    pub v: u32,
    pub xwing: String,
    pub ed25519: String,
    pub mldsa65: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub v: u32,
    pub ed25519: String,
    pub mldsa65: String,
}

impl PrivateKeys {
    pub fn generate() -> Self {
        Self { xwing: Zeroizing::new(random()), ed25519: Zeroizing::new(random()), mldsa65: Zeroizing::new(random()) }
    }

    pub fn to_json(&self) -> KeysJson {
        KeysJson { v: VERSION, xwing: b64(self.xwing.as_ref()), ed25519: b64(self.ed25519.as_ref()), mldsa65: b64(self.mldsa65.as_ref()) }
    }

    pub fn from_json(j: &KeysJson) -> Result<Self, Error> {
        let get = |s: &str, what| -> Result<Zeroizing<[u8; 32]>, Error> {
            Ok(Zeroizing::new(array32(&Zeroizing::new(unb64_key(s)?), what)?))
        };
        Ok(Self { xwing: get(&j.xwing, "xwing")?, ed25519: get(&j.ed25519, "ed25519")?, mldsa65: get(&j.mldsa65, "mldsa65")? })
    }

    fn dsa(&self) -> DsaSigningKey<MlDsa65> {
        let mut seed = ml_dsa::Seed::default();
        seed.copy_from_slice(self.mldsa65.as_ref());
        DsaSigningKey::<MlDsa65>::from_seed(&seed)
    }

    pub fn public_keys(&self) -> PublicKeys {
        PublicKeys {
            xwing: xwing_public_key(&self.xwing),
            ed25519: ed25519_dalek::SigningKey::from_bytes(&self.ed25519).verifying_key().to_bytes(),
            mldsa65: self.dsa().expanded_key().verifying_key().encode().to_vec(),
        }
    }

    /// Ed25519 and ML-DSA-65 (pure, empty context, hedged) over the same message.
    pub fn sign(&self, message: &[u8]) -> Signature {
        let ed = ed25519_dalek::SigningKey::from_bytes(&self.ed25519).sign(message);
        let rnd: ml_dsa::B32 = random::<32>().into();
        let ml = self.dsa().expanded_key().sign_internal(&[&[0u8], &[0u8], message], &rnd);
        Signature { v: VERSION, ed25519: b64(&ed.to_bytes()), mldsa65: b64(&ml.encode()) }
    }
}

impl PublicKeys {
    pub fn to_json(&self) -> KeysJson {
        KeysJson { v: VERSION, xwing: b64(&self.xwing), ed25519: b64(&self.ed25519), mldsa65: b64(&self.mldsa65) }
    }

    pub fn from_json(j: &KeysJson) -> Result<Self, Error> {
        let xwing = unb64_key(&j.xwing)?;
        if xwing.len() != XWING_PUBLIC_KEY_LEN {
            return Err(Error::InvalidKey("xwing"));
        }
        Ok(Self { xwing, ed25519: array32(&unb64_key(&j.ed25519)?, "ed25519")?, mldsa65: unb64_key(&j.mldsa65)? })
    }

    pub fn encoded(&self) -> Vec<u8> {
        [self.xwing.as_slice(), &self.ed25519, &self.mldsa65].concat()
    }

    /// First 16 bytes of SHA-256 over the public keys, as "xxxx xxxx …".
    pub fn fingerprint(&self) -> String {
        let h = Sha256::digest(self.encoded());
        h[..16].chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join(" ")
    }

    pub fn bundle_message(&self) -> Vec<u8> {
        [b"vsp:v1:public-keys:".as_slice(), &self.encoded()].concat()
    }

    /// Both signatures must verify.
    pub fn verify(&self, message: &[u8], sig: &Signature) -> bool {
        self.verify_inner(message, sig).unwrap_or(false)
    }

    fn verify_inner(&self, message: &[u8], sig: &Signature) -> Option<bool> {
        let ed_key = ed25519_dalek::VerifyingKey::from_bytes(&self.ed25519).ok()?;
        let ed_sig = ed25519_dalek::Signature::from_slice(&unb64(&sig.ed25519).ok()?).ok()?;
        if ed_key.verify_strict(message, &ed_sig).is_err() {
            return Some(false);
        }
        let vk = DsaVerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(self.mldsa65.as_slice()).ok()?);
        let ml_sig = ml_dsa::Signature::<MlDsa65>::decode(&EncodedSignature::<MlDsa65>::try_from(unb64(&sig.mldsa65).ok()?.as_slice()).ok()?)?;
        Some(vk.verify_with_context(message, &[], &ml_sig))
    }
}

/// Signed to replace a forgotten second password from a device where the vault is open (protocol §5).
pub fn reset_unlock_message(user_id: &str, salt: &[u8], auth_key: &[u8]) -> Vec<u8> {
    [format!("vsp:v1:reset-unlock:{user_id}:").as_bytes(), salt, auth_key].concat()
}

// ─── Vault keys ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKey {
    pub v: u32,
    pub kem: String,
    pub n: String,
    pub c: String,
}

pub fn wrap_vault_key(recipient_xwing: &[u8], vault_key: &[u8], vault_id: &str, user_id: &str) -> Result<WrappedKey, Error> {
    let (ss, ct) = xwing_encapsulate(recipient_xwing)?;
    let ss = Zeroizing::new(ss);
    let sealed = seal(hkdf(ss.as_ref(), "vsp:v1:vault-key").as_ref(), vault_key, &aad::vault_key(vault_id, user_id))?;
    Ok(WrappedKey { v: VERSION, kem: b64(&ct), n: sealed.n, c: sealed.c })
}

pub fn unwrap_vault_key(private: &PrivateKeys, wrapped: &WrappedKey, vault_id: &str, user_id: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let ct = unb64(&wrapped.kem).map_err(|_| Error::Decrypt("could not decapsulate"))?;
    let ss = Zeroizing::new(xwing_decapsulate(&private.xwing, &ct).map_err(|_| Error::Decrypt("could not decapsulate"))?);
    let env = Envelope { v: wrapped.v, n: wrapped.n.clone(), c: wrapped.c.clone() };
    open(hkdf(ss.as_ref(), "vsp:v1:vault-key").as_ref(), &env, &aad::vault_key(vault_id, user_id))
}

// ─── Recovery key ────────────────────────────────────────────────────────────

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// 32 bytes and 4 zero bits as 52 base32 characters in groups of four.
pub fn recovery_key_to_text(key: &[u8; 32]) -> String {
    let bit = |i: usize| if i < 256 { (key[i / 8] >> (7 - i % 8)) & 1 } else { 0 };
    let chars: Vec<char> = (0..52)
        .map(|c| B32[(0..5).fold(0usize, |acc, b| (acc << 1) | bit(c * 5 + b) as usize)] as char)
        .collect();
    chars.chunks(4).map(|g| g.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

pub fn recovery_key_from_text(text: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let chars: Vec<u8> = text.to_uppercase().bytes().filter(|&c| c != b' ' && c != b'-').collect();
    if chars.len() != 52 {
        return Err(Error::InvalidRecoveryKey);
    }
    let mut bits = Vec::with_capacity(260);
    for c in chars {
        let v = B32.iter().position(|&x| x == c).ok_or(Error::InvalidRecoveryKey)?;
        bits.extend((0..5).rev().map(|b| ((v >> b) & 1) as u8));
    }
    if bits[256..].iter().any(|&b| b != 0) {
        return Err(Error::InvalidRecoveryKey);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = bits[i * 8..i * 8 + 8].iter().fold(0, |acc, &b| (acc << 1) | b);
    }
    Ok(out)
}

// ─── Accounts ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    pub kdf: Kdf,
    pub salt: String,
    pub auth_key: String,
    pub recovery_auth_key: String,
    pub public_keys: KeysJson,
    pub public_keys_signature: Signature,
    pub account_key_password: Envelope,
    pub account_key_recovery: Envelope,
    pub private_keys: Envelope,
}

pub struct NewAccount {
    pub account_key: Zeroizing<[u8; 32]>,
    pub recovery_key: Zeroizing<[u8; 32]>,
    pub private_keys: PrivateKeys,
    pub registration: Registration,
}

pub fn create_account(password: &str, kdf: Kdf) -> Result<NewAccount, Error> {
    let salt: [u8; 16] = random();
    let master = derive_master_key(password, &salt, &kdf)?;
    let account_key = Zeroizing::new(random::<32>());
    let recovery_key = Zeroizing::new(random::<32>());
    let private_keys = PrivateKeys::generate();
    let public = private_keys.public_keys();
    let registration = Registration {
        kdf,
        salt: b64(&salt),
        auth_key: b64(derive_auth_key(master.as_ref()).as_ref()),
        recovery_auth_key: b64(derive_recovery_auth_key(recovery_key.as_ref()).as_ref()),
        public_keys: public.to_json(),
        public_keys_signature: private_keys.sign(&public.bundle_message()),
        account_key_password: seal(derive_enc_key(master.as_ref()).as_ref(), account_key.as_ref(), aad::ACCOUNT_KEY_PASSWORD)?,
        account_key_recovery: seal(recovery_key.as_ref(), account_key.as_ref(), aad::ACCOUNT_KEY_RECOVERY)?,
        private_keys: encrypt_json(account_key.as_ref(), &private_keys.to_json(), aad::PRIVATE_KEYS)?,
    };
    Ok(NewAccount { account_key, recovery_key, private_keys, registration })
}

/// Opens the account key with the password, as sign-in does after the server returns the sealed slot.
pub fn open_account_key(password: &str, salt: &[u8], kdf: &Kdf, sealed: &Envelope) -> Result<Zeroizing<[u8; 32]>, Error> {
    let master = derive_master_key(password, salt, kdf)?;
    let key = open(derive_enc_key(master.as_ref()).as_ref(), sealed, aad::ACCOUNT_KEY_PASSWORD)?;
    Ok(Zeroizing::new(array32(&key, "account key")?))
}

/// Opens a user's private keys with the account key.
pub fn open_private_keys(account_key: &[u8], sealed: &Envelope) -> Result<PrivateKeys, Error> {
    let json: KeysJson = decrypt_json(account_key, sealed, aad::PRIVATE_KEYS)?;
    PrivateKeys::from_json(&json)
}

/// New unlock-password credentials sealing the same account key, for `/auth/password` and recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub kdf: Kdf,
    pub salt: String,
    pub auth_key: String,
    pub account_key_password: Envelope,
}

pub fn new_credentials(password: &str, account_key: &[u8; 32], kdf: Kdf) -> Result<Credentials, Error> {
    let salt: [u8; 16] = random();
    let master = derive_master_key(password, &salt, &kdf)?;
    Ok(Credentials {
        kdf,
        salt: b64(&salt),
        auth_key: b64(derive_auth_key(master.as_ref()).as_ref()),
        account_key_password: seal(derive_enc_key(master.as_ref()).as_ref(), account_key, aad::ACCOUNT_KEY_PASSWORD)?,
    })
}

/// authKey from a password, to prove it to the server (`current_auth_key`, `/auth/account`).
pub fn auth_key_for(password: &str, salt_b64: &str, kdf: &Kdf) -> Result<String, Error> {
    let salt = unb64(salt_b64).map_err(|_| Error::Protocol("bad salt".into()))?;
    let master = derive_master_key(password, &salt, kdf)?;
    Ok(b64(derive_auth_key(master.as_ref()).as_ref()))
}
