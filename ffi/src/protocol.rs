//! The VaultSpec protocol's building blocks, for apps that keep their own data layer while they move onto the core
//! (Android first): key derivation, sealing, X-Wing, signatures, wrapped keys, items and the organisation log. Every
//! call is the same code the core uses itself, so all clients stay byte-compatible.
//!
//! Plain bytes and small records cross the boundary. The organisation log's entries and state cross as JSON in the
//! protocol's own shape (spec/org-security.md), which the apps already read.

use std::collections::BTreeMap;

use pass_core::encoding::b64;
use pass_core::items::{self, ItemData, ItemV2};
use pass_core::org::{self, Binding, KeyType, LogEntry, LogPin, OrgState, RecipientKind};
use pass_core::vsp::{self, Kdf, KdfAlg, PrivateKeys, PublicKeys};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ProtocolError {
    /// Wrong key, damaged data, or data bound to something else.
    #[error("This data couldn't be decrypted.")]
    Decrypt,
    /// Made by a newer version of the app.
    #[error("This data was made by a newer version of VaultSpec Pass.")]
    Unsupported,
    #[error("That recovery key isn't valid. Check each group of four characters.")]
    InvalidRecoveryKey,
    #[error("{reason}")]
    Invalid { reason: String },
    /// The organisation log stopped at an entry: `code` is unsupported, invalid, chain, signature, forbidden or rollback.
    #[error("{reason}")]
    Log { code: String, reason: String },
}

impl From<pass_core::Error> for ProtocolError {
    fn from(e: pass_core::Error) -> Self {
        use pass_core::Error as E;
        match e {
            E::Decrypt(_) => ProtocolError::Decrypt,
            E::InvalidRecoveryKey => ProtocolError::InvalidRecoveryKey,
            other => ProtocolError::Invalid { reason: other.to_string() },
        }
    }
}

impl From<org::LogError> for ProtocolError {
    fn from(e: org::LogError) -> Self {
        let code = serde_json::to_value(e.code).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_else(|| "invalid".into());
        ProtocolError::Log { code, reason: e.message.into() }
    }
}

type R<T> = Result<T, ProtocolError>;

fn invalid(message: impl Into<String>) -> ProtocolError {
    ProtocolError::Invalid { reason: message.into() }
}

fn key32(bytes: &[u8], what: &str) -> R<Zeroizing<[u8; 32]>> {
    let a: [u8; 32] = bytes.try_into().map_err(|_| invalid(format!("{what} must be 32 bytes")))?;
    Ok(Zeroizing::new(a))
}

fn nonce12(bytes: &[u8]) -> R<[u8; 12]> {
    bytes.try_into().map_err(|_| invalid("a nonce is 12 bytes"))
}

fn json_err(e: serde_json::Error) -> ProtocolError {
    invalid(format!("bad JSON: {e}"))
}

// ─── Records ─────────────────────────────────────────────────────────────────

/// AES-256-GCM output: version, nonce and ciphertext, base64url.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct VspEnvelope {
    pub v: u32,
    pub n: String,
    pub c: String,
}

impl From<vsp::Envelope> for VspEnvelope {
    fn from(e: vsp::Envelope) -> Self {
        VspEnvelope { v: e.v, n: e.n, c: e.c }
    }
}

impl From<&VspEnvelope> for vsp::Envelope {
    fn from(e: &VspEnvelope) -> Self {
        vsp::Envelope { v: e.v, n: e.n.clone(), c: e.c.clone() }
    }
}

/// A key sealed to someone's X-Wing public key.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct VspWrappedKey {
    pub v: u32,
    pub kem: String,
    pub n: String,
    pub c: String,
}

impl From<vsp::WrappedKey> for VspWrappedKey {
    fn from(w: vsp::WrappedKey) -> Self {
        VspWrappedKey { v: w.v, kem: w.kem, n: w.n, c: w.c }
    }
}

impl From<&VspWrappedKey> for vsp::WrappedKey {
    fn from(w: &VspWrappedKey) -> Self {
        vsp::WrappedKey { v: w.v, kem: w.kem.clone(), n: w.n.clone(), c: w.c.clone() }
    }
}

/// Ed25519 and ML-DSA-65 together; both must verify.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct VspSignature {
    pub v: u32,
    pub ed25519: String,
    pub mldsa65: String,
}

impl From<vsp::Signature> for VspSignature {
    fn from(s: vsp::Signature) -> Self {
        VspSignature { v: s.v, ed25519: s.ed25519, mldsa65: s.mldsa65 }
    }
}

impl From<&VspSignature> for vsp::Signature {
    fn from(s: &VspSignature) -> Self {
        vsp::Signature { v: s.v, ed25519: s.ed25519.clone(), mldsa65: s.mldsa65.clone() }
    }
}

/// A person's three private seeds.
#[derive(uniffi::Record, Clone)]
pub struct VspPrivateKeys {
    pub xwing: Vec<u8>,
    pub ed25519: Vec<u8>,
    pub mldsa65: Vec<u8>,
}

impl VspPrivateKeys {
    fn keys(&self) -> R<PrivateKeys> {
        Ok(PrivateKeys { xwing: key32(&self.xwing, "xwing")?, ed25519: key32(&self.ed25519, "ed25519")?, mldsa65: key32(&self.mldsa65, "mldsa65")? })
    }
}

/// A person's public keys, raw.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct VspPublicKeys {
    pub xwing: Vec<u8>,
    pub ed25519: Vec<u8>,
    pub mldsa65: Vec<u8>,
}

impl VspPublicKeys {
    fn keys(&self) -> R<PublicKeys> {
        let ed25519: [u8; 32] = self.ed25519.as_slice().try_into().map_err(|_| invalid("ed25519 public key must be 32 bytes"))?;
        let json = vsp::KeysJson { v: vsp::VERSION, xwing: b64(&self.xwing), ed25519: b64(&ed25519), mldsa65: b64(&self.mldsa65) };
        Ok(PublicKeys::from_json(&json)?)
    }
}

impl From<PublicKeys> for VspPublicKeys {
    fn from(k: PublicKeys) -> Self {
        VspPublicKeys { xwing: k.xwing, ed25519: k.ed25519.to_vec(), mldsa65: k.mldsa65 }
    }
}

#[derive(uniffi::Record, Clone)]
pub struct VspEncapsulation {
    pub secret: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// What a wrapped key is and exactly which recipient key it was made for (spec §8.1).
/// `what`: vault-key, team-key or org-recovery-key. `kind`: user, team or recovery.
#[derive(uniffi::Record, Clone, Debug)]
pub struct VspBinding {
    pub what: String,
    pub key_id: String,
    pub epoch: u64,
    pub kind: String,
    pub recipient_id: String,
    pub recipient_epoch: u64,
}

impl VspBinding {
    fn binding(&self) -> R<Binding> {
        let what = match self.what.as_str() {
            "vault-key" => KeyType::VaultKey,
            "team-key" => KeyType::TeamKey,
            "org-recovery-key" => KeyType::OrgRecoveryKey,
            other => return Err(invalid(format!("unknown key type {other}"))),
        };
        let kind = kind_of(&self.kind)?;
        Ok(Binding { what, key_id: self.key_id.clone(), epoch: self.epoch, kind, recipient_id: self.recipient_id.clone(), recipient_epoch: self.recipient_epoch })
    }
}

fn kind_of(kind: &str) -> R<RecipientKind> {
    match kind {
        "user" => Ok(RecipientKind::User),
        "team" => Ok(RecipientKind::Team),
        "recovery" => Ok(RecipientKind::Recovery),
        other => Err(invalid(format!("unknown recipient kind {other}"))),
    }
}

// ─── Keys and sealing (spec §3–§5) ───────────────────────────────────────────

/// Argon2id over the normalised password.
#[uniffi::export]
pub fn vsp_master_key(password: String, salt: Vec<u8>, m: u32, t: u32, p: u32) -> R<Vec<u8>> {
    Ok(vsp::derive_master_key(&password, &salt, &Kdf { alg: KdfAlg::Argon2id, m, t, p })?.to_vec())
}

/// HKDF-SHA256 with an empty salt, 32 bytes.
#[uniffi::export]
pub fn vsp_hkdf(ikm: Vec<u8>, info: String) -> Vec<u8> {
    vsp::hkdf(&ikm, &info).to_vec()
}

/// AES-256-GCM. `nonce` is for test vectors only; leave it out.
#[uniffi::export]
pub fn vsp_seal(key: Vec<u8>, plaintext: Vec<u8>, aad: String, nonce: Option<Vec<u8>>) -> R<VspEnvelope> {
    Ok(match nonce {
        Some(n) => vsp::seal_with_nonce(&key, &plaintext, &aad, &nonce12(&n)?)?,
        None => vsp::seal(&key, &plaintext, &aad)?,
    }
    .into())
}

#[uniffi::export]
pub fn vsp_open(key: Vec<u8>, envelope: VspEnvelope, aad: String) -> R<Vec<u8>> {
    Ok(vsp::open(&key, &(&envelope).into(), &aad)?.to_vec())
}

#[uniffi::export]
pub fn vsp_encrypt_attachment(file_key: Vec<u8>, data: Vec<u8>, id: String, nonce: Option<Vec<u8>>) -> R<Vec<u8>> {
    Ok(match nonce {
        Some(n) => vsp::encrypt_attachment_with_nonce(&file_key, &data, &id, &nonce12(&n)?)?,
        None => vsp::encrypt_attachment(&file_key, &data, &id)?,
    })
}

#[uniffi::export]
pub fn vsp_decrypt_attachment(file_key: Vec<u8>, blob: Vec<u8>, id: String) -> R<Vec<u8>> {
    Ok(vsp::decrypt_attachment(&file_key, &blob, &id)?.to_vec())
}

#[uniffi::export]
pub fn vsp_xwing_public_key(seed: Vec<u8>) -> R<Vec<u8>> {
    Ok(vsp::xwing_public_key(&*key32(&seed, "seed")?))
}

#[uniffi::export]
pub fn vsp_xwing_encapsulate(public_key: Vec<u8>) -> R<VspEncapsulation> {
    let (secret, ciphertext) = vsp::xwing_encapsulate(&public_key)?;
    Ok(VspEncapsulation { secret: secret.to_vec(), ciphertext })
}

#[uniffi::export]
pub fn vsp_xwing_decapsulate(seed: Vec<u8>, ciphertext: Vec<u8>) -> R<Vec<u8>> {
    Ok(vsp::xwing_decapsulate(&*key32(&seed, "seed")?, &ciphertext).map_err(|_| ProtocolError::Decrypt)?.to_vec())
}

#[uniffi::export]
pub fn vsp_public_keys(keys: VspPrivateKeys) -> R<VspPublicKeys> {
    Ok(keys.keys()?.public_keys().into())
}

/// The fingerprint people compare to check each other's keys.
#[uniffi::export]
pub fn vsp_fingerprint(keys: VspPublicKeys) -> R<String> {
    Ok(keys.keys()?.fingerprint())
}

#[uniffi::export]
pub fn vsp_sign(keys: VspPrivateKeys, message: Vec<u8>) -> R<VspSignature> {
    Ok(keys.keys()?.sign(&message).into())
}

#[uniffi::export]
pub fn vsp_verify(keys: VspPublicKeys, message: Vec<u8>, signature: VspSignature) -> bool {
    keys.keys().is_ok_and(|k| k.verify(&message, &(&signature).into()))
}

#[uniffi::export]
pub fn vsp_wrap_vault_key(recipient_xwing: Vec<u8>, vault_key: Vec<u8>, vault: String, user: String) -> R<VspWrappedKey> {
    Ok(vsp::wrap_vault_key(&recipient_xwing, &vault_key, &vault, &user)?.into())
}

#[uniffi::export]
pub fn vsp_unwrap_vault_key(keys: VspPrivateKeys, wrapped: VspWrappedKey, vault: String, user: String) -> R<Vec<u8>> {
    Ok(vsp::unwrap_vault_key(&keys.keys()?, &(&wrapped).into(), &vault, &user)?.to_vec())
}

#[uniffi::export]
pub fn vsp_recovery_key_text(key: Vec<u8>) -> R<String> {
    Ok(vsp::recovery_key_to_text(&*key32(&key, "a recovery key")?))
}

#[uniffi::export]
pub fn vsp_recovery_key_from_text(text: String) -> R<Vec<u8>> {
    Ok(vsp::recovery_key_from_text(&text)?.to_vec())
}

// ─── Organisations: wrapped keys, items, grants (spec §8) ────────────────────

#[uniffi::export]
pub fn org_wrap(key: Vec<u8>, recipient_xwing: Vec<u8>, binding: VspBinding) -> R<VspWrappedKey> {
    Ok(org::wrap_key(&recipient_xwing, &key, &binding.binding()?)?.into())
}

#[uniffi::export]
pub fn org_unwrap(wrapped: VspWrappedKey, xwing_seed: Vec<u8>, binding: VspBinding) -> R<Vec<u8>> {
    Ok(org::unwrap_key(&*key32(&xwing_seed, "seed")?, &(&wrapped).into(), &binding.binding()?)?.to_vec())
}

#[uniffi::export]
pub fn org_seal_recovery_kit(kit_key: Vec<u8>, recovery_seed: Vec<u8>, org_id: String, epoch: u64, nonce: Option<Vec<u8>>) -> R<VspEnvelope> {
    let (kit, seed) = (key32(&kit_key, "the kit key")?, key32(&recovery_seed, "the recovery seed")?);
    Ok(match nonce {
        Some(n) => org::seal_recovery_kit_with_nonce(&kit, &seed, &org_id, epoch, &nonce12(&n)?)?,
        None => org::seal_recovery_kit(&kit, &seed, &org_id, epoch)?,
    }
    .into())
}

#[uniffi::export]
pub fn org_open_recovery_kit(kit_key: Vec<u8>, envelope: VspEnvelope, org_id: String, epoch: u64) -> R<Vec<u8>> {
    Ok(org::open_recovery_kit(&*key32(&kit_key, "the kit key")?, &(&envelope).into(), &org_id, epoch)?.to_vec())
}

fn item_data(json: &str) -> R<ItemData> {
    serde_json::from_str(json).map_err(json_err)
}

fn to_item_json(item: &ItemV2) -> R<String> {
    serde_json::to_string(item).map_err(json_err)
}

/// Seals an item as version 2 with a new item key; returns its stored JSON ({v, e, k, n, c}). The key and nonces
/// are for test vectors only.
#[uniffi::export]
pub fn org_seal_item(
    plaintext: Vec<u8>,
    vault_key: Vec<u8>,
    epoch: u64,
    vault: String,
    item: String,
    item_key: Option<Vec<u8>>,
    key_nonce: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
) -> R<String> {
    let item_key = match item_key {
        Some(k) => key32(&k, "the item key")?,
        None => Zeroizing::new(pass_core::encoding::random::<32>()),
    };
    let nonces = match (key_nonce, nonce) {
        (Some(kn), Some(n)) => Some((nonce12(&kn)?, nonce12(&n)?)),
        (None, None) => None,
        _ => return Err(invalid("give both nonces or neither")),
    };
    let sealed = items::seal_item_with(&vault_key, epoch, &vault, &item, &plaintext, &item_key, nonces.as_ref().map(|(a, b)| (a, b)))?;
    to_item_json(&sealed)
}

/// Opens an item in either format, from its stored JSON.
#[uniffi::export]
pub fn org_open_item(item_json: String, vault_key: Vec<u8>, epoch: u64, vault: String, item: String) -> R<Vec<u8>> {
    Ok(items::open_item(&vault_key, epoch, &vault, &item, &item_data(&item_json)?)?.to_vec())
}

/// The item under the vault's next key (epoch + 1).
#[uniffi::export]
pub fn org_rewrap_item(item_json: String, old_key: Vec<u8>, epoch: u64, new_key: Vec<u8>, vault: String, item: String, key_nonce: Option<Vec<u8>>) -> R<String> {
    let data = item_data(&item_json)?;
    let sealed = match key_nonce {
        Some(n) => org::rewrap_item_with_nonce(&old_key, epoch, &new_key, &vault, &item, &data, &nonce12(&n)?)?,
        None => org::rewrap_item(&old_key, epoch, &new_key, &vault, &item, &data)?,
    };
    to_item_json(&sealed)
}

#[uniffi::export]
pub fn org_key_commitment(key: Vec<u8>) -> String {
    org::key_commitment(&key)
}

/// What the signer signs when giving `binding`'s vault key to someone with `role`. `org_id` is None for a person's vault.
#[uniffi::export]
pub fn org_grant_message(org_id: Option<String>, binding: VspBinding, role: String, vault_key: Vec<u8>, signer: String) -> R<Vec<u8>> {
    if binding.what != "vault-key" {
        return Err(invalid("bad recipient or role"));
    }
    let role = serde_json::from_value(serde_json::Value::String(role)).map_err(|_| invalid("bad recipient or role"))?;
    let grant = org::Grant {
        org_id,
        vault_id: binding.key_id.clone(),
        epoch: binding.epoch,
        kind: kind_of(&binding.kind)?,
        recipient_id: binding.recipient_id.clone(),
        recipient_epoch: binding.recipient_epoch,
        role,
        signer_id: signer,
    };
    Ok(org::grant_message(&grant, &vault_key)?)
}

#[uniffi::export]
pub fn org_key_hash(keys: VspPublicKeys) -> R<String> {
    Ok(org::key_hash(&keys.keys()?))
}

#[uniffi::export]
pub fn org_xwing_key_hash(xwing: Vec<u8>) -> String {
    org::xwing_key_hash(&xwing)
}

// ─── The organisation log (spec §8.4) ────────────────────────────────────────

fn state_of(json: Option<String>) -> R<Option<OrgState>> {
    json.map(|j| serde_json::from_str(&j).map_err(json_err)).transpose()
}

fn state_json(state: &OrgState) -> R<String> {
    serde_json::to_string(state).map_err(json_err)
}

/// A new signed entry after `state_json` (None for the first); returns the entry's JSON.
#[uniffi::export]
pub fn org_new_entry(keys: VspPrivateKeys, org_id: String, state_json: Option<String>, signer: String, kind: String, args: Vec<String>) -> R<String> {
    let state = state_of(state_json)?;
    let entry = org::new_entry(&keys.keys()?, &org_id, state.as_ref(), &signer, &kind, &args)?;
    serde_json::to_string(&entry).map_err(json_err)
}

/// One entry on top of `before_json`; `keys` are the public keys the log may name. Returns the new state's JSON.
#[uniffi::export]
pub fn org_apply_entry(before_json: Option<String>, entry_json: String, keys: Vec<VspPublicKeys>) -> R<String> {
    let before = state_of(before_json)?;
    let entry: LogEntry = serde_json::from_str(&entry_json).map_err(|_| ProtocolError::Log { code: "invalid".into(), reason: "not a log entry".into() })?;
    let mut by_hash = BTreeMap::new();
    for k in keys {
        let k = k.keys()?;
        by_hash.insert(org::key_hash(&k), k);
    }
    state_json(&org::apply_entry(before.as_ref(), &entry, &by_hash)?)
}

/// Replays a whole log (a JSON array of entries) against what this device pinned.
#[uniffi::export]
pub fn org_verify_log(entries_json: String, keys: Vec<VspPublicKeys>, pin_seq: Option<u64>, pin_hash: Option<String>) -> R<String> {
    let entries: Vec<LogEntry> = serde_json::from_str(&entries_json).map_err(|_| ProtocolError::Log { code: "invalid".into(), reason: "not a log".into() })?;
    let keys = keys.iter().map(VspPublicKeys::keys).collect::<R<Vec<_>>>()?;
    let pin = match (pin_seq, pin_hash) {
        (Some(seq), Some(hash)) => Some(LogPin { seq, hash }),
        _ => None,
    };
    state_json(&org::verify_log(&entries, &keys, pin.as_ref())?)
}

/// An entry's hash: what the next entry's `prev` and a pin hold. Leaves the signature out.
#[uniffi::export]
pub fn org_entry_hash(entry_json: String) -> R<String> {
    let entry: LogEntry = serde_json::from_str(&entry_json).map_err(|_| invalid("not a log entry"))?;
    Ok(org::entry_hash(&entry))
}

// ─── Passkeys (spec §6) ──────────────────────────────────────────────────────

/// A passkey just made for a site.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PasskeyNew {
    /// PKCS#8 DER: the login keeps it base64url in `passkeys[].key`.
    pub private_key: Vec<u8>,
    pub credential_id: Vec<u8>,
    /// What the site gets back ("none" attestation).
    pub attestation_object: Vec<u8>,
}

/// A signed sign-in for a site.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PasskeyAssertion {
    pub authenticator_data: Vec<u8>,
    /// DER ECDSA over authenticator data ‖ client data hash.
    pub signature: Vec<u8>,
}

/// Makes an ES256 passkey for `rp_id`.
#[uniffi::export]
pub fn passkey_new(rp_id: String) -> PasskeyNew {
    let made = pass_core::passkey::create(&rp_id);
    PasskeyNew { private_key: made.private_key, credential_id: made.credential_id, attestation_object: made.attestation_object }
}

/// Signs a sign-in to `rp_id` with a stored key (PKCS#8 or SEC1 DER).
#[uniffi::export]
pub fn passkey_assert(private_key: Vec<u8>, rp_id: String, client_data_hash: Vec<u8>) -> R<PasskeyAssertion> {
    let a = pass_core::passkey::assert(&private_key, &rp_id, &client_data_hash).map_err(|e| invalid(e.to_string()))?;
    Ok(PasskeyAssertion { authenticator_data: a.authenticator_data, signature: a.signature })
}

/// The attestation object for a stored key, as `passkey_new` returned it.
#[uniffi::export]
pub fn passkey_attestation(private_key: Vec<u8>, rp_id: String, credential_id: Vec<u8>) -> R<Vec<u8>> {
    pass_core::passkey::attestation(&private_key, &rp_id, &credential_id).map_err(|e| invalid(e.to_string()))
}
