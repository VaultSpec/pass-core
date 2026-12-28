//! Passkeys as VaultSpec Pass makes and uses them (protocol §6, Passkeys; vectors: `passkeys` in test-vectors.json).
//!
//! ES256 only. Attestation is always "none" and the signature counter always 0, as for every synced passkey. A
//! login keeps each passkey's private key as PKCS#8 DER, base64url, in `passkeys[].key`.

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use sha2_10::{Digest, Sha256};

use crate::encoding::random;

/// VaultSpec Pass's authenticator id (4ae848f4-c645-4695-beb7-91d35893e63e).
pub const AAGUID: [u8; 16] = [0x4a, 0xe8, 0x48, 0xf4, 0xc6, 0x45, 0x46, 0x95, 0xbe, 0xb7, 0x91, 0xd3, 0x58, 0x93, 0xe6, 0x3e];
/// User present, user verified, backup eligible, backed up.
pub const ASSERTION_FLAGS: u8 = 0x1D;
/// The same, plus attested credential data.
pub const REGISTRATION_FLAGS: u8 = 0x5D;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("This passkey's key is damaged.")]
pub struct BadKey;

/// A passkey just made for a site: what the login keeps and what the site gets back.
pub struct NewPasskey {
    /// PKCS#8 DER.
    pub private_key: Vec<u8>,
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// A signed sign-in for a site.
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    /// DER ECDSA over authenticator data ‖ client data hash.
    pub signature: Vec<u8>,
}

/// Makes a passkey for `rp_id`, with a random 16-byte credential id.
pub fn create(rp_id: &str) -> NewPasskey {
    let key = SigningKey::random(&mut rand_core06::OsRng);
    let credential_id = random::<16>().to_vec();
    let auth_data = registration_auth_data(rp_id, &credential_id, key.verifying_key());
    NewPasskey {
        private_key: key.to_pkcs8_der().expect("a P-256 key always encodes").as_bytes().to_vec(),
        credential_id,
        attestation_object: attestation_object(&auth_data),
    }
}

/// Reads a stored key: PKCS#8 DER, or the SEC1 DER some other apps export.
pub fn private_key(der: &[u8]) -> Result<SigningKey, BadKey> {
    SigningKey::from_pkcs8_der(der).or_else(|_| p256::SecretKey::from_sec1_der(der).map(SigningKey::from)).map_err(|_| BadKey)
}

/// The attestation object for a stored key, as [`create`] returned it.
pub fn attestation(private_key_der: &[u8], rp_id: &str, credential_id: &[u8]) -> Result<Vec<u8>, BadKey> {
    let key = private_key(private_key_der)?;
    Ok(attestation_object(&registration_auth_data(rp_id, credential_id, key.verifying_key())))
}

/// Signs a sign-in to `rp_id`.
pub fn assert(private_key_der: &[u8], rp_id: &str, client_data_hash: &[u8]) -> Result<Assertion, BadKey> {
    let key = private_key(private_key_der)?;
    let authenticator_data = assertion_auth_data(rp_id);
    let signature: Signature = key.sign(&[authenticator_data.as_slice(), client_data_hash].concat());
    Ok(Assertion { authenticator_data, signature: signature.to_der().as_bytes().to_vec() })
}

pub fn verify(key: &VerifyingKey, authenticator_data: &[u8], client_data_hash: &[u8], signature: &[u8]) -> bool {
    Signature::from_der(signature).is_ok_and(|sig| key.verify(&[authenticator_data, client_data_hash].concat(), &sig).is_ok())
}

pub fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

/// COSE_Key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}, in CTAP2 canonical order.
pub fn cose_public_key(key: &VerifyingKey) -> Vec<u8> {
    let point = key.to_encoded_point(false);
    let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
    bytes(&mut out, point.x().expect("uncompressed point"));
    out.push(0x22);
    bytes(&mut out, point.y().expect("uncompressed point"));
    out
}

pub fn registration_auth_data(rp_id: &str, credential_id: &[u8], key: &VerifyingKey) -> Vec<u8> {
    let mut out = rp_id_hash(rp_id).to_vec();
    out.push(REGISTRATION_FLAGS);
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&AAGUID);
    out.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    out.extend_from_slice(credential_id);
    out.extend_from_slice(&cose_public_key(key));
    out
}

pub fn assertion_auth_data(rp_id: &str) -> Vec<u8> {
    let mut out = rp_id_hash(rp_id).to_vec();
    out.extend_from_slice(&[ASSERTION_FLAGS, 0, 0, 0, 0]);
    out
}

/// {"fmt": "none", "attStmt": {}, "authData": …}, in CTAP2 canonical order.
pub fn attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa3];
    text(&mut out, "fmt");
    text(&mut out, "none");
    text(&mut out, "attStmt");
    out.push(0xa0);
    text(&mut out, "authData");
    bytes(&mut out, auth_data);
    out
}

/// A CBOR head: major type and length.
fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..24 => out.push(m | n as u8),
        24..0x100 => out.extend_from_slice(&[m | 24, n as u8]),
        0x100..0x1_0000 => {
            out.push(m | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..0x1_0000_0000 => {
            out.push(m | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

fn bytes(out: &mut Vec<u8>, b: &[u8]) {
    head(out, 2, b.len() as u64);
    out.extend_from_slice(b);
}

fn text(out: &mut Vec<u8>, s: &str) {
    head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}
