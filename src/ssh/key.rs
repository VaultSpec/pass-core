//! A private key from an `ssh_key` item, ready to sign for the SSH agent (a port of the Mac's SSHSigningKey).
//! Reads unencrypted OpenSSH (Ed25519, RSA, ECDSA P-256/384/521), PKCS#1 RSA, SEC1 ECDSA and PKCS#8 RSA/ECDSA/Ed25519
//! (read by its structure, as the Mac does, so version 2 keys carrying their public key and keys with attributes load).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ed25519_dalek::Signer as _;
use rsa::pkcs1::DecodeRsaPrivateKey as _;
use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
use rsa::traits::PublicKeyParts as _;
use zeroize::Zeroizing;

use super::wire::{Reader, mpint, string};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    Missing,
    Encrypted,
    Unsupported(String),
    Damaged,
}

impl LoadError {
    pub fn message(&self) -> String {
        match self {
            LoadError::Missing => "This item has no private key.".into(),
            LoadError::Encrypted => "Keys protected by a passphrase can't be used by the agent yet.".into(),
            LoadError::Unsupported(t) if t.is_empty() => "This kind of key can't be used by the agent.".into(),
            LoadError::Unsupported(t) => format!("{t} keys can't be used by the agent."),
            LoadError::Damaged => "This private key couldn't be read.".into(),
        }
    }
}

enum Material {
    Ed25519(Zeroizing<[u8; 32]>),
    Rsa(Box<rsa::RsaPrivateKey>),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(Box<p521::ecdsa::SigningKey>),
}

/// SSH_AGENT_RSA_SHA2_256 and _512 (draft-miller-ssh-agent §4.5.1).
pub const RSA_SHA2_256: u32 = 2;
pub const RSA_SHA2_512: u32 = 4;

pub struct SigningKey {
    /// The key as SSH names it: `string type || …`, the same bytes as in an authorized_keys line.
    pub public_blob: Vec<u8>,
    pub comment: String,
    material: Material,
}

const MAGIC: &[u8] = b"openssh-key-v1\0";
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_SECP256K1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x0a];

/// One DER element: its tag, its content and what follows it.
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = d.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize), &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The elements inside a constructed DER value.
fn children(mut d: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = vec![];
    while !d.is_empty() {
        let (tag, content, rest) = tlv(d)?;
        out.push((tag, content));
        d = rest;
    }
    Some(out)
}

/// The base64 body between `-----BEGIN {label}-----` and its end line, ignoring headers and whitespace (keys
/// pasted onto one line included).
fn pem_body(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = start + text[start..].find(&end)?;
    let body: String = text[start..stop]
        .split('\n')
        .filter(|l| !l.contains(':'))
        .flat_map(|l| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    STANDARD.decode(body.trim_end_matches('=')).or_else(|_| STANDARD_NO_PAD.decode(body.trim_end_matches('='))).ok()
}

/// "SHA256:…" as ssh-keygen -l prints it.
pub fn fingerprint(blob: &[u8]) -> String {
    use sha2::Digest as _;
    format!("SHA256:{}", STANDARD_NO_PAD.encode(sha2::Sha256::digest(blob)))
}

/// The type a public key blob names ("ssh-ed25519").
pub fn type_of(blob: &[u8]) -> String {
    Reader::new(blob).string().map(|t| String::from_utf8_lossy(t).into_owned()).unwrap_or_default()
}

/// A public key line's blob ("ssh-ed25519 AAAA… comment").
pub fn blob_of_line(line: &str) -> Option<Vec<u8>> {
    STANDARD.decode(line.split_whitespace().nth(1)?).ok()
}

/// A scalar at the curve's full width (an mpint may drop or add a leading zero).
fn fixed(bytes: &[u8], size: usize) -> Option<Vec<u8>> {
    let trimmed: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    (trimmed.len() <= size).then(|| [vec![0; size - trimmed.len()], trimmed].concat())
}

fn ec_blob(curve: &str, point: &[u8]) -> Vec<u8> {
    let mut out = string(format!("ecdsa-sha2-{curve}").as_bytes());
    out.extend(string(curve.as_bytes()));
    out.extend(string(point));
    out
}

fn rsa_blob(key: &rsa::RsaPrivateKey) -> Vec<u8> {
    let mut out = string(b"ssh-rsa");
    out.extend(string(&mpint(&key.e().to_bytes_be())));
    out.extend(string(&mpint(&key.n().to_bytes_be())));
    out
}

fn ed_blob(public: &[u8; 32]) -> Vec<u8> {
    let mut out = string(b"ssh-ed25519");
    out.extend(string(public));
    out
}

impl SigningKey {
    pub fn from_text(text: &str, comment: &str) -> Result<SigningKey, LoadError> {
        let t = text.trim();
        if t.is_empty() {
            return Err(LoadError::Missing);
        }
        if t.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
            let data = pem_body(t, "OPENSSH PRIVATE KEY").ok_or(LoadError::Damaged)?;
            return Self::openssh(&data, comment);
        }
        if t.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") || t.contains("Proc-Type: 4,ENCRYPTED") {
            return Err(LoadError::Encrypted);
        }
        let (blob, material) = if let Some(der) = pem_body(t, "RSA PRIVATE KEY") {
            let key = rsa::RsaPrivateKey::from_pkcs1_der(&der).map_err(|_| LoadError::Damaged)?;
            (rsa_blob(&key), Material::Rsa(Box::new(key)))
        } else if let Some(der) = pem_body(t, "EC PRIVATE KEY") {
            Self::sec1(&der, None)?
        } else if let Some(der) = pem_body(t, "PRIVATE KEY") {
            Self::pkcs8(&der)?
        } else {
            return Err(LoadError::Damaged);
        };
        Ok(SigningKey { public_blob: blob, comment: comment.to_string(), material })
    }

    /// A SEC1 ECPrivateKey, on the curve named around it (PKCS#8) or the one it names itself.
    fn sec1(der: &[u8], curve: Option<&str>) -> Result<(Vec<u8>, Material), LoadError> {
        let tries: Vec<&str> = match curve {
            Some(c) => vec![c],
            None => vec!["nistp256", "nistp384", "nistp521"],
        };
        for c in tries {
            match c {
                "nistp256" => {
                    if let Ok(k) = p256::SecretKey::from_sec1_der(der) {
                        let point = k.public_key().to_sec1_bytes();
                        return Ok((ec_blob("nistp256", &point), Material::P256(k.into())));
                    }
                }
                "nistp384" => {
                    if let Ok(k) = p384::SecretKey::from_sec1_der(der) {
                        let point = k.public_key().to_sec1_bytes();
                        return Ok((ec_blob("nistp384", &point), Material::P384(k.into())));
                    }
                }
                "nistp521" => {
                    if let Ok(k) = p521::SecretKey::from_sec1_der(der) {
                        let point = k.public_key().to_sec1_bytes();
                        let signing = p521::ecdsa::SigningKey::from_slice(&k.to_bytes()).map_err(|_| LoadError::Damaged)?;
                        return Ok((ec_blob("nistp521", &point), Material::P521(Box::new(signing))));
                    }
                }
                other => return Err(LoadError::Unsupported(other.to_string())),
            }
        }
        if curve.is_some() { Err(LoadError::Damaged) } else { Err(LoadError::Unsupported("This curve's".into())) }
    }

    /// PKCS#8 PrivateKeyInfo / OneAsymmetricKey, by its algorithm's OID.
    fn pkcs8(der: &[u8]) -> Result<(Vec<u8>, Material), LoadError> {
        let damaged = LoadError::Damaged;
        let (tag, body, _) = tlv(der).ok_or(damaged.clone())?;
        let top = children(body).ok_or(damaged.clone())?;
        if tag != 0x30 || top.len() < 3 || top[0].0 != 0x02 || top[1].0 != 0x30 || top[2].0 != 0x04 {
            return Err(damaged);
        }
        let algorithm = children(top[1].1).ok_or(damaged.clone())?;
        let oid = algorithm.first().filter(|a| a.0 == 0x06).map(|a| a.1).ok_or(damaged.clone())?;
        let private = top[2].1;
        match oid {
            OID_RSA => {
                let key = rsa::RsaPrivateKey::from_pkcs1_der(private).map_err(|_| LoadError::Damaged)?;
                Ok((rsa_blob(&key), Material::Rsa(Box::new(key))))
            }
            OID_ED25519 => {
                let (t, seed, _) = tlv(private).ok_or(damaged.clone())?;
                let seed: [u8; 32] = if t == 0x04 { seed.try_into().map_err(|_| LoadError::Damaged)? } else { return Err(damaged) };
                let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes();
                Ok((ed_blob(&public), Material::Ed25519(Zeroizing::new(seed))))
            }
            OID_EC => {
                let curve = algorithm.get(1).filter(|a| a.0 == 0x06).map(|a| a.1);
                let name = match curve {
                    Some(OID_P256) => "nistp256",
                    Some(OID_P384) => "nistp384",
                    Some(OID_P521) => "nistp521",
                    Some(OID_SECP256K1) => return Err(LoadError::Unsupported("secp256k1".into())),
                    Some(_) => return Err(LoadError::Unsupported("This curve's".into())),
                    None => return Self::sec1(private, None),
                };
                Self::sec1(private, Some(name))
            }
            OID_RSA_PSS => Err(LoadError::Unsupported("RSA-PSS".into())),
            OID_ED448 => Err(LoadError::Unsupported("Ed448".into())),
            OID_DSA => Err(LoadError::Unsupported("DSA".into())),
            _ => Err(LoadError::Unsupported(String::new())),
        }
    }

    fn openssh(data: &[u8], fallback: &str) -> Result<SigningKey, LoadError> {
        let damaged = |_| LoadError::Damaged;
        let mut r = Reader::new(data);
        if r.take(MAGIC.len()).map_err(damaged)? != MAGIC {
            return Err(LoadError::Damaged);
        }
        let cipher = r.string().map_err(damaged)?.to_vec();
        r.string().map_err(damaged)?;
        r.string().map_err(damaged)?;
        if r.u32().map_err(damaged)? != 1 {
            return Err(LoadError::Damaged);
        }
        let blob = r.string().map_err(damaged)?.to_vec();
        let section = r.string().map_err(damaged)?;
        if cipher != b"none" {
            return Err(LoadError::Encrypted);
        }
        let mut p = Reader::new(section);
        if p.u32().map_err(damaged)? != p.u32().map_err(damaged)? {
            return Err(LoadError::Damaged);
        }
        let kind = String::from_utf8_lossy(p.string().map_err(damaged)?).into_owned();
        let material = match kind.as_str() {
            "ssh-ed25519" => {
                p.string().map_err(damaged)?;
                let secret = p.string().map_err(damaged)?;
                if secret.len() != 64 {
                    return Err(LoadError::Damaged);
                }
                let seed: [u8; 32] = secret[..32].try_into().map_err(|_| LoadError::Damaged)?;
                Material::Ed25519(Zeroizing::new(seed))
            }
            "ssh-rsa" => {
                let mut next = || p.string().map(rsa::BigUint::from_bytes_be).map_err(damaged);
                let (n, e, d, _iqmp, pp, q) = (next()?, next()?, next()?, next()?, next()?, next()?);
                let key = rsa::RsaPrivateKey::from_components(n, e, d, vec![pp, q]).map_err(|_| LoadError::Damaged)?;
                Material::Rsa(Box::new(key))
            }
            t if t.starts_with("ecdsa-sha2-") => {
                let curve = String::from_utf8_lossy(p.string().map_err(damaged)?).into_owned();
                p.string().map_err(damaged)?;
                let d = p.string().map_err(damaged)?;
                match curve.as_str() {
                    "nistp256" => Material::P256(p256::ecdsa::SigningKey::from_slice(&fixed(d, 32).ok_or(LoadError::Damaged)?).map_err(|_| LoadError::Damaged)?),
                    "nistp384" => Material::P384(p384::ecdsa::SigningKey::from_slice(&fixed(d, 48).ok_or(LoadError::Damaged)?).map_err(|_| LoadError::Damaged)?),
                    "nistp521" => Material::P521(Box::new(p521::ecdsa::SigningKey::from_slice(&fixed(d, 66).ok_or(LoadError::Damaged)?).map_err(|_| LoadError::Damaged)?)),
                    other => return Err(LoadError::Unsupported(other.to_string())),
                }
            }
            other => return Err(LoadError::Unsupported(other.to_string())),
        };
        let comment = p.string().map(|c| String::from_utf8_lossy(c).into_owned()).unwrap_or_default();
        Ok(SigningKey { public_blob: blob, comment: if comment.is_empty() { fallback.to_string() } else { comment }, material })
    }

    pub fn key_type(&self) -> String {
        type_of(&self.public_blob)
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public_blob)
    }

    /// The authorized_keys line.
    pub fn public_key_line(&self) -> String {
        let line = format!("{} {}", self.key_type(), STANDARD.encode(&self.public_blob));
        if self.comment.is_empty() { line } else { format!("{line} {}", self.comment) }
    }

    /// The signature blob for an SSH_AGENT_SIGN_RESPONSE: `string algorithm || string signature`.
    pub fn sign(&self, data: &[u8], flags: u32) -> Vec<u8> {
        let (name, raw): (&str, Vec<u8>) = match &self.material {
            Material::Ed25519(seed) => ("ssh-ed25519", ed25519_dalek::SigningKey::from_bytes(seed).sign(data).to_bytes().to_vec()),
            Material::Rsa(key) => {
                let mut rng = rand_core06::OsRng;
                let key = (**key).clone();
                if flags & RSA_SHA2_512 != 0 {
                    ("rsa-sha2-512", rsa::pkcs1v15::SigningKey::<sha2_10::Sha512>::new(key).sign_with_rng(&mut rng, data).to_vec())
                } else if flags & RSA_SHA2_256 != 0 {
                    ("rsa-sha2-256", rsa::pkcs1v15::SigningKey::<sha2_10::Sha256>::new(key).sign_with_rng(&mut rng, data).to_vec())
                } else {
                    ("ssh-rsa", rsa::pkcs1v15::SigningKey::<sha1_10::Sha1>::new(key).sign_with_rng(&mut rng, data).to_vec())
                }
            }
            Material::P256(k) => {
                let sig: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(k, data);
                let (r, s) = sig.split_bytes();
                ("ecdsa-sha2-nistp256", [string(&mpint(&r)), string(&mpint(&s))].concat())
            }
            Material::P384(k) => {
                let sig: p384::ecdsa::Signature = p384::ecdsa::signature::Signer::sign(k, data);
                let (r, s) = sig.split_bytes();
                ("ecdsa-sha2-nistp384", [string(&mpint(&r)), string(&mpint(&s))].concat())
            }
            Material::P521(k) => {
                let sig: p521::ecdsa::Signature = p521::ecdsa::signature::Signer::sign(k.as_ref(), data);
                let (r, s) = sig.split_bytes();
                ("ecdsa-sha2-nistp521", [string(&mpint(&r)), string(&mpint(&s))].concat())
            }
        };
        [string(name.as_bytes()), string(&raw)].concat()
    }
}

/// Whether `signature` (`string algorithm || string raw`) is the host key's, over `data` (session-bind@openssh.com).
pub fn verify(host_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let check = || -> Option<bool> {
        let (mut key, mut sig) = (Reader::new(host_key), Reader::new(signature));
        let kind = key.string().ok()?;
        let algorithm = sig.string().ok()?;
        let raw = sig.string().ok()?;
        match kind {
            b"ssh-ed25519" => {
                if algorithm != kind {
                    return Some(false);
                }
                let public: [u8; 32] = key.string().ok()?.try_into().ok()?;
                let vk = ed25519_dalek::VerifyingKey::from_bytes(&public).ok()?;
                let s = ed25519_dalek::Signature::from_slice(raw).ok()?;
                Some(vk.verify_strict(data, &s).is_ok())
            }
            b"ecdsa-sha2-nistp521" => {
                if algorithm != kind {
                    return Some(false);
                }
                key.string().ok()?;
                let point = key.string().ok()?;
                let mut rs = Reader::new(raw);
                let (r, s) = (rs.string().ok()?, rs.string().ok()?);
                let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
                let sig = p521::ecdsa::Signature::from_slice(&[fixed(r, 66)?, fixed(s, 66)?].concat()).ok()?;
                Some(p521::ecdsa::signature::Verifier::verify(&vk, data, &sig).is_ok())
            }
            b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" => {
                if algorithm != kind {
                    return Some(false);
                }
                key.string().ok()?;
                let point = key.string().ok()?;
                let mut rs = Reader::new(raw);
                let (r, s) = (rs.string().ok()?, rs.string().ok()?);
                if kind == b"ecdsa-sha2-nistp256" {
                    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
                    let sig = p256::ecdsa::Signature::from_slice(&[fixed(r, 32)?, fixed(s, 32)?].concat()).ok()?;
                    Some(p256::ecdsa::signature::Verifier::verify(&vk, data, &sig).is_ok())
                } else {
                    let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
                    let sig = p384::ecdsa::Signature::from_slice(&[fixed(r, 48)?, fixed(s, 48)?].concat()).ok()?;
                    Some(p384::ecdsa::signature::Verifier::verify(&vk, data, &sig).is_ok())
                }
            }
            b"ssh-rsa" => {
                let e = rsa::BigUint::from_bytes_be(key.string().ok()?);
                let n = rsa::BigUint::from_bytes_be(key.string().ok()?);
                let public = rsa::RsaPublicKey::new(n, e).ok()?;
                let sig = rsa::pkcs1v15::Signature::try_from(raw).ok()?;
                use rsa::signature::Verifier as _;
                Some(match algorithm {
                    b"rsa-sha2-256" => rsa::pkcs1v15::VerifyingKey::<sha2_10::Sha256>::new(public).verify(data, &sig).is_ok(),
                    b"rsa-sha2-512" => rsa::pkcs1v15::VerifyingKey::<sha2_10::Sha512>::new(public).verify(data, &sig).is_ok(),
                    _ => false,
                })
            }
            _ => Some(false),
        }
    };
    check().unwrap_or(false)
}

/// The name known_hosts gives this host key. Hashed names can't be read back, so those show as a fingerprint.
pub fn host_name(host_key: &[u8], known_hosts: &str) -> String {
    for line in known_hosts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 || parts[0].starts_with('#') || parts[0].starts_with('@') || parts[0].starts_with('|') {
            continue;
        }
        if STANDARD.decode(parts[2]).ok().as_deref() != Some(host_key) {
            continue;
        }
        let plain = |h: &&str| h.len() <= 100 && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-_:[]".contains(c));
        if let Some(host) = parts[0].split(',').find(plain) {
            return host.to_string();
        }
    }
    format!("an unnamed host ({})", fingerprint(host_key))
}

/// An unencrypted OpenSSH private key file for an Ed25519 seed, as ssh-keygen writes it.
pub fn openssh_ed25519(seed: &[u8; 32], comment: &str) -> String {
    let public = ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes();
    let blob = ed_blob(&public);
    let check: [u8; 4] = crate::encoding::random();
    let mut private = [check, check].concat();
    private.extend(string(b"ssh-ed25519"));
    private.extend(string(&public));
    private.extend(string(&[seed.as_slice(), public.as_slice()].concat()));
    private.extend(string(comment.as_bytes()));
    let mut pad = 1u8;
    while private.len() % 8 != 0 {
        private.push(pad);
        pad += 1;
    }
    let mut file = MAGIC.to_vec();
    file.extend(string(b"none"));
    file.extend(string(b"none"));
    file.extend(string(b""));
    file.extend(super::wire::u32(1));
    file.extend(string(&blob));
    file.extend(string(&private));
    let body = STANDARD.encode(&file);
    let lines: Vec<&str> = body.as_bytes().chunks(70).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
    let private_text = Zeroizing::new(format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n")));
    private_text.to_string()
}

/// A new Ed25519 key: its private key file and authorized_keys line.
pub fn generate_ed25519(comment: &str) -> (String, String) {
    let seed = Zeroizing::new(crate::encoding::random::<32>());
    let private = openssh_ed25519(&seed, comment);
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let line = format!("ssh-ed25519 {}", STANDARD.encode(ed_blob(&public)));
    (private, if comment.is_empty() { line } else { format!("{line} {comment}") })
}
