//! What the apps show about an SSH public key (spec/protocol.md § SSH keys): its type and size, and its fingerprint as
//! `ssh-keygen -l` prints it. Checked against `ssh-vectors.json`.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};

/// The decoded blob of an `authorized_keys` line: `<type> <base64 blob> [comment]`.
fn blob(public_key: &str) -> Option<Vec<u8>> {
    let mut parts = public_key.split_whitespace();
    let kind = parts.next()?;
    let data = STANDARD.decode(parts.next()?).ok()?;
    // The blob starts with its own type name, which must match the line's
    (read_string(&data, 0)?.0 == kind.as_bytes()).then_some(data)
}

/// An SSH wire string at `at`: its bytes and where the next field starts.
fn read_string(data: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
    let start = at + 4;
    Some((data.get(start..start.checked_add(len)?)?, start + len))
}

/// `SHA256:` and the unpadded base64 of SHA-256 over the key's blob.
pub fn fingerprint(public_key: &str) -> Option<String> {
    let data = blob(public_key)?;
    Some(format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&data))))
}

/// "Ed25519", "RSA 4096", "ECDSA P-256", "Security Key", or the type name.
pub fn describe(public_key: &str) -> Option<String> {
    let data = blob(public_key)?;
    let (kind, next) = read_string(&data, 0)?;
    let kind = std::str::from_utf8(kind).ok()?;
    Some(match kind {
        "ssh-ed25519" => "Ed25519".into(),
        "ssh-rsa" => {
            let (_, after_e) = read_string(&data, next)?;
            let (n, _) = read_string(&data, after_e)?;
            let n: &[u8] = &n[n.iter().take_while(|b| **b == 0).count()..];
            match n.first() {
                Some(first) => format!("RSA {}", n.len() * 8 - first.leading_zeros() as usize),
                None => "RSA".into(),
            }
        }
        k if k.starts_with("ecdsa-sha2-nistp") => format!("ECDSA P-{}", &k["ecdsa-sha2-nistp".len()..]),
        k if k.starts_with("sk-") => "Security Key".into(),
        k => k.into(),
    })
}
