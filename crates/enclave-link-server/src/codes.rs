//! Identifiers, fingerprints, codes and constants.

use sha2::{Digest, Sha256};

/// Slot size, 8 MiB.
pub const SLOT: u64 = 8_388_608;
/// Header region of slots 0 and 1.
pub const HREG: u64 = 65_536;
/// Smallest container.
pub const MIN_SLOTS: u32 = 128;

/// `LABEL("x")` = `"zeroenclave v1 x"`.
pub fn label(x: &str) -> Vec<u8> {
    let mut v = b"zeroenclave v1 ".to_vec();
    v.extend_from_slice(x.as_bytes());
    v
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub(crate) const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Crockford Base32, big-endian bits, zero-padded to a multiple of 5.
pub fn crockford(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(CROCKFORD[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(CROCKFORD[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn groups(s: &str, sep: char) -> String {
    s.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(&sep.to_string())
}

/// `device_fp = SHA-256(LABEL("link-device") || device_id)`.
pub fn device_fp(device_id: &[u8; 32]) -> [u8; 32] {
    sha256(&[&label("link-device"), device_id])
}

/// Short device fingerprint `XXXX·XXXX` for the web UI.
pub fn device_short(device_id: &[u8; 32]) -> String {
    let s = crockford(&device_fp(device_id)[..5]);
    format!("{}·{}", &s[..4], &s[4..])
}

/// `server_fp = SHA-256(LABEL("link-server") || server_id)`.
pub fn server_fp(server_id: &[u8; 32]) -> [u8; 32] {
    sha256(&[&label("link-server"), server_id])
}

/// 16-character comparison string `XXXX-XXXX-XXXX-XXXX` of a 32-byte fingerprint.
pub fn compare_string(fp: &[u8; 32]) -> String {
    groups(&crockford(&fp[..10]), '-')
}

/// `spki_fp = SHA-256(SubjectPublicKeyInfo DER)`.
pub fn spki_fp(spki_der: &[u8]) -> [u8; 32] {
    sha256(&[spki_der])
}

/// Body of `GET /v1/hello`.
pub fn hello_body(server_id: &[u8; 32]) -> Vec<u8> {
    let mut v = b"ZELH".to_vec();
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(server_id);
    v
}

/// Growth stage `k` in slots.
pub fn stage(k: u32) -> u64 {
    let base: u64 = if k.is_multiple_of(2) { 128 } else { 181 };
    base << (k / 2)
}

/// Slots of a reservation in bytes, rounded up.
pub fn reserved_slots(bytes: u64) -> u64 {
    bytes.div_ceil(SLOT)
}

/// Whether `target` is an allowed container size (stage or reservation).
pub fn allowed_size(target: u64, reserved: u64) -> bool {
    if reserved > 0 && target == reserved {
        return true;
    }
    (0..64)
        .map(stage)
        .take_while(|&s| s <= target)
        .any(|s| s == target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crockford_padding() {
        assert_eq!(crockford(&[0xff]), "ZW");
        assert_eq!(crockford(&[0; 5]), "00000000");
    }

    #[test]
    fn stages() {
        let s: Vec<u64> = (0..6).map(stage).collect();
        assert_eq!(s, [128, 181, 256, 362, 512, 724]);
        assert!(allowed_size(2048, 0) && allowed_size(5961, 5961) && !allowed_size(200, 0));
    }
}
