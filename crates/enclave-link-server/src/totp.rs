//! TOTP (RFC 6238: SHA-1, 6 digits, 30 s) for the admin login.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

pub const STEP: u64 = 30;

/// RFC 4648 Base32 without padding (authenticator apps expect it).
pub fn base32(data: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(A[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// HOTP value for counter `c` (RFC 4226).
pub fn hotp(secret: &[u8], c: u64) -> u32 {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret).expect("any key length");
    mac.update(&c.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let v = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    v % 1_000_000
}

/// The time step a code matches (now ±1), if any.
pub fn verify(secret: &[u8], code: &str, now_s: u64) -> Option<u64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let t = now_s / STEP;
    [t.saturating_sub(1), t, t + 1]
        .into_iter()
        .find(|&s| hotp(secret, s) == want)
}

pub fn uri(secret: &[u8]) -> String {
    format!(
        "otpauth://totp/Enclave%20Link%20Server?secret={}&issuer=Enclave%20Link%20Server&algorithm=SHA1&digits=6&period=30",
        base32(secret)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1() {
        // RFC 6238 Appendix B, SHA-1 seed, last 6 digits
        let seed = b"12345678901234567890";
        assert_eq!(hotp(seed, 59 / 30), 287_082);
        assert_eq!(hotp(seed, 1_111_111_109 / 30), 81_804);
        assert_eq!(hotp(seed, 20_000_000_000 / 30), 353_130);
        assert_eq!(verify(seed, "287082", 59), Some(1));
        assert_eq!(verify(seed, "287082", 89), Some(1));
        assert_eq!(verify(seed, "287082", 119), None);
        assert_eq!(
            base32(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
    }
}
