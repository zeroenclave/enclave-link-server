//! What lets a new device in: the QR code and the code to type in.

use crate::cbor::{Value, map};
use crate::codes::{CROCKFORD, crockford, label, sha256};

/// Pairing QR text `ZELP1:…`.
pub fn pairing_qr(
    server_id: &[u8; 32],
    addresses: &[String],
    pins: &[[u8; 32]],
    token: &[u8; 32],
) -> String {
    let payload = map([
        ("v", Value::Uint(2)),
        ("k", Value::Bytes(server_id.to_vec())),
        (
            "a",
            Value::Array(addresses.iter().map(|a| Value::Text(a.clone())).collect()),
        ),
        (
            "c",
            Value::Array(pins.iter().map(|p| Value::Bytes(p.to_vec())).collect()),
        ),
        ("t", Value::Bytes(token.to_vec())),
    ])
    .encode();
    let check = sha256(&[&label("pair-checksum"), &payload]);
    let mut raw = payload;
    raw.extend_from_slice(&check[..4]);
    format!("ZELP1:{}", crockford(&raw))
}

/// A code to type in: 20 characters, shown as `XXXXX-XXXXX-XXXXX-XXXXX`. Only characters that are
/// not mistaken for others (no 0, O, 1, I, L), 98 bits.
pub fn pairing_code(mut random: impl FnMut() -> [u8; 32]) -> String {
    let clear = &CROCKFORD[2..];
    let mut out = String::with_capacity(20);
    while out.len() < 20 {
        // the rest of a byte range that 30 does not divide is drawn again
        let fits = random().into_iter().filter(|b| *b < 240);
        let chars = fits.map(|b| clear[usize::from(b) % clear.len()] as char);
        out.extend(chars.take(20 - out.len()));
    }
    out
}

pub fn code_groups(code: &str) -> String {
    let groups: Vec<&str> = (0..code.len())
        .step_by(5)
        .map(|i| &code[i..(i + 5).min(code.len())])
        .collect();
    groups.join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_codes_have_no_mistakable_characters() {
        let mut n = 0u8;
        let code = pairing_code(|| {
            n = n.wrapping_add(1);
            std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(n))
        });
        assert_eq!(code.len(), 20);
        for _ in 0..200 {
            let code = pairing_code(crate::state::random);
            let clear = |c: char| c.is_ascii_alphanumeric() && !"0O1ILU".contains(c);
            assert!(code.len() == 20 && code.chars().all(clear), "{code}");
        }
        let all: std::collections::BTreeSet<u8> = (0..500)
            .flat_map(|_| pairing_code(crate::state::random).into_bytes())
            .collect();
        assert_eq!(all.len(), 30);
        assert_eq!(
            code_groups("ABCDEFGHJKMNPQRSTVWX"),
            "ABCDE-FGHJK-MNPQR-STVWX"
        );
    }
}
