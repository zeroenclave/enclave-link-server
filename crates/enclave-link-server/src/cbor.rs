//! Minimal deterministic CBOR (RFC 8949 §4.2.1) for the tunnel messages.
//!
//! Supports exactly what the API uses: unsigned integers, byte and text strings, arrays,
//! maps with text keys, booleans and null. Decoding is strict: indefinite lengths, tags,
//! floats, negative integers, non-shortest heads and unsorted or duplicate map keys are
//! rejected, so every accepted message re-encodes to the same bytes.

use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Keys are kept in deterministic order (encoded-key bytewise order) when encoding.
    Map(BTreeMap<String, Value>),
    Bool(bool),
    Null,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DecodeError;

const MAX_DEPTH: usize = 16;

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn encode_key(k: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(k.len() + 3);
    head(&mut v, 3, k.len() as u64);
    v.extend_from_slice(k.as_bytes());
    v
}

impl Value {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Value::Uint(n) => head(out, 0, *n),
            Value::Bytes(b) => {
                head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Value::Text(t) => {
                head(out, 3, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            Value::Array(a) => {
                head(out, 4, a.len() as u64);
                for v in a {
                    v.encode_into(out);
                }
            }
            Value::Map(m) => {
                head(out, 5, m.len() as u64);
                let mut entries: Vec<(Vec<u8>, &Value)> =
                    m.iter().map(|(k, v)| (encode_key(k), v)).collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (k, v) in entries {
                    out.extend_from_slice(&k);
                    v.encode_into(out);
                }
            }
            Value::Bool(false) => out.push(0xf4),
            Value::Bool(true) => out.push(0xf5),
            Value::Null => out.push(0xf6),
        }
    }

    /// Strict decode of exactly one item that fills `data`.
    pub fn decode(data: &[u8]) -> Result<Value, DecodeError> {
        let mut pos = 0;
        let v = decode_item(data, &mut pos, 0)?;
        if pos != data.len() {
            return Err(DecodeError);
        }
        Ok(v)
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(m) => m.get(key),
            _ => None,
        }
    }

    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }
}

fn take<'a>(data: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], DecodeError> {
    let end = pos.checked_add(n).ok_or(DecodeError)?;
    if end > data.len() {
        return Err(DecodeError);
    }
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

fn read_head(data: &[u8], pos: &mut usize) -> Result<(u8, u8, u64), DecodeError> {
    let b = take(data, pos, 1)?[0];
    let (major, info) = (b >> 5, b & 0x1f);
    let n = match info {
        0..=23 => info as u64,
        24 => {
            let v = take(data, pos, 1)?[0] as u64;
            if v < 24 {
                return Err(DecodeError);
            }
            v
        }
        25 => {
            let v = u16::from_be_bytes(take(data, pos, 2)?.try_into().unwrap()) as u64;
            if v <= 0xff {
                return Err(DecodeError);
            }
            v
        }
        26 => {
            let v = u32::from_be_bytes(take(data, pos, 4)?.try_into().unwrap()) as u64;
            if v <= 0xffff {
                return Err(DecodeError);
            }
            v
        }
        27 => {
            let v = u64::from_be_bytes(take(data, pos, 8)?.try_into().unwrap());
            if v <= 0xffff_ffff {
                return Err(DecodeError);
            }
            v
        }
        _ => return Err(DecodeError),
    };
    Ok((major, info, n))
}

fn decode_item(data: &[u8], pos: &mut usize, depth: usize) -> Result<Value, DecodeError> {
    if depth > MAX_DEPTH {
        return Err(DecodeError);
    }
    let (major, info, n) = read_head(data, pos)?;
    let len = |n: u64| usize::try_from(n).map_err(|_| DecodeError);
    match major {
        0 => Ok(Value::Uint(n)),
        2 => Ok(Value::Bytes(take(data, pos, len(n)?)?.to_vec())),
        3 => {
            let s = take(data, pos, len(n)?)?;
            Ok(Value::Text(
                std::str::from_utf8(s).map_err(|_| DecodeError)?.to_owned(),
            ))
        }
        4 => {
            let n = len(n)?;
            if n > data.len() {
                return Err(DecodeError);
            }
            let mut a = Vec::with_capacity(n);
            for _ in 0..n {
                a.push(decode_item(data, pos, depth + 1)?);
            }
            Ok(Value::Array(a))
        }
        5 => {
            let n = len(n)?;
            if n > data.len() {
                return Err(DecodeError);
            }
            let mut m = BTreeMap::new();
            let mut last: Option<Vec<u8>> = None;
            for _ in 0..n {
                let start = *pos;
                let k = match decode_item(data, pos, depth + 1)? {
                    Value::Text(t) => t,
                    _ => return Err(DecodeError),
                };
                let raw = data[start..*pos].to_vec();
                if last.as_ref().is_some_and(|prev| raw <= *prev) {
                    return Err(DecodeError);
                }
                last = Some(raw);
                let v = decode_item(data, pos, depth + 1)?;
                m.insert(k, v);
            }
            Ok(Value::Map(m))
        }
        7 => match info {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            _ => Err(DecodeError),
        },
        _ => Err(DecodeError),
    }
}

/// Builds a map value from `(key, value)` pairs.
pub fn map<'a>(entries: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_order() {
        let v = map([
            ("op", Value::Text("write".into())),
            ("exp", Value::Bytes(vec![0; 16])),
            ("slot", Value::Uint(1)),
            ("data", Value::Bytes(vec![7; 300])),
        ]);
        let e = v.encode();
        // shorter keys sort first: "op" < "exp" < "data" < "slot"
        assert_eq!(&e[1..4], &[0x62, b'o', b'p']);
        assert_eq!(Value::decode(&e).unwrap(), v);
    }

    #[test]
    fn rejects_non_canonical() {
        assert!(Value::decode(&[0x18, 0x05]).is_err()); // 5 not in shortest form
        assert!(Value::decode(&[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02]).is_err()); // unsorted keys
        assert!(Value::decode(&[0x9f, 0xff]).is_err()); // indefinite
        assert!(Value::decode(&[0x20]).is_err()); // negative
        assert!(Value::decode(&[0x01, 0x02]).is_err()); // trailing
    }
}
