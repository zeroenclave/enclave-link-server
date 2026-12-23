//! Keys and handshake of ZELT v1 (Zero Enclave Link Transport): device and server share a random
//! key since the pairing; whoever does not have it gets nowhere. Every session mixes in a fresh
//! ML-KEM-1024 secret, so a key stolen later does not open what was recorded before.

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::{constant_time, digest, hmac};

use crate::codes::label;

pub const PROLOGUE: &[u8] = b"ZELT v1";
pub const TAG: usize = 16;
/// Public key and ciphertext of ML-KEM-1024 (FIPS 203).
const EK: usize = 1568;
const CT: usize = 1568;
/// `nd || who || ek`, before the sealed `hello`.
const HEAD: usize = 64 + EK;

pub type Key = [u8; 32];

fn mac(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut c = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    parts.iter().for_each(|p| c.update(p));
    c.sign().as_ref().try_into().expect("32 bytes")
}

fn sha256(parts: &[&[u8]]) -> Key {
    let mut c = digest::Context::new(&digest::SHA256);
    parts.iter().for_each(|p| c.update(p));
    c.finish().as_ref().try_into().expect("32 bytes")
}

/// HKDF-SHA256 (RFC 5869) with `N` blocks of 32 bytes.
fn hkdf<const N: usize>(ikm: &[u8], salt: &[u8], info: &[u8]) -> [Key; N] {
    let prk = mac(salt, &[ikm]);
    let mut out = [[0; 32]; N];
    let mut last: Vec<u8> = Vec::new();
    for (i, block) in out.iter_mut().enumerate() {
        *block = mac(&prk, &[&last, info, &[i as u8 + 1]]);
        last = block.to_vec();
    }
    out
}

fn derive(ikm: &[u8], name: &str) -> Key {
    hkdf::<1>(ikm, &[], &label(name))[0]
}

/// The server's public name, from its secret `server.key`.
pub fn server_id(secret: &Key) -> Key {
    derive(secret, "zelt-server-id")
}

/// A device's public name, from the key it shares with the server.
pub fn device_id(key: &Key) -> Key {
    derive(key, "zelt-device-id")
}

/// Pairing key from the token in a QR code.
pub fn token_key(token: &[u8; 32]) -> Key {
    derive(token, "zelt-pair")
}

/// Pairing key from a code typed by hand: 20 characters, without separators.
pub fn code_key(code: &str) -> Key {
    derive(code.as_bytes(), "zelt-pair-code")
}

/// Proof that a session's device has the link key.
pub fn proof(access: &Key, hash: &Key) -> Key {
    mac(access, &[&label("zelt-access-proof"), hash])
}

pub fn same(a: &[u8], b: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}

fn cipher(key: &Key) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("32 bytes"))
}

fn nonce(n: u64) -> Nonce {
    let mut out = [0; 12];
    out[4..].copy_from_slice(&n.to_le_bytes());
    Nonce::assume_unique_for_key(out)
}

fn seal(key: &LessSafeKey, n: u64, ad: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len() + TAG);
    out.extend_from_slice(plain);
    key.seal_in_place_append_tag(nonce(n), Aad::from(ad), &mut out)
        .expect("below the size limit");
    out
}

fn open(key: &LessSafeKey, n: u64, ad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let mut buf = sealed.to_vec();
    let len = key
        .open_in_place(nonce(n), Aad::from(ad), &mut buf)
        .ok()?
        .len();
    buf.truncate(len);
    Some(buf)
}

/// Both directions of a session, with explicit nonces.
pub struct Transport {
    send: LessSafeKey,
    recv: LessSafeKey,
}

impl Transport {
    pub fn write(&self, n: u64, plain: &[u8]) -> Vec<u8> {
        seal(&self.send, n, &[], plain)
    }

    pub fn read(&self, n: u64, sealed: &[u8]) -> Option<Vec<u8>> {
        open(&self.recv, n, &[], sealed)
    }
}

fn who(psk: &Key, nd: &[u8]) -> Key {
    mac(&derive(psk, "zelt-who"), &[nd])
}

fn hello_cipher(psk: &Key, nd: &[u8]) -> LessSafeKey {
    cipher(&hkdf::<1>(psk, nd, &label("zelt-hello"))[0])
}

/// Transcript so far, and the keys for `welcome`, device to server, server to device. `ss` is the
/// ML-KEM secret, `head2` is `ns || ct`.
fn session(psk: &Key, ss: &[u8], msg1: &[u8], head2: &[u8]) -> (Key, [Key; 3]) {
    let th = sha256(&[PROLOGUE, msg1, head2]);
    let mut ikm = [0; 64];
    ikm[..32].copy_from_slice(psk);
    ikm[32..].copy_from_slice(ss);
    (th, hkdf::<3>(&ikm, &th, &label("zelt-keys")))
}

/// Whether the sender of `msg1` has this key. Says nothing to anybody who has not.
pub fn is_from(psk: &Key, msg1: &[u8]) -> bool {
    msg1.len() >= HEAD && same(&who(psk, &msg1[..32]), &msg1[32..64])
}

/// `hello` from `msg1`.
pub fn open_hello(psk: &Key, msg1: &[u8]) -> Option<Vec<u8>> {
    let (head, sealed) = msg1.split_at_checked(HEAD)?;
    let ad = [PROLOGUE, head].concat();
    open(&hello_cipher(psk, &head[..32]), 0, &ad, sealed)
}

/// The server's half: `msg2`, the session and its hash. `None` if the ML-KEM key in `msg1` is not
/// one. Call after `open_hello`, which proves that it comes from the device.
pub fn respond(
    psk: &Key,
    msg1: &[u8],
    ns: &Key,
    welcome: &[u8],
) -> Option<(Vec<u8>, Transport, Key)> {
    let ek = EncapsulationKey::new(&ML_KEM_1024, msg1.get(64..HEAD)?).ok()?;
    let (ct, ss) = ek.encapsulate().ok()?;
    Some(answer(psk, msg1, ns, ct.as_ref(), ss.as_ref(), welcome))
}

/// `respond` with the outcome of the encapsulation given, for the vectors.
pub fn answer(
    psk: &Key,
    msg1: &[u8],
    ns: &Key,
    ct: &[u8],
    ss: &[u8],
    welcome: &[u8],
) -> (Vec<u8>, Transport, Key) {
    let head = [&ns[..], ct].concat();
    let (th, [k2, up, down]) = session(psk, ss, msg1, &head);
    let sealed = seal(&cipher(&k2), 0, &th, welcome);
    let hash = sha256(&[&th, &sealed]);
    let transport = Transport {
        send: cipher(&down),
        recv: cipher(&up),
    };
    ([head, sealed].concat(), transport, hash)
}

/// The device's half, for tests and tools.
pub struct Initiator {
    psk: Key,
    kem: DecapsulationKey,
    msg1: Vec<u8>,
}

impl Initiator {
    pub fn start(psk: &Key, hello: &[u8], nd: &Key) -> Self {
        let kem = DecapsulationKey::generate(&ML_KEM_1024).expect("random numbers");
        let ek = kem.encapsulation_key().and_then(|k| k.key_bytes());
        Self::start_with(psk, hello, nd, kem, ek.expect("a new key has one").as_ref())
    }

    pub fn start_with(psk: &Key, hello: &[u8], nd: &Key, kem: DecapsulationKey, ek: &[u8]) -> Self {
        let head = [&nd[..], &who(psk, nd), ek].concat();
        let ad = [PROLOGUE, &head[..]].concat();
        let sealed = seal(&hello_cipher(psk, nd), 0, &ad, hello);
        Self {
            psk: *psk,
            kem,
            msg1: [head, sealed].concat(),
        }
    }

    pub fn message(&self) -> &[u8] {
        &self.msg1
    }

    /// The session, its hash, and `welcome`.
    pub fn finish(self, msg2: &[u8]) -> Option<(Transport, Key, Vec<u8>)> {
        let (head, sealed) = msg2.split_at_checked(32 + CT)?;
        let ss = self.kem.decapsulate(head[32..].into()).ok()?;
        let (th, [k2, up, down]) = session(&self.psk, ss.as_ref(), &self.msg1, head);
        let welcome = open(&cipher(&k2), 0, &th, sealed)?;
        let transport = Transport {
            send: cipher(&up),
            recv: cipher(&down),
        };
        Some((transport, sha256(&[&th, sealed]), welcome))
    }
}
