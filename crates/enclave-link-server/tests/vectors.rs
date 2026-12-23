//! The server against test vectors that neither it nor the app has made.

use std::path::Path;

use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
use enclave_link_server::cbor::{Value, map};
use enclave_link_server::codes::{self, HREG};
use enclave_link_server::heap::Heap;
use enclave_link_server::zelt::handshake::{self, Initiator};
use enclave_link_server::zelt::tunnel;
use serde_json::Value as J;
use sha2::{Digest, Sha256};

fn load(name: &str) -> J {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hx(v: &J) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// SHA-256(seed || u64_be(counter)) stream, as in test-vectors/check.py.
fn stream(seed: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut c = 0u64;
    while out.len() < n {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(c.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        c += 1;
    }
    out.truncate(n);
    out
}

fn arr32(v: Vec<u8>) -> [u8; 32] {
    v.try_into().unwrap()
}

#[test]
fn tunnel_against_the_python_vectors() {
    let v = load("zelt.json");
    let key = |k: &str| arr32(hx(&v[k]));
    assert_eq!(hx(&v["prologue"]), handshake::PROLOGUE);
    assert_eq!(handshake::server_id(&key("server_key")), key("server_id"));
    assert_eq!(handshake::device_id(&key("device_key")), key("device_id"));
    assert_eq!(handshake::token_key(&key("token")), key("token_key"));
    assert_eq!(
        handshake::code_key(v["code"].as_str().unwrap()),
        key("code_key")
    );
    let sid = hx(&v["sid"]);
    for (name, c) in v["cases"].as_object().unwrap() {
        let psk = arr32(hx(&c["psk"]));
        let (hello, welcome) = (hx(&c["hello"]), hx(&c["welcome"]));
        let (msg1, msg2) = (hx(&c["msg1"]), hx(&c["msg2"]));
        let kem = DecapsulationKey::new(&ML_KEM_1024, &hx(&c["dk"])).unwrap();
        let nd = arr32(hx(&c["nd"]));
        let dev = Initiator::start_with(&psk, &hello, &nd, kem, &hx(&c["ek"]));
        assert_eq!(dev.message(), msg1, "{name}");
        assert!(handshake::is_from(&psk, &msg1) && !handshake::is_from(&[1; 32], &msg1));
        assert_eq!(handshake::open_hello(&psk, &msg1).unwrap(), hello);
        let (ns, hash) = (arr32(hx(&c["ns"])), arr32(hx(&c["hash"])));
        let (ct, ss) = (hx(&c["ct"]), hx(&c["ss"]));
        let (out, srv, same) = handshake::answer(&psk, &msg1, &ns, &ct, &ss, &welcome);
        assert_eq!((out, same), (msg2.clone(), hash), "{name}");
        let (dev, same, got) = dev.finish(&msg2).unwrap();
        assert_eq!((same, got), (hash, welcome));
        if name != "paired" {
            let enroll = hx(&c["enroll"]);
            let recs = tunnel::split_records(&enroll[17..]).unwrap();
            let req = Value::decode(&tunnel::open_records(&srv, 0, &recs).unwrap()).unwrap();
            let key = req.get("key").unwrap().as_bytes().unwrap();
            assert_eq!(hex::encode(key), v["device_key"].as_str().unwrap());
            continue;
        }
        for q in v["requests"].as_array().unwrap() {
            let n = q["n"].as_u64().unwrap();
            let long = stream(b"zelt-long", tunnel::MAX_PLAIN + 100);
            let long = map([
                ("op", Value::Text("x".into())),
                ("data", Value::Bytes(long)),
            ]);
            let plain = q["plain"].as_str().map(|_| hx(&q["plain"]));
            let plain = plain.unwrap_or_else(|| long.encode());
            assert_eq!(sha_hex(&plain), q["plain_sha256"].as_str().unwrap());
            let (recs, _) = tunnel::seal_records(&dev, n, &plain);
            let frame = [&[3], &sid[..], &n.to_be_bytes(), &recs].concat();
            assert_eq!(sha_hex(&frame), q["frame_sha256"].as_str().unwrap());
            let recs = tunnel::split_records(&recs).unwrap();
            assert_eq!(tunnel::open_records(&srv, n, &recs).unwrap(), plain);
            assert!(tunnel::open_records(&srv, n + 1, &recs).is_none());
            assert!(
                tunnel::open_records(&dev, n, &recs).is_none(),
                "one way only"
            );
        }
        for a in v["responses"].as_array().unwrap() {
            let (n, plain) = (a["n"].as_u64().unwrap(), hx(&a["plain"]));
            let (recs, _) = tunnel::seal_records(&srv, n, &plain);
            assert_eq!(
                [&[4], &n.to_be_bytes()[..], &recs].concat(),
                hx(&a["frame"])
            );
            let recs = tunnel::split_records(&recs).unwrap();
            assert_eq!(tunnel::open_records(&dev, n, &recs).unwrap(), plain);
        }
        assert_eq!(
            handshake::proof(&key("access_key"), &hash),
            key("access_proof")
        );
    }
}

/// Every changed byte of a handshake is noticed, and nobody without the key gets an answer.
#[test]
fn a_changed_handshake_is_refused() {
    let psk = [7; 32];
    let kem = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
    let (dk, ek) = (kem.key_bytes().unwrap(), kem.encapsulation_key().unwrap());
    let ek = ek.key_bytes().unwrap();
    let dev = || {
        let kem = DecapsulationKey::new(&ML_KEM_1024, dk.as_ref()).unwrap();
        Initiator::start_with(&psk, b"hello", &[1; 32], kem, ek.as_ref())
    };
    let msg1 = dev().message().to_vec();
    for i in 0..msg1.len() {
        let mut bad = msg1.clone();
        bad[i] ^= 1;
        let through = handshake::is_from(&psk, &bad) && handshake::open_hello(&psk, &bad).is_some();
        assert!(!through, "byte {i}");
    }
    assert!(!handshake::is_from(&psk, &msg1[..63]));
    let (msg2, _, _) = handshake::respond(&psk, &msg1, &[2; 32], b"welcome").unwrap();
    assert!(dev().finish(&msg2).is_some());
    for i in 0..msg2.len() {
        let mut bad = msg2.clone();
        bad[i] ^= 1;
        assert!(dev().finish(&bad).is_none(), "byte {i}");
    }
    // the right key alone is not enough, and neither is the ML-KEM secret
    let (ct, ss) = kem.encapsulation_key().unwrap().encapsulate().unwrap();
    for (psk, ss, good) in [
        (psk, ss.as_ref(), true),
        (psk, &[9; 32][..], false),
        ([9; 32], ss.as_ref(), false),
    ] {
        let (msg2, _, _) = handshake::answer(&psk, &msg1, &[2; 32], ct.as_ref(), ss, b"welcome");
        assert_eq!(dev().finish(&msg2).is_some(), good);
    }
    // not an ML-KEM key: coefficients above the modulus, or cut off
    for bad in [vec![0xff; ek.as_ref().len()], vec![0; 100]] {
        let kem = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
        let dev = Initiator::start_with(&psk, b"hello", &[1; 32], kem, &bad);
        assert!(handshake::respond(&psk, dev.message(), &[2; 32], b"welcome").is_none());
    }
}

#[test]
fn header_regions_round_trip_through_the_heap() {
    use chacha20poly1305::XChaCha20Poly1305;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};

    let v = load("header.json");
    let dir = tempfile::tempdir().unwrap();
    let (heap, created) = Heap::open_or_create(&dir.path().join("heap.zeh"), 2).unwrap();
    assert!(created);
    let lk = hx(&v["lk"]);
    let hk = {
        let h = hkdf::Hkdf::<Sha256>::new(None, &lk);
        let mut k = [0u8; 32];
        h.expand(&codes::label("link-header"), &mut k).unwrap();
        k
    };
    assert_eq!(hk.to_vec(), hx(&v["header_key"]));
    for rec in v["records"].as_array().unwrap() {
        let slot = rec["slot"].as_u64().unwrap();
        let region = hx(&rec["region_hex"]);
        assert_eq!(region.len() as u64, HREG);
        assert_eq!(sha_hex(&region), rec["region"]["sha256"].as_str().unwrap());
        // the server stores and returns the region byte for byte
        let exp = heap.stat(slot, 1).unwrap()[0];
        assert!(
            heap.write(slot, &region[..100], &exp).is_err(),
            "header writes are exactly 64 KiB"
        );
        heap.write(slot, &region, &exp).unwrap();
        let (back, _) = heap.read(slot).unwrap();
        assert_eq!(back, region);
        // cross-check of the client side: the region opens with lk, bound to its slot
        let aead = XChaCha20Poly1305::new_from_slice(&hk).unwrap();
        let mut ad = codes::label("link-header");
        ad.push(slot as u8);
        let nonce = chacha20poly1305::XNonce::try_from(&region[..24]).unwrap();
        let pt = aead
            .decrypt(
                &nonce,
                Payload {
                    msg: &region[24..],
                    aad: &ad,
                },
            )
            .unwrap();
        assert_eq!(sha_hex(&pt), rec["plaintext_sha256"].as_str().unwrap());
        let mut other = codes::label("link-header");
        other.push(1 - slot as u8);
        assert!(
            aead.decrypt(
                &nonce,
                Payload {
                    msg: &region[24..],
                    aad: &other
                }
            )
            .is_err()
        );
    }
}

#[test]
fn codes_and_growth() {
    let v = load("codes.json");
    let server_id = arr32(hx(&v["server_id"]));
    assert_eq!(codes::hello_body(&server_id), hx(&v["hello_body"]));
    assert_eq!(
        codes::compare_string(&codes::server_fp(&server_id)),
        v["server_compare"].as_str().unwrap()
    );
    assert_eq!(
        codes::compare_string(&arr32(hx(&v["spki_fp"]))),
        v["spki_compare"].as_str().unwrap()
    );
    let device_id = arr32(hx(&v["device_id"]));
    assert_eq!(codes::device_fp(&device_id).to_vec(), hx(&v["device_fp"]));
    assert_eq!(
        codes::device_short(&device_id),
        v["device_short"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&codes::device_fp(&device_id)[..8]),
        v["device_tag"].as_str().unwrap()
    );

    let payload = Value::decode(&hx(&v["pair_payload"])).unwrap();
    let addrs: Vec<String> = match payload.get("a").unwrap() {
        Value::Array(a) => a.iter().map(|x| x.as_text().unwrap().to_owned()).collect(),
        _ => panic!(),
    };
    let pins: Vec<[u8; 32]> = match payload.get("c").unwrap() {
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_bytes().unwrap().try_into().unwrap())
            .collect(),
        _ => panic!(),
    };
    let token: [u8; 32] = hx(&v["token"]).try_into().unwrap();
    assert_eq!(
        enclave_link_server::zelt::pairing::pairing_qr(&server_id, &addrs, &pins, &token),
        v["pair_qr"].as_str().unwrap()
    );

    let stages: Vec<u64> = v["stages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap())
        .collect();
    assert_eq!(
        (0..stages.len() as u32)
            .map(codes::stage)
            .collect::<Vec<_>>(),
        stages
    );
    assert_eq!(
        codes::reserved_slots(50_000_000_000),
        v["reservation_50GB_slots"].as_u64().unwrap()
    );
    for g in v["grow_targets"].as_array().unwrap() {
        let r = g["reserved_slots"].as_u64().unwrap();
        if let Some(t) = g["target"].as_u64() {
            assert!(codes::allowed_size(t, r), "target {t} allowed");
            // the server refuses anything between the current size and the target that is not a stage
            assert!(!codes::allowed_size(t - 1, r) || t - 1 == r);
        }
    }
}
