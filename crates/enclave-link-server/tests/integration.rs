//! Tunnel, slot API, pairing and admin gate through the real router (no network).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use enclave_link_server::admin::Listener;
use enclave_link_server::api;
use enclave_link_server::cbor::{Value, map};
use enclave_link_server::codes::{HREG, SLOT};
use enclave_link_server::config::{AdminFrom, Config};
use enclave_link_server::server::{build, router};
use enclave_link_server::state::AppState;
use enclave_link_server::vault::ENTRY_LEN;
use enclave_link_server::zelt::handshake::{self, Initiator, Transport};
use enclave_link_server::zelt::tunnel;
use http_body_util::BodyExt;
use tower::ServiceExt;

struct Env {
    _dir: tempfile::TempDir,
    state: Arc<AppState>,
    app: axum::Router,
}

fn env_with(slots: u64, f: impl FnOnce(&mut Config)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_tests(dir.path(), slots);
    f(&mut cfg);
    let (state, _) = build(cfg).unwrap();
    let app = router(Arc::clone(&state));
    Env {
        _dir: dir,
        state,
        app,
    }
}

fn env() -> Env {
    env_with(4, |_| {})
}

const LAN: &str = "192.168.1.50:50000";

async fn send(
    app: &axum::Router,
    req: Request<Body>,
    listener: Listener,
    peer: &str,
) -> (StatusCode, Vec<u8>, axum::http::HeaderMap) {
    let mut req = req;
    req.extensions_mut().insert(listener);
    req.extensions_mut()
        .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, body, headers)
}

async fn post_tunnel(app: &axum::Router, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let req = Request::post("/v1/tunnel").body(Body::from(body)).unwrap();
    let (s, b, _) = send(app, req, Listener::Sync, LAN).await;
    (s, b)
}

struct Client {
    sid: [u8; 8],
    t: Transport,
    next: u64,
    last_resp: Option<u64>,
    pk: [u8; 32],
    hash: [u8; 32],
}

/// What lets an unknown device in: the key from a token or a typed code.
type Admission = Option<[u8; 32]>;

fn hello(tok: Option<&[u8]>, code: Option<&str>) -> Admission {
    let tok = tok.map(|t| handshake::token_key(t.try_into().unwrap()));
    tok.or(code.map(|c| handshake::code_key(&c.replace('-', ""))))
}

/// Access key of a vault's test link key.
fn access_key(seed: u8) -> [u8; 32] {
    [seed; 32]
}

/// An entry block; the server does not look into it.
fn entry(x: u8) -> Vec<u8> {
    vec![x; ENTRY_LEN]
}

/// Connects and proves the link key of the device's vault, or claims the vault if it is empty.
async fn connect(
    e: &Env,
    device_sk: [u8; 32],
    admission: Admission,
) -> Result<(Client, Value), StatusCode> {
    let (mut c, welcome) = connect_locked(e, device_sk, admission).await?;
    let vault = e.state.devices.lock().unwrap()[&c.pk].vault as u8;
    if c.prove(e, vault).await.get("ok").is_none() {
        let r = c.claim(e, vault).await;
        assert!(r.get("ok").is_some(), "{r:?}");
    }
    Ok((c, welcome))
}

async fn connect_locked(
    e: &Env,
    device_sk: [u8; 32],
    admission: Admission,
) -> Result<(Client, Value), StatusCode> {
    let paired = match admission {
        Some(psk) => enroll(e, psk, device_sk).await?,
        None => false,
    };
    let mut c = handshake(e, device_sk).await?;
    c.pk = handshake::device_id(&device_sk);
    Ok((c, map([("paired", Value::Bool(paired))])))
}

/// Hands the device key over under a pairing key; whether the device is new.
async fn enroll(e: &Env, psk: [u8; 32], device_sk: [u8; 32]) -> Result<bool, StatusCode> {
    let mut c = handshake(e, psk).await?;
    let r = c.raw(e, &enroll_request(device_sk)).await?;
    match r.get("ok") {
        Some(ok) => Ok(ok.get("new") == Some(&Value::Bool(true))),
        None => {
            assert_eq!(r.get("err"), Some(&Value::Uint(4)));
            Err(StatusCode::FORBIDDEN)
        }
    }
}

fn enroll_request(device_sk: [u8; 32]) -> Vec<u8> {
    with(op("enroll"), "key", Value::Bytes(device_sk.to_vec())).encode()
}

async fn handshake(e: &Env, psk: [u8; 32]) -> Result<Client, StatusCode> {
    let hello = map([("v", Value::Uint(1))]).encode();
    let nd = enclave_link_server::state::random();
    let hs = Initiator::start(&psk, &hello, &nd);
    let frame = [&[tunnel::FRAME_HS_REQ], hs.message()].concat();
    let (status, body) = post_tunnel(&e.app, frame).await;
    if status != StatusCode::OK {
        return Err(status);
    }
    assert_eq!(body[0], tunnel::FRAME_HS_RESP);
    let (t, hash, welcome) = hs.finish(&body[1..]).expect("the server has the key");
    let welcome = Value::decode(&welcome).unwrap();
    let sid: [u8; 8] = welcome
        .get("sid")
        .unwrap()
        .as_bytes()
        .unwrap()
        .try_into()
        .unwrap();
    Ok(Client {
        sid,
        t,
        next: 0,
        last_resp: None,
        pk: [0; 32],
        hash,
    })
}

impl Client {
    fn frame(&self, n: u64, plain: &[u8]) -> (Vec<u8>, u64) {
        let (recs, count) = tunnel::seal_records(&self.t, n, plain);
        let mut f = vec![tunnel::FRAME_REQ];
        f.extend_from_slice(&self.sid);
        f.extend_from_slice(&n.to_be_bytes());
        f.extend_from_slice(&recs);
        (f, count)
    }

    async fn raw(&mut self, e: &Env, plain: &[u8]) -> Result<Value, StatusCode> {
        let (f, count) = self.frame(self.next, plain);
        self.next += count;
        let (status, body) = post_tunnel(&e.app, f).await;
        if status != StatusCode::OK {
            return Err(status);
        }
        assert_eq!(body[0], tunnel::FRAME_RESP);
        let n = u64::from_be_bytes(body[1..9].try_into().unwrap());
        assert!(
            self.last_resp.is_none_or(|l| n > l),
            "response nonces increase"
        );
        let recs = tunnel::split_records(&body[9..]).unwrap();
        self.last_resp = Some(n + recs.len() as u64 - 1);
        let plain = tunnel::open_records(&self.t, n, &recs).unwrap();
        Ok(Value::decode(&plain).unwrap())
    }

    fn proof(&self, seed: u8) -> Value {
        Value::Bytes(handshake::proof(&access_key(seed), &self.hash).to_vec())
    }

    async fn prove(&mut self, e: &Env, seed: u8) -> Value {
        let sig = self.proof(seed);
        self.req(e, with(op("prove"), "mac", sig)).await
    }

    async fn claim(&mut self, e: &Env, seed: u8) -> Value {
        let sig = self.proof(seed);
        let v = with(op("claim"), "key", Value::Bytes(access_key(seed).to_vec()));
        self.req(e, with(v, "mac", sig)).await
    }

    async fn req(&mut self, e: &Env, v: Value) -> Value {
        self.raw(e, &v.encode()).await.expect("tunnel status")
    }
}

fn op(name: &str) -> Value {
    map([("op", Value::Text(name.into()))])
}

fn with(mut v: Value, k: &str, x: Value) -> Value {
    if let Value::Map(m) = &mut v {
        m.insert(k.to_owned(), x);
    }
    v
}

fn ok_field<'a>(r: &'a Value, k: &str) -> &'a Value {
    assert!(r.get("now").is_some(), "now in every response");
    r.get("ok")
        .unwrap_or_else(|| panic!("ok expected, got {r:?}"))
        .get(k)
        .unwrap()
}

fn err_code(r: &Value) -> u64 {
    r.get("err")
        .and_then(Value::as_uint)
        .unwrap_or_else(|| panic!("err expected, got {r:?}"))
}

fn decode_crockford(s: &str) -> Vec<u8> {
    const A: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut bits = String::new();
    for c in s.chars() {
        bits.push_str(&format!("{:05b}", A.find(c).unwrap()));
    }
    bits.as_bytes()
        .chunks(8)
        .filter(|c| c.len() == 8)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 2).unwrap())
        .collect()
}

/// Pairs a fresh device with the QR token and returns its client.
async fn paired(e: &Env, sk: [u8; 32]) -> Client {
    paired_to(e, 1, sk).await
}

async fn paired_to(e: &Env, vault: u32, sk: [u8; 32]) -> Client {
    let (qr, _, _) = e.state.new_pairing(vault);
    let raw = decode_crockford(qr.strip_prefix("ZELP1:").unwrap());
    let payload = Value::decode(&raw[..raw.len() - 4]).unwrap();
    assert_eq!(
        payload.get("k").unwrap().as_bytes().unwrap(),
        e.state.server_id.as_slice()
    );
    let tok = payload.get("t").unwrap().as_bytes().unwrap().to_vec();
    let (c, welcome) = connect(e, sk, hello(Some(&tok), None)).await.unwrap();
    assert_eq!(welcome.get("paired"), Some(&Value::Bool(true)));
    c
}

/// A session under a pairing key is good for handing over one device key and nothing else, and the
/// code is used up by that, not by the handshake before it.
#[tokio::test]
async fn a_pairing_session_only_enrolls() {
    let e = env();
    let (_, code, _) = e.state.new_pairing(1);
    let psk = handshake::code_key(&code.replace('-', ""));

    let mut c = handshake(&e, psk).await.unwrap();
    let info = c.raw(&e, &op("info").encode()).await;
    assert_eq!(info.err(), Some(StatusCode::BAD_REQUEST));
    let late = c.raw(&e, &enroll_request([1; 32])).await;
    assert_eq!(late.err(), Some(StatusCode::NOT_FOUND), "one request only");

    // two at once: the first to hand its key over gets in
    let mut a = handshake(&e, psk).await.unwrap();
    let mut b = handshake(&e, psk).await.unwrap();
    let r = b.raw(&e, &enroll_request([2; 32])).await.unwrap();
    assert!(r.get("ok").is_some());
    let r = a.raw(&e, &enroll_request([1; 32])).await.unwrap();
    assert_eq!(r.get("err"), Some(&Value::Uint(4)));
    assert_eq!(e.state.devices.lock().unwrap().len(), 1);
    let refused = handshake(&e, psk).await.err();
    assert_eq!(refused, Some(StatusCode::FORBIDDEN), "used up");

    // withdrawn between handshake and request
    let (_, code, _) = e.state.new_pairing(1);
    let mut c = handshake(&e, handshake::code_key(&code.replace('-', "")))
        .await
        .unwrap();
    e.state.new_pairing(1);
    let r = c.raw(&e, &enroll_request([3; 32])).await.unwrap();
    assert_eq!(r.get("err"), Some(&Value::Uint(4)));
}

#[tokio::test]
async fn pairing_token_code_and_refusals() {
    let e = env();
    // unknown device without a token
    assert_eq!(
        connect(&e, [1; 32], hello(None, None)).await.err(),
        Some(StatusCode::FORBIDDEN)
    );
    let mut c = paired(&e, [2; 32]).await;
    // the token is single use
    let (qr, code, _) = e.state.new_pairing(1);
    let raw = decode_crockford(qr.strip_prefix("ZELP1:").unwrap());
    let tok = Value::decode(&raw[..raw.len() - 4])
        .unwrap()
        .get("t")
        .unwrap()
        .as_bytes()
        .unwrap()
        .to_vec();
    connect(&e, [3; 32], hello(None, Some(&code)))
        .await
        .unwrap();
    assert_eq!(
        connect(&e, [4; 32], hello(Some(&tok), None)).await.err(),
        Some(StatusCode::FORBIDDEN)
    );
    // a wrong code changes nothing: 100 bits are not guessed, and strangers must not void it
    let (_, code, _) = e.state.new_pairing(1);
    for _ in 0..5 {
        let wrong = hello(None, Some("00000-00000-00000-00000"));
        assert!(connect(&e, [5; 32], wrong).await.is_err());
    }
    connect(&e, [5; 32], hello(None, Some(&code)))
        .await
        .unwrap();
    // a known device reconnects without a token
    let (_, w) = connect(&e, [2; 32], hello(None, None)).await.unwrap();
    assert_eq!(w.get("paired"), Some(&Value::Bool(false)));
    assert_eq!(e.state.store.devices().unwrap().len(), 3);
    let r = c.req(&e, op("devices")).await;
    match ok_field(&r, "d") {
        Value::Array(a) => assert_eq!(
            a.iter()
                .filter(|d| d.get("me") == Some(&Value::Bool(true)))
                .count(),
            1
        ),
        _ => panic!(),
    }
}

#[tokio::test]
async fn slot_api() {
    let e = env();
    let mut c = paired(&e, [9; 32]).await;
    let info = c.req(&e, op("info")).await;
    assert_eq!(ok_field(&info, "slots"), &Value::Uint(4));
    assert_eq!(ok_field(&info, "init"), &Value::Bool(false));
    assert_eq!(
        ok_field(&info, "ver").as_text(),
        Some(env!("CARGO_PKG_VERSION"))
    );

    let st = c
        .req(
            &e,
            with(
                with(op("stat"), "from", Value::Uint(0)),
                "n",
                Value::Uint(4),
            ),
        )
        .await;
    let vers: Vec<Vec<u8>> = match ok_field(&st, "v") {
        Value::Array(a) => a.iter().map(|x| x.as_bytes().unwrap().to_vec()).collect(),
        _ => panic!(),
    };
    assert_eq!(vers.len(), 4);
    let r = c
        .req(
            &e,
            with(
                with(op("stat"), "from", Value::Uint(2)),
                "n",
                Value::Uint(3),
            ),
        )
        .await;
    assert_eq!(err_code(&r), api::ERR_OUT_OF_RANGE);

    // header slot: 64 KiB, sets init
    let region = vec![0xabu8; HREG as usize];
    let w = |slot: u64, exp: &[u8], data: Vec<u8>| slot_write(slot, exp.to_vec(), data);
    let r = c.req(&e, w(1, &vers[1], vec![0; 100])).await;
    assert_eq!(err_code(&r), api::ERR_OUT_OF_RANGE);
    let r = c.req(&e, w(1, &vers[1], region.clone())).await;
    let v1 = ok_field(&r, "v").as_bytes().unwrap().to_vec();
    assert_ne!(v1, vers[1]);
    assert!(
        e.state.store.vaults().unwrap()[0].head.entry.is_some(),
        "init stored"
    );
    let r = c.req(&e, w(1, &vers[1], region.clone())).await;
    assert_eq!(err_code(&r), api::ERR_STALE);
    assert_eq!(r.get("v").unwrap().as_bytes().unwrap(), v1.as_slice());
    let r = c.req(&e, with(op("read"), "slot", Value::Uint(1))).await;
    assert_eq!(ok_field(&r, "data").as_bytes().unwrap(), region.as_slice());

    // a full 8 MiB pack through 129 records
    let pack: Vec<u8> = (0..SLOT as usize).map(|i| (i % 251) as u8).collect();
    let r = c.req(&e, w(3, &vers[3], pack.clone())).await;
    let v3 = ok_field(&r, "v").as_bytes().unwrap().to_vec();
    let r = c.req(&e, with(op("read"), "slot", Value::Uint(3))).await;
    assert_eq!(ok_field(&r, "data").as_bytes().unwrap(), pack.as_slice());
    assert_eq!(ok_field(&r, "v").as_bytes().unwrap(), v3.as_slice());

    // scrub: not on header slots, CAS, changes the content
    let s = |slot: u64, exp: &[u8]| {
        with(
            with(op("scrub"), "slot", Value::Uint(slot)),
            "exp",
            Value::Bytes(exp.to_vec()),
        )
    };
    assert_eq!(
        err_code(&c.req(&e, s(0, &vers[0])).await),
        api::ERR_NOT_ALLOWED
    );
    assert_eq!(err_code(&c.req(&e, s(3, &vers[3])).await), api::ERR_STALE);
    c.req(&e, s(3, &v3)).await;
    let r = c.req(&e, with(op("read"), "slot", Value::Uint(3))).await;
    assert_ne!(ok_field(&r, "data").as_bytes().unwrap(), pack.as_slice());
    assert_eq!(
        err_code(&c.req(&e, with(op("read"), "slot", Value::Uint(4))).await),
        api::ERR_OUT_OF_RANGE
    );
    assert_eq!(err_code(&c.req(&e, op("nope")).await), api::ERR_BAD_REQUEST);
    // non-canonical CBOR is a bad request, not a crash
    let r = c
        .raw(
            &e,
            &[0xa1, 0x62, b'o', b'p', 0x78, 0x04, b'i', b'n', b'f', b'o'],
        )
        .await
        .unwrap();
    assert_eq!(err_code(&r), api::ERR_BAD_REQUEST);
}

#[tokio::test]
async fn growth_follows_stages_and_reservation() {
    let e = env();
    let v = e.state.vault(1).unwrap();
    v.reservation_bytes
        .store(6 * SLOT, std::sync::atomic::Ordering::Release);
    let mut c = paired(&e, [7; 32]).await;
    let g = |n: u64| with(op("grow"), "slots", Value::Uint(n));
    assert_eq!(err_code(&c.req(&e, g(5)).await), api::ERR_NOT_ALLOWED);
    assert_eq!(err_code(&c.req(&e, g(3)).await), api::ERR_NOT_ALLOWED);
    assert_eq!(ok_field(&c.req(&e, g(6)).await, "target"), &Value::Uint(6));
    assert_eq!(
        ok_field(&c.req(&e, g(6)).await, "target"),
        &Value::Uint(6),
        "idempotent"
    );
    v.heap().wait_growth();
    let info = c.req(&e, op("info")).await;
    assert_eq!(ok_field(&info, "slots"), &Value::Uint(6));
    assert_eq!(ok_field(&info, "res"), &Value::Uint(6));
    let len = std::fs::metadata(e.state.cfg.data_dir.join("heap-1.zeh"))
        .unwrap()
        .len();
    assert_eq!(len, 6 * SLOT);
}

#[tokio::test]
async fn nonces_sessions_and_revoke() {
    let e = env();
    let mut c = paired(&e, [8; 32]).await;
    c.req(&e, op("info")).await;
    // replay of the same nonce
    let (f, _) = c.frame(0, &op("info").encode());
    assert_eq!(post_tunnel(&e.app, f).await.0, StatusCode::CONFLICT);
    // gaps are fine
    c.next = 10;
    c.req(&e, op("info")).await;
    // unknown session
    let mut other = Client {
        sid: [0; 8],
        ..paired(&e, [6; 32]).await
    };
    assert_eq!(
        other.raw(&e, &op("info").encode()).await.err(),
        Some(StatusCode::NOT_FOUND)
    );
    // tampered record: 400, but whoever sees the session id cannot end it that way
    let (mut f, _) = c.frame(20, &op("info").encode());
    let last = f.len() - 1;
    f[last] ^= 1;
    assert_eq!(post_tunnel(&e.app, f).await.0, StatusCode::BAD_REQUEST);
    c.req(&e, op("info")).await;
    // at most four confirmed sessions per device: the fifth ends the oldest
    let mut cs = Vec::new();
    for _ in 0..5 {
        cs.push(connect(&e, [8; 32], hello(None, None)).await.unwrap().0);
    }
    // `connect` proves the link key, which confirms each session in turn
    for old in [&mut c, &mut cs[0]] {
        assert_eq!(
            old.raw(&e, &op("info").encode()).await.err(),
            Some(StatusCode::NOT_FOUND)
        );
    }
    cs[4].req(&e, op("info")).await;
    // close ends the session and records a sync
    cs[4].req(&e, op("close")).await;
    assert_eq!(
        cs[4].raw(&e, &op("info").encode()).await.err(),
        Some(StatusCode::NOT_FOUND)
    );
    assert!(!e.state.syncs.lock().unwrap().is_empty());
    // revoke ends the sessions at once and refuses new ones
    let pk = cs[3].pk;
    e.state.store.remove_device(&pk).unwrap();
    e.state.devices.lock().unwrap().remove(&pk);
    e.state.end_device_sessions(&pk);
    assert_eq!(
        cs[3].raw(&e, &op("info").encode()).await.err(),
        Some(StatusCode::NOT_FOUND)
    );
    assert_eq!(
        connect(&e, [8; 32], hello(None, None)).await.err(),
        Some(StatusCode::FORBIDDEN)
    );
}

#[tokio::test]
async fn reports_stay_in_memory_and_restart_changes_versions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let old_version;
    {
        let (state, _) = build(Config::for_tests(&path, 4)).unwrap();
        let e = Env {
            _dir: tempfile::tempdir().unwrap(),
            app: router(Arc::clone(&state)),
            state,
        };
        let mut c = paired(&e, [5; 32]).await;
        let r = c
            .req(
                &e,
                map([
                    ("op", Value::Text("report".into())),
                    ("used", Value::Uint(3 * SLOT)),
                    ("model", Value::Text("iPhone".into())),
                    ("app", Value::Text("2027.2.1".into())),
                    ("name", Value::Text("Annas-Testgeraet".into())),
                ]),
            )
            .await;
        assert!(r.get("ok").is_some());
        assert_eq!(
            e.state
                .status
                .lock()
                .unwrap()
                .get(&c.pk)
                .unwrap()
                .name
                .as_deref(),
            Some("Annas-Testgeraet")
        );
        let st = c
            .req(
                &e,
                with(
                    with(op("stat"), "from", Value::Uint(2)),
                    "n",
                    Value::Uint(1),
                ),
            )
            .await;
        old_version = match ok_field(&st, "v") {
            Value::Array(a) => a[0].as_bytes().unwrap().to_vec(),
            _ => panic!(),
        };
        c.req(&e, op("close")).await;
    }
    // nothing of the report reached the disk
    for entry in std::fs::read_dir(&path).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() && p.file_name().unwrap() != "heap-1.zeh" {
            let data = std::fs::read(&p).unwrap();
            for needle in [&b"Annas-Testgeraet"[..], b"2027.2.1", b"iPhone"] {
                assert!(
                    !data.windows(needle.len()).any(|w| w == needle),
                    "{p:?} holds report data"
                );
            }
        }
    }
    // a partial trailing slot is cut, the device stays paired, versions start over
    let f = std::fs::OpenOptions::new()
        .append(true)
        .open(path.join("heap-1.zeh"))
        .unwrap();
    f.set_len(4 * SLOT + 1234).unwrap();
    drop(f);
    let (state, _) = build(Config::for_tests(&path, 4)).unwrap();
    assert_eq!(
        std::fs::metadata(path.join("heap-1.zeh")).unwrap().len(),
        4 * SLOT
    );
    let e = Env {
        _dir: tempfile::tempdir().unwrap(),
        app: router(Arc::clone(&state)),
        state,
    };
    let (mut c, _) = connect(&e, [5; 32], hello(None, None)).await.unwrap();
    let w = with(
        with(
            with(op("write"), "slot", Value::Uint(2)),
            "exp",
            Value::Bytes(old_version),
        ),
        "data",
        Value::Bytes(vec![0; SLOT as usize]),
    );
    assert_eq!(err_code(&c.req(&e, w).await), api::ERR_STALE);
    assert!(
        e.state
            .status
            .lock()
            .unwrap()
            .get(&c.pk)
            .is_none_or(|s| s.name.is_none())
    );
}

#[tokio::test]
async fn hello_and_admin_gate() {
    let e = env();
    let (s, body, h) = send(
        &e.app,
        Request::get("/v1/hello").body(Body::empty()).unwrap(),
        Listener::Sync,
        LAN,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        body,
        enclave_link_server::codes::hello_body(&e.state.server_id)
    );
    assert_eq!(h.get("cache-control").unwrap(), "no-store");
    // one port, one purpose: no sync on the admin port, no admin page on the sync port
    for (path, listener) in [
        ("/v1/hello", Listener::Admin),
        ("/", Listener::Sync),
        ("/admin/v1/state", Listener::Sync),
        ("/health", Listener::Sync),
    ] {
        let r = Request::get(path).body(Body::empty()).unwrap();
        assert_eq!(
            send(&e.app, r, listener, LAN).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }

    let status = || {
        Request::get("/admin/v1/status")
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        send(&e.app, status(), Listener::Admin, LAN).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&e.app, status(), Listener::Admin, "[fd00::5]:1")
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&e.app, status(), Listener::Sync, LAN).await.0,
        StatusCode::NOT_FOUND,
        "not on the sync port"
    );
    assert_eq!(
        send(&e.app, status(), Listener::Admin, "203.0.113.9:1")
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    for h in [
        "x-forwarded-for",
        "cf-connecting-ip",
        "forwarded",
        "x-real-ip",
        "cf-ray",
    ] {
        let req = Request::get("/admin/v1/status")
            .header(h, "203.0.113.9")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            send(&e.app, req, Listener::Admin, "127.0.0.1:1").await.0,
            StatusCode::NOT_FOUND,
            "{h}"
        );
    }
    // user's choice: admin from anywhere
    e.state.settings.lock().unwrap().admin_from = AdminFrom::Any;
    let req = Request::get("/admin/v1/status")
        .header("x-forwarded-for", "203.0.113.9")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&e.app, req, Listener::Admin, "203.0.113.9:1").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(!enclave_link_server::admin::is_local(
        "100.64.0.1".parse::<IpAddr>().unwrap()
    ));
    assert!(enclave_link_server::admin::is_local(
        "::ffff:10.0.0.2".parse::<IpAddr>().unwrap()
    ));
}

#[tokio::test]
async fn admin_setup_login_pairing_status_revoke() {
    let e = env();
    let json = |method: &str, uri: &str, body: serde_json::Value, cookie: Option<&str>| {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-els", "1");
        if let Some(c) = cookie {
            b = b.header("cookie", c);
        }
        b.body(Body::from(body.to_string())).unwrap()
    };
    let token = e.state.setup_token.lock().unwrap().clone().unwrap();
    // X-ELS is required on non-GET
    let req = Request::post("/admin/v1/login")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(
        send(&e.app, req, Listener::Admin, LAN).await.0,
        StatusCode::BAD_REQUEST
    );
    let bad = json(
        "POST",
        "/admin/v1/setup",
        serde_json::json!({"token": "WRONG", "password": "correct horse battery"}),
        None,
    );
    // from outside (admin_from = any) the token from the log is needed
    e.state.settings.lock().unwrap().admin_from = AdminFrom::Any;
    assert_eq!(
        send(&e.app, bad, Listener::Admin, "203.0.113.9:1").await.0,
        StatusCode::UNAUTHORIZED
    );
    e.state.settings.lock().unwrap().admin_from = AdminFrom::Lan;
    let short = json(
        "POST",
        "/admin/v1/setup",
        serde_json::json!({"token": token, "password": "7 chars"}),
        None,
    );
    assert_eq!(
        send(&e.app, short, Listener::Admin, LAN).await.0,
        StatusCode::BAD_REQUEST
    );
    let ok = json(
        "POST",
        "/admin/v1/setup",
        serde_json::json!({"token": token.to_lowercase(), "password": "correct horse battery",
        "public": ["https://link.example.org"]}),
        None,
    );
    let (s, _, h) = send(&e.app, ok, Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::OK);
    let set_cookie = h.get("set-cookie").unwrap().to_str().unwrap().to_owned();
    assert!(
        set_cookie.contains("HttpOnly")
            && set_cookie.contains("Secure")
            && set_cookie.contains("SameSite=Strict")
    );
    let again = json(
        "POST",
        "/admin/v1/setup",
        serde_json::json!({"token": token, "password": "correct horse battery"}),
        None,
    );
    assert_eq!(
        send(&e.app, again, Listener::Admin, LAN).await.0,
        StatusCode::CONFLICT
    );

    // login: wrong passwords are limited
    for _ in 0..5 {
        let r = json(
            "POST",
            "/admin/v1/login",
            serde_json::json!({"password": "nope nope nope"}),
            None,
        );
        assert_eq!(
            send(&e.app, r, Listener::Admin, "10.0.0.7:1").await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let r = json(
        "POST",
        "/admin/v1/login",
        serde_json::json!({"password": "correct horse battery"}),
        None,
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, "10.0.0.7:1").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let r = json(
        "POST",
        "/admin/v1/login",
        serde_json::json!({"password": "correct horse battery"}),
        None,
    );
    let (s, _, h) = send(&e.app, r, Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::OK);
    let cookie = h
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let (s, body, _) = send(
        &e.app,
        json(
            "POST",
            "/admin/v1/vaults/1/pairing",
            serde_json::json!({}),
            Some(&cookie),
        ),
        Listener::Admin,
        LAN,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let p: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let code = p["code"].as_str().unwrap().to_owned();
    assert!(p["qr"].as_str().unwrap().starts_with("ZELP1:"));
    let (_, _) = connect(&e, [3; 32], hello(None, Some(&code)))
        .await
        .unwrap();

    let (s, body, _) = send(
        &e.app,
        Request::get("/admin/v1/status")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
        Listener::Admin,
        LAN,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let st: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st["vaults"][0]["slots"], 4);
    assert_eq!(st["server"]["addresses"][0], "https://link.example.org");
    let dev = &st["vaults"][0]["devices"][0];
    assert_eq!(dev["connected"], true);
    let fp = dev["fp_hex"].as_str().unwrap().to_owned();

    let (s, _, _) = send(
        &e.app,
        json(
            "POST",
            &format!("/admin/v1/devices/{fp}/revoke"),
            serde_json::json!({}),
            Some(&cookie),
        ),
        Listener::Admin,
        LAN,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(e.state.store.devices().unwrap().is_empty());
    assert_eq!(
        connect(&e, [3; 32], hello(None, None)).await.err(),
        Some(StatusCode::FORBIDDEN)
    );

    // admin from anywhere needs the password
    let r = json(
        "PUT",
        "/admin/v1/settings",
        serde_json::json!({"admin_from": "any"}),
        Some(&cookie),
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::BAD_REQUEST
    );
    let r = json(
        "PUT",
        "/admin/v1/settings",
        serde_json::json!({"admin_from": "any", "password": "correct horse battery"}),
        Some(&cookie),
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::OK
    );
    assert_eq!(e.state.admin_from(), AdminFrom::Any);
    let saved = std::fs::read_to_string(e.state.cfg.settings_path()).unwrap();
    assert!(saved.contains("admin_from = \"any\""));

    let (s, _, _) = send(
        &e.app,
        json(
            "POST",
            "/admin/v1/logout",
            serde_json::json!({}),
            Some(&cookie),
        ),
        Listener::Admin,
        LAN,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &e.app,
        Request::get("/admin/v1/status")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
        Listener::Admin,
        LAN,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

fn b32_decode(s: &str) -> Vec<u8> {
    const A: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits: String = s
        .chars()
        .map(|c| format!("{:05b}", A.find(c).unwrap()))
        .collect();
    bits.as_bytes()
        .chunks(8)
        .filter(|c| c.len() == 8)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 2).unwrap())
        .collect()
}

fn admin_req(
    method: &str,
    uri: &str,
    body: serde_json::Value,
    cookie: Option<&str>,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("x-els", "1");
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

fn cookie_of(h: &axum::http::HeaderMap) -> String {
    h.get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn set_up_admin(e: &Env) -> String {
    let token = e.state.setup_token.lock().unwrap().clone().unwrap();
    let r = admin_req(
        "POST",
        "/admin/v1/setup",
        serde_json::json!({"token": token, "password": "correct horse battery"}),
        None,
    );
    let (s, body, h) = send(&e.app, r, Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["totp_offer"],
        true
    );
    cookie_of(&h)
}

#[tokio::test]
async fn admin_page_csrf_totp_password_reset() {
    let e = env_with(4, |c| {
        c.env_public = Some(vec!["https://link.example.org".into()])
    });
    // the page and its files, with a strict CSP
    let (s, body, h) = send(
        &e.app,
        Request::get("/").body(Body::empty()).unwrap(),
        Listener::Admin,
        LAN,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains("Enclave Link Server")
    );
    let csp = h.get("content-security-policy").unwrap().to_str().unwrap();
    assert!(csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
    for f in ["/app.js", "/app.css", "/icon.png", "/favicon.png", "/setup"] {
        assert_eq!(
            send(
                &e.app,
                Request::get(f).body(Body::empty()).unwrap(),
                Listener::Admin,
                LAN
            )
            .await
            .0,
            StatusCode::OK,
            "{f}"
        );
    }
    assert_eq!(
        send(
            &e.app,
            Request::get("/").body(Body::empty()).unwrap(),
            Listener::Sync,
            LAN
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    let (_, body, _) = send(
        &e.app,
        Request::get("/admin/v1/state").body(Body::empty()).unwrap(),
        Listener::Admin,
        LAN,
    )
    .await;
    let st: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (st["setup"].as_bool(), st["logged_in"].as_bool()),
        (Some(true), Some(false))
    );
    let cookie = set_up_admin(&e).await;

    // CSRF: a foreign Origin or a cross-site fetch is refused
    let mut r = admin_req(
        "POST",
        "/admin/v1/vaults/1/pairing",
        serde_json::json!({}),
        Some(&cookie),
    );
    r.headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    r.headers_mut()
        .insert("host", "192.168.1.5:8443".parse().unwrap());
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut r = admin_req(
        "POST",
        "/admin/v1/vaults/1/pairing",
        serde_json::json!({}),
        Some(&cookie),
    );
    r.headers_mut()
        .insert("sec-fetch-site", "cross-site".parse().unwrap());
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut r = admin_req(
        "POST",
        "/admin/v1/vaults/1/pairing",
        serde_json::json!({}),
        Some(&cookie),
    );
    r.headers_mut()
        .insert("origin", "https://192.168.1.5:8443".parse().unwrap());
    r.headers_mut()
        .insert("host", "192.168.1.5:8443".parse().unwrap());
    r.headers_mut()
        .insert("sec-fetch-site", "same-origin".parse().unwrap());
    let (s, body, _) = send(&e.app, r, Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::OK);
    let p: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        p["qr_svg"].as_str().unwrap().starts_with("<?xml")
            || p["qr_svg"].as_str().unwrap().contains("<svg")
    );

    // TOTP: set up, then required at login, each code once
    let (_, body, _) = send(
        &e.app,
        admin_req(
            "POST",
            "/admin/v1/totp",
            serde_json::json!({}),
            Some(&cookie),
        ),
        Listener::Admin,
        LAN,
    )
    .await;
    let tj: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let secret = b32_decode(tj["secret"].as_str().unwrap());
    assert!(
        tj["uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Enclave%20Link%20Server?secret=")
    );
    let code = || {
        format!(
            "{:06}",
            enclave_link_server::totp::hotp(
                &secret,
                enclave_link_server::state::now_ms() / 1000 / 30
            )
        )
    };
    let r = admin_req(
        "PUT",
        "/admin/v1/totp",
        serde_json::json!({"code": "000000"}),
        Some(&cookie),
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::UNAUTHORIZED
    );
    let r = admin_req(
        "PUT",
        "/admin/v1/totp",
        serde_json::json!({"code": code()}),
        Some(&cookie),
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::OK
    );
    let login = |totp: Option<String>| {
        admin_req(
            "POST",
            "/admin/v1/login",
            serde_json::json!({"password": "correct horse battery", "totp": totp}),
            None,
        )
    };
    assert_eq!(
        send(&e.app, login(None), Listener::Admin, LAN).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&e.app, login(Some(code())), Listener::Admin, LAN)
            .await
            .0,
        StatusCode::UNAUTHORIZED,
        "code already used"
    );
    *e.state.totp_last_step.lock().unwrap() = 0; // as if the next 30 s step had begun
    let (s, _, h) = send(&e.app, login(Some(code())), Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::OK);
    let cookie2 = cookie_of(&h);
    let (_, body, _) = send(
        &e.app,
        Request::get("/admin/v1/status")
            .header("cookie", &cookie2)
            .body(Body::empty())
            .unwrap(),
        Listener::Admin,
        LAN,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["server"]["totp"],
        true
    );

    // container reset: needs the password, ends sessions, new random container, init cleared
    let mut c = paired(&e, [4; 32]).await;
    let st = c
        .req(
            &e,
            with(
                with(op("stat"), "from", Value::Uint(1)),
                "n",
                Value::Uint(1),
            ),
        )
        .await;
    let v1 = match ok_field(&st, "v") {
        Value::Array(a) => a[0].as_bytes().unwrap().to_vec(),
        _ => panic!(),
    };
    let w = slot_write(1, v1, vec![1; HREG as usize]);
    c.req(&e, w).await;
    assert!(e.state.store.vaults().unwrap()[0].head.entry.is_some());
    let r = admin_req(
        "POST",
        "/admin/v1/vaults/1/recreate",
        serde_json::json!({"password": "wrong wrong wrong"}),
        Some(&cookie2),
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::UNAUTHORIZED
    );
    let r = admin_req(
        "POST",
        "/admin/v1/vaults/1/recreate",
        serde_json::json!({"password": "correct horse battery"}),
        Some(&cookie2),
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::OK
    );
    assert!(!e.state.store.vaults().unwrap()[0].head.entry.is_some());
    assert_eq!(
        c.raw(&e, &op("info").encode()).await.err(),
        Some(StatusCode::NOT_FOUND)
    );
    let (mut c, _) = connect(&e, [4; 32], hello(None, None)).await.unwrap();
    let r = c.req(&e, with(op("read"), "slot", Value::Uint(1))).await;
    assert_ne!(
        ok_field(&r, "data").as_bytes().unwrap(),
        vec![1u8; HREG as usize].as_slice()
    );
    assert!(!e.state.cfg.data_dir.join("heap-1.zeh.new").exists());

    // password change ends every admin session
    let r = admin_req(
        "PUT",
        "/admin/v1/password",
        serde_json::json!({"old": "nope nope nope", "new": "another long password"}),
        Some(&cookie2),
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::UNAUTHORIZED
    );
    let r = admin_req(
        "PUT",
        "/admin/v1/password",
        serde_json::json!({"old": "correct horse battery", "new": "another long password"}),
        Some(&cookie2),
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::OK
    );
    let (s, _, _) = send(
        &e.app,
        Request::get("/admin/v1/status")
            .header("cookie", &cookie2)
            .body(Body::empty())
            .unwrap(),
        Listener::Admin,
        LAN,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    *e.state.totp_last_step.lock().unwrap() = 0;
    let r = admin_req(
        "POST",
        "/admin/v1/login",
        serde_json::json!({"password": "another long password", "totp": code()}),
        None,
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn trusted_proxy_names_the_client() {
    let e = env();
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let headers = |v: &str| {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-forwarded-for", v.parse().unwrap());
        h.insert("cf-connecting-ip", "198.51.100.1".parse().unwrap());
        h
    };
    let proxy = ip("172.18.0.2");
    let h = headers("203.0.113.7");
    assert_eq!(
        e.state.source_ip(proxy, &h),
        proxy,
        "unknown proxy: header ignored"
    );
    e.state.settings.lock().unwrap().trusted_proxies = vec!["172.18.0.2".into(), "10.0.0.5".into()];
    assert_eq!(e.state.source_ip(proxy, &h), ip("203.0.113.7"));
    assert_eq!(e.state.source_ip(ip("172.18.0.3"), &h), ip("172.18.0.3"));
    // what the client sent itself stays on the left and does not count
    assert_eq!(
        e.state.source_ip(proxy, &headers("1.1.1.1, 203.0.113.7")),
        ip("203.0.113.7")
    );
    // two proxies in a row
    assert_eq!(
        e.state
            .source_ip(proxy, &headers("1.1.1.1, 203.0.113.7, 10.0.0.5")),
        ip("203.0.113.7")
    );
    assert_eq!(e.state.source_ip(proxy, &headers("nonsense")), proxy);

    // set on the admin page, addresses only
    let cookie = set_up_admin(&e).await;
    let put = |v: serde_json::Value| {
        admin_req(
            "PUT",
            "/admin/v1/settings",
            serde_json::json!({"trusted_proxies": v}),
            Some(&cookie),
        )
    };
    let bad = put(serde_json::json!(["proxy.local"]));
    assert_eq!(
        send(&e.app, bad, Listener::Admin, LAN).await.0,
        StatusCode::BAD_REQUEST
    );
    let good = put(serde_json::json!([" 192.168.1.2 "]));
    assert_eq!(
        send(&e.app, good, Listener::Admin, LAN).await.0,
        StatusCode::OK
    );
    assert_eq!(
        e.state.settings.lock().unwrap().trusted_proxies,
        ["192.168.1.2"]
    );
}

#[tokio::test]
async fn docker_gateway_is_not_local_and_lan_address_is_learned() {
    let gw: IpAddr = "172.18.0.1".parse().unwrap();
    let e = env_with(4, |c| {
        c.in_container = true;
        c.sync_port = 443;
        c.gateways = Some(vec![gw, "fd00::1".parse().unwrap()]);
    });
    // Docker's userland proxy: an IPv6 client from the internet arrives as the bridge gateway
    for peer in ["172.18.0.1:1", "[::ffff:172.18.0.1]:1", "[fd00::1]:1"] {
        for path in ["/", "/app.js", "/admin/v1/state"] {
            let r = Request::get(path).body(Body::empty()).unwrap();
            assert_eq!(
                send(&e.app, r, Listener::Admin, peer).await.0,
                StatusCode::NOT_FOUND,
                "{peer} {path}"
            );
        }
    }
    let cookie = set_up_admin(&e).await;
    // no address known yet: no QR code without one
    let r = admin_req(
        "POST",
        "/admin/v1/vaults/1/pairing",
        serde_json::json!({}),
        Some(&cookie),
    );
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::CONFLICT
    );
    let with_host = |host: &str| {
        let mut r = admin_req(
            "POST",
            "/admin/v1/vaults/1/pairing",
            serde_json::json!({}),
            Some(&cookie),
        );
        r.headers_mut().insert("host", host.parse().unwrap());
        r
    };
    let r = with_host("localhost:8443");
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::CONFLICT
    );
    let r = with_host("192.168.1.10:8443");
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::OK
    );
    assert_eq!(e.state.addresses(), ["https://192.168.1.10"]);
    let r = with_host("nas.local:8443");
    assert_eq!(
        send(&e.app, r, Listener::Admin, LAN).await.0,
        StatusCode::OK
    );
    assert_eq!(
        e.state.addresses(),
        ["https://nas.local", "https://192.168.1.10"]
    );
    let saved = std::fs::read_to_string(e.state.cfg.settings_path()).unwrap();
    assert!(saved.contains("192.168.1.10"), "survives a restart");
    // a request that does not count as local teaches nothing
    e.state.settings.lock().unwrap().admin_from = AdminFrom::Any;
    let r = with_host("evil.example:8443");
    assert_eq!(
        send(&e.app, r, Listener::Admin, "203.0.113.9:1").await.0,
        StatusCode::OK
    );
    assert!(!e.state.addresses().iter().any(|a| a.contains("evil")));
}

#[tokio::test]
async fn first_run_needs_the_token_only_from_outside() {
    let state_of = async |e: &Env, listener, peer: &str, xff: bool| {
        let mut r = Request::get("/admin/v1/state");
        if xff {
            r = r.header("x-forwarded-for", "192.168.1.9");
        }
        let (_, b, _) = send(&e.app, r.body(Body::empty()).unwrap(), listener, peer).await;
        serde_json::from_slice::<serde_json::Value>(&b).unwrap()
    };
    let gw: IpAddr = "172.18.0.1".parse().unwrap();
    let e = env_with(4, |c| {
        c.env_admin_from = Some(AdminFrom::Any);
        c.gateways = Some(vec![gw]);
    });
    assert_eq!(
        state_of(&e, Listener::Admin, LAN, false).await["setup_token"],
        false
    );
    // everything that could be the internet: public address, unknown proxy, Docker gateway
    for (listener, peer, xff) in [
        (Listener::Admin, "203.0.113.9:1", false),
        (Listener::Admin, LAN, true),
        (Listener::Admin, "172.18.0.1:1", false),
    ] {
        let st = state_of(&e, listener, peer, xff).await;
        assert_eq!(
            (&st["setup"], &st["setup_token"]),
            (&true.into(), &true.into()),
            "{peer}"
        );
        let body = serde_json::json!({"password": "correct horse battery"});
        let mut r = admin_req("POST", "/admin/v1/setup", body, None);
        if xff {
            r.headers_mut()
                .insert("x-forwarded-for", "192.168.1.9".parse().unwrap());
        }
        assert_eq!(
            send(&e.app, r, listener, peer).await.0,
            StatusCode::UNAUTHORIZED,
            "{peer}"
        );
    }
    // on the LAN: open the page, choose a password, done; a second browser is too late
    let body = serde_json::json!({"password": "correct horse battery"});
    let (a, b) = tokio::join!(
        send(
            &e.app,
            admin_req("POST", "/admin/v1/setup", body.clone(), None),
            Listener::Admin,
            LAN
        ),
        send(
            &e.app,
            admin_req("POST", "/admin/v1/setup", body, None),
            Listener::Admin,
            LAN
        )
    );
    let mut codes = [a.0.as_u16(), b.0.as_u16()];
    codes.sort();
    assert_eq!(codes, [200, 409]);
    assert_eq!(
        state_of(&e, Listener::Admin, LAN, false).await["setup"],
        false
    );
}

#[tokio::test]
async fn password_set_in_the_terminal_works_at_once() {
    let e = env();
    let dir = e.state.cfg.data_dir.clone();
    let cookie = set_up_admin(&e).await;
    let status = |cookie: &str| {
        let r = Request::get("/admin/v1/status").header("cookie", cookie);
        r.body(Body::empty()).unwrap()
    };
    assert_eq!(
        send(&e.app, status(&cookie), Listener::Admin, LAN).await.0,
        StatusCode::OK
    );
    let login = |pw: &str| {
        admin_req(
            "POST",
            "/admin/v1/login",
            serde_json::json!({"password": pw}),
            None,
        )
    };
    for _ in 0..5 {
        send(&e.app, login("forgotten"), Listener::Admin, LAN).await;
    }
    let (s, _, _) = send(&e.app, login("correct horse battery"), Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    e.state.store.set_totp(Some(&[7; 20])).unwrap();

    use enclave_link_server::admin::set_password;
    assert!(set_password(&dir, "7 chars", false).is_err());
    assert!(set_password(&dir.join("elsewhere"), "new password", false).is_err());
    assert!(!dir.join("elsewhere").exists());
    assert!(
        set_password(&dir, "new password", false).unwrap(),
        "TOTP stays on"
    );
    assert!(
        !set_password(&dir, "new password", true).unwrap(),
        "TOTP off"
    );
    // old session gone, lock lifted, new password works
    let (s, _, _) = send(&e.app, status(&cookie), Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&e.app, login("correct horse battery"), Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, h) = send(&e.app, login("new password"), Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(&e.app, status(&cookie_of(&h)), Listener::Admin, LAN).await;
    assert_eq!(s, StatusCode::OK);

    // before the first setup it replaces the setup
    let e = env();
    set_password(&e.state.cfg.data_dir, "new password", false).unwrap();
    let r = Request::get("/admin/v1/state").body(Body::empty()).unwrap();
    let (_, b, _) = send(&e.app, r, Listener::Admin, LAN).await;
    let st: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(st["setup"], false);
}

#[tokio::test]
async fn admin_page_by_network_and_through_a_proxy_in_the_lan() {
    let e = env();
    let cookie = set_up_admin(&e).await;
    let open = async |peer: &str, xff: Option<&str>| {
        let mut r = Request::get("/admin/v1/state");
        if let Some(x) = xff {
            r = r.header("x-forwarded-for", x);
        }
        send(
            &e.app,
            r.body(Body::empty()).unwrap(),
            Listener::Admin,
            peer,
        )
        .await
        .0 == StatusCode::OK
    };
    let put = async |v: serde_json::Value, peer: &str| {
        let r = admin_req("PUT", "/admin/v1/settings", v, Some(&cookie));
        send(&e.app, r, Listener::Admin, peer).await.0
    };
    let proxy = "192.168.1.2:1";
    // a proxy nobody told the server about
    assert!(!open(proxy, Some("192.168.1.50")).await);
    assert_eq!(
        put(serde_json::json!({"trusted_proxies": ["192.168.1.2"]}), LAN).await,
        StatusCode::OK
    );
    // known proxy in the same LAN: its client counts, not the proxy
    assert!(open(proxy, Some("192.168.1.50")).await);
    assert!(!open(proxy, Some("203.0.113.9")).await);
    assert!(
        !open(proxy, Some("192.168.1.50, 203.0.113.9")).await,
        "left part is made up"
    );
    assert!(!open(proxy, None).await, "proxy does not name the client");
    assert!(!open(proxy, Some("nonsense")).await);
    assert!(
        !open("192.168.1.3:1", Some("192.168.1.50")).await,
        "only that one proxy"
    );

    // own networks
    assert!(
        open("10.8.0.4:1", None).await,
        "default: every private network"
    );
    let nets = |n: &[&str]| serde_json::json!({"admin_nets": n});
    assert_eq!(put(nets(&["192.168.1.0/24"]), LAN).await, StatusCode::OK);
    assert!(open(LAN, None).await && !open("10.8.0.4:1", None).await);
    assert!(open(proxy, Some("192.168.1.77")).await && !open(proxy, Some("10.8.0.4")).await);
    assert!(
        open("127.0.0.1:1", None).await,
        "health check and SSH tunnel"
    );
    // nobody locks themselves out
    assert_eq!(put(nets(&["10.0.0.0/8"]), LAN).await, StatusCode::CONFLICT);
    assert_eq!(
        put(nets(&["192.168.1.0/33"]), LAN).await,
        StatusCode::BAD_REQUEST
    );
    assert!(open(LAN, None).await);
    // a public network can be allowed on purpose
    assert_eq!(
        put(nets(&["192.168.1.0/24", "203.0.113.0/28"]), LAN).await,
        StatusCode::OK
    );
    assert!(open("203.0.113.9:1", None).await && !open("203.0.113.99:1", None).await);

    let saved = std::fs::read_to_string(e.state.cfg.settings_path()).unwrap();
    assert!(saved.contains("192.168.1.0/24"));
    // a broken config.toml is an error, not an open door
    let broken = saved.replace("192.168.1.0/24", "192.168.1.0/99");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), broken).unwrap();
    assert!(build(Config::for_tests(dir.path(), 4)).is_err());
}

#[tokio::test]
async fn requests_with_an_unused_body_keep_the_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let e = env();
    let cookie = set_up_admin(&e).await;
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let peer = LAN.parse().unwrap();
    tokio::spawn(enclave_link_server::server::serve_conn(
        server,
        e.app.clone(),
        peer,
        Listener::Admin,
    ));
    for method in ["POST", "DELETE", "POST", "DELETE"] {
        let head = format!(
            "{method} /admin/v1/pairing HTTP/1.1\r\nHost: 192.168.1.5:8443\r\nX-ELS: 1\r\nCookie: {cookie}\r\nContent-Length: 2\r\n\r\n"
        );
        client.write_all(head.as_bytes()).await.unwrap();
        // like a browser: the body follows a moment later
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        client
            .write_all(b"{}")
            .await
            .expect("connection still open");
        let mut buf = vec![0u8; 1 << 16];
        let n = client.read(&mut buf).await.unwrap();
        let head = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(head.starts_with("HTTP/1.1 "), "{method}: {head}");
        assert!(
            !head.to_lowercase().contains("connection: close"),
            "{method}"
        );
        // drain a long answer (the QR code)
        while let Ok(Ok(n)) =
            tokio::time::timeout(std::time::Duration::from_millis(100), client.read(&mut buf)).await
        {
            assert!(n > 0, "{method}: connection closed");
        }
    }
}

fn slot_write(slot: u64, exp: Vec<u8>, data: Vec<u8>) -> Value {
    let mut w = with(op("write"), "slot", Value::Uint(slot));
    if slot < 2 {
        w = with(w, "entry", Value::Bytes(entry(data[0])));
    }
    with(
        with(w, "exp", Value::Bytes(exp)),
        "data",
        Value::Bytes(data),
    )
}

async fn version(e: &Env, c: &mut Client, slot: u64) -> Vec<u8> {
    let st = with(
        with(op("stat"), "from", Value::Uint(slot)),
        "n",
        Value::Uint(1),
    );
    match ok_field(&c.req(e, st).await, "v") {
        Value::Array(a) => a[0].as_bytes().unwrap().to_vec(),
        _ => panic!(),
    }
}

async fn read(e: &Env, c: &mut Client, slot: u64) -> Vec<u8> {
    let r = c.req(e, with(op("read"), "slot", Value::Uint(slot))).await;
    ok_field(&r, "data").as_bytes().unwrap().to_vec()
}

async fn info(e: &Env, c: &mut Client, field: &str) -> Value {
    ok_field(&c.req(e, op("info")).await, field).clone()
}

async fn device_count(e: &Env, c: &mut Client) -> usize {
    match ok_field(&c.req(e, op("devices")).await, "d") {
        Value::Array(a) => a.len(),
        _ => panic!(),
    }
}

async fn admin_call(
    e: &Env,
    cookie: &str,
    method: &str,
    path: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let r = admin_req(method, path, body, Some(cookie));
    let (s, b, _) = send(&e.app, r, Listener::Admin, LAN).await;
    (s, serde_json::from_slice(&b).unwrap_or_default())
}

#[tokio::test]
async fn vaults_are_strictly_separate() {
    let e = env();
    e.state.settings.lock().unwrap().public = vec!["https://link.example.org".into()];
    let cookie = set_up_admin(&e).await;
    let none = serde_json::json!({});
    let right = serde_json::json!({"password": "correct horse battery"});
    let body = serde_json::json!({"name": "  Anna "});
    let (s, b) = admin_call(&e, &cookie, "POST", "/admin/v1/vaults", body).await;
    assert_eq!((s, b["id"].as_u64()), (StatusCode::OK, Some(2)));
    assert_eq!(
        e.state.store.vaults().unwrap()[1].name.as_deref(),
        Some("Anna")
    );

    // the code decides the vault; one code at a time for the whole server
    let pair = |id: u32| format!("/admin/v1/vaults/{id}/pairing");
    let (_, p1) = admin_call(&e, &cookie, "POST", &pair(1), none.clone()).await;
    let (_, p2) = admin_call(&e, &cookie, "POST", &pair(2), none.clone()).await;
    let code = |p: &serde_json::Value| p["code"].as_str().unwrap().to_owned();
    assert!(
        connect(&e, [1; 32], hello(None, Some(&code(&p1))))
            .await
            .is_err()
    );
    let (mut b, _) = connect(&e, [2; 32], hello(None, Some(&code(&p2))))
        .await
        .unwrap();
    let mut a = paired(&e, [1; 32]).await;

    // same slot number, different containers
    let region = |x: u8| vec![x; HREG as usize];
    let (va, vb) = (version(&e, &mut a, 1).await, version(&e, &mut b, 1).await);
    assert_ne!(va, vb);
    a.req(&e, slot_write(1, va, region(0xaa))).await;
    assert_eq!(info(&e, &mut a, "init").await, Value::Bool(true));
    assert_eq!(info(&e, &mut b, "init").await, Value::Bool(false));
    assert_ne!(read(&e, &mut b, 1).await, region(0xaa));
    assert_eq!(version(&e, &mut b, 1).await, vb, "b sees no change");
    b.req(&e, slot_write(1, vb, region(0xbb))).await;
    assert_eq!(read(&e, &mut a, 1).await, region(0xaa));

    // neither the device list nor the size tells about the other vault
    assert_eq!(device_count(&e, &mut a).await, 1);
    let grow = serde_json::json!({"bytes": 6 * SLOT});
    let path = "/admin/v1/vaults/2/reservation";
    assert_eq!(
        admin_call(&e, &cookie, "PUT", path, grow).await.0,
        StatusCode::OK
    );
    e.state.vault(2).unwrap().heap().wait_growth();
    assert_eq!(info(&e, &mut b, "slots").await, Value::Uint(6));
    assert_eq!(info(&e, &mut a, "slots").await, Value::Uint(4));
    assert_eq!(info(&e, &mut a, "res").await, Value::Uint(0));

    // a paired device stays in its vault, even with a code for another one
    let (_, code2, _) = e.state.new_pairing(2);
    let (mut again, w) = connect(&e, [1; 32], hello(None, Some(&code2)))
        .await
        .unwrap();
    assert_eq!(w.get("paired"), Some(&Value::Bool(false)));
    assert_eq!(read(&e, &mut again, 1).await, region(0xaa));

    // recreating 2 leaves 1 alone, also its open session
    let path = "/admin/v1/vaults/2/recreate";
    assert_eq!(
        admin_call(&e, &cookie, "POST", path, right.clone()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        b.raw(&e, &op("info").encode()).await.err(),
        Some(StatusCode::NOT_FOUND)
    );
    let (mut b, _) = connect(&e, [2; 32], hello(None, None)).await.unwrap();
    assert_eq!(info(&e, &mut b, "init").await, Value::Bool(false));
    assert_eq!(
        info(&e, &mut b, "slots").await,
        Value::Uint(6),
        "reservation kept"
    );
    assert_ne!(read(&e, &mut b, 1).await, region(0xbb));
    assert_eq!(read(&e, &mut a, 1).await, region(0xaa));

    // deleting 2: password, devices out, file gone, a pending code void, the id not reused
    let (_, pending, _) = e.state.new_pairing(2);
    let wrong = serde_json::json!({"password": "wrong wrong"});
    let path = "/admin/v1/vaults/2";
    assert_eq!(
        admin_call(&e, &cookie, "DELETE", path, wrong).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        admin_call(&e, &cookie, "DELETE", path, right.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        b.raw(&e, &op("info").encode()).await.err(),
        Some(StatusCode::NOT_FOUND)
    );
    for payload in [hello(None, None), hello(None, Some(&pending))] {
        assert_eq!(
            connect(&e, [2; 32], payload).await.err(),
            Some(StatusCode::FORBIDDEN)
        );
    }
    let dir = &e.state.cfg.data_dir;
    assert!(!dir.join("heap-2.zeh").exists());
    assert_eq!(read(&e, &mut a, 1).await, region(0xaa));
    let path = "/admin/v1/vaults/1";
    assert_eq!(
        admin_call(&e, &cookie, "DELETE", path, right).await.0,
        StatusCode::CONFLICT,
        "the last vault stays"
    );
    let (_, b) = admin_call(&e, &cookie, "POST", "/admin/v1/vaults", none.clone()).await;
    assert_eq!(b["id"], 3);

    // unknown vaults and bad names
    for (method, path) in [
        ("POST", "/admin/v1/vaults/2/pairing"),
        ("PUT", "/admin/v1/vaults/9"),
    ] {
        assert_eq!(
            admin_call(&e, &cookie, method, path, none.clone()).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let long = serde_json::json!({"name": "x".repeat(41)});
    let path = "/admin/v1/vaults/1";
    assert_eq!(
        admin_call(&e, &cookie, "PUT", path, long).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn vaults_survive_a_restart_and_containers_are_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let start = || {
        let (state, _) = build(Config::for_tests(dir.path(), 4)).unwrap();
        Env {
            _dir: tempfile::tempdir().unwrap(),
            app: router(Arc::clone(&state)),
            state,
        }
    };
    let region = |x: u8| vec![x; HREG as usize];
    {
        let e = start();
        assert_eq!(e.state.create_vault(None).unwrap(), 2);
        for (vault, sk) in [(1u32, [1u8; 32]), (2, [2; 32])] {
            let mut c = paired_to(&e, vault, sk).await;
            let v = version(&e, &mut c, 0).await;
            c.req(&e, slot_write(0, v, region(vault as u8))).await;
        }
    }
    // a vault that was being created when the server died
    std::fs::write(dir.path().join("heap-3.zeh.new"), b"half").unwrap();
    {
        let e = start();
        assert!(!dir.path().join("heap-3.zeh.new").exists());
        for (x, sk) in [(1u8, [1u8; 32]), (2, [2; 32])] {
            let (mut c, _) = connect(&e, sk, hello(None, None)).await.unwrap();
            assert_eq!(read(&e, &mut c, 0).await, region(x));
            assert_eq!(info(&e, &mut c, "init").await, Value::Bool(true));
        }
    }
    // devices.db lost: the old containers stay as they are
    std::fs::remove_file(dir.path().join("devices.db")).unwrap();
    let before = std::fs::read(dir.path().join("heap-1.zeh")).unwrap();
    let e = start();
    assert_eq!(e.state.store.vaults().unwrap()[0].id, 3);
    let after = std::fs::read(dir.path().join("heap-1.zeh")).unwrap();
    assert!(before == after);
}

#[tokio::test]
async fn strangers_cannot_lock_out_paired_devices() {
    let e = env();
    paired(&e, [1; 32]).await;
    let mut last = StatusCode::OK;
    for _ in 0..12 {
        last = connect(&e, [7; 32], hello(None, None)).await.err().unwrap();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    // same address, and the limit for everybody used up as well
    for _ in 0..30 {
        e.state
            .limits
            .lock()
            .unwrap()
            .hit("refused:*", 1000, std::time::Duration::from_secs(60));
    }
    connect(&e, [1; 32], hello(None, None)).await.unwrap();
    let (_, code, _) = e.state.new_pairing(1);
    assert_eq!(
        connect(&e, [8; 32], hello(None, Some(&code))).await.err(),
        Some(StatusCode::TOO_MANY_REQUESTS)
    );
}

#[tokio::test]
async fn full_disk_is_shown_until_there_is_room() {
    let e = env();
    let cookie = set_up_admin(&e).await;
    let mut c = paired(&e, [1; 32]).await;
    let full = |st: serde_json::Value| st["vaults"][0]["full"].as_bool().unwrap();
    let none = serde_json::json!({});
    let path = "/admin/v1/status";
    let status = async || admin_call(&e, &cookie, "GET", path, none.clone()).await.1;
    assert!(!full(status().await));
    // 128 · 2^30 slots: no disk has that
    let huge = with(op("grow"), "slots", Value::Uint(128 << 30));
    assert_eq!(err_code(&c.req(&e, huge.clone()).await), api::ERR_NO_SPACE);
    assert!(full(status().await));
    // the index alone can still be written, a pack means there was room
    let v = version(&e, &mut c, 0).await;
    c.req(&e, slot_write(0, v, vec![1; HREG as usize])).await;
    assert!(full(status().await));
    let v = version(&e, &mut c, 2).await;
    c.req(&e, slot_write(2, v, vec![1; SLOT as usize])).await;
    assert!(!full(status().await));
}

#[tokio::test]
async fn nothing_but_the_entry_block_before_the_proof() {
    let e = env();
    let mut a = paired(&e, [1; 32]).await; // claims
    let v = version(&e, &mut a, 1).await;
    a.req(&e, slot_write(1, v.clone(), vec![7; HREG as usize]))
        .await;

    // paired, but without the link key: the entry block and nothing else
    let (_, code, _) = e.state.new_pairing(1);
    let (mut b, _) = connect_locked(&e, [2; 32], hello(None, Some(&code)))
        .await
        .unwrap();
    let r = b.req(&e, op("info")).await;
    assert_eq!(ok_field(&r, "init"), &Value::Bool(true));
    assert_eq!(ok_field(&r, "open"), &Value::Bool(false));
    let shown = r.get("ok").unwrap();
    for hidden in ["slots", "target", "res", "room"] {
        assert!(shown.get(hidden).is_none(), "{hidden}");
    }
    let r = b.req(&e, op("entry")).await;
    assert_eq!(ok_field(&r, "entry"), &Value::Bytes(entry(7)));
    let slot = |name: &str| with(op(name), "slot", Value::Uint(1));
    let calls = [
        with(slot("stat"), "n", Value::Uint(1)),
        slot("read"),
        slot_write(1, v.clone(), vec![0; HREG as usize]),
        slot_write(2, v.clone(), vec![0; SLOT as usize]),
        with(slot("scrub"), "exp", Value::Bytes(v.clone())),
        with(op("grow"), "slots", Value::Uint(181)),
        op("report"),
        op("devices"),
        op("invite"),
        op("nonsense"),
    ];
    for call in calls {
        assert_eq!(err_code(&b.req(&e, call.clone()).await), api::ERR_LOCKED);
    }
    // a wrong key, another session's proof, taking over: refused
    assert_eq!(err_code(&b.prove(&e, 9).await), api::ERR_NOT_ALLOWED);
    assert_eq!(err_code(&b.claim(&e, 9).await), api::ERR_NOT_ALLOWED);
    let foreign = with(op("prove"), "mac", a.proof(1));
    assert_eq!(err_code(&b.req(&e, foreign).await), api::ERR_NOT_ALLOWED);
    assert_eq!(
        err_code(&b.req(&e, slot("read")).await),
        api::ERR_LOCKED,
        "still locked"
    );
    // the right key opens this session, not the next one
    assert!(b.prove(&e, 1).await.get("ok").is_some());
    assert_eq!(read(&e, &mut b, 1).await, vec![7; HREG as usize]);
    assert_eq!(info(&e, &mut b, "open").await, Value::Bool(true));
    let (mut b, _) = connect_locked(&e, [2; 32], hello(None, None))
        .await
        .unwrap();
    assert_eq!(err_code(&b.req(&e, slot("read")).await), api::ERR_LOCKED);
}

#[tokio::test]
async fn a_new_link_key_locks_out_the_other_sessions() {
    let e = env();
    let mut a = paired(&e, [1; 32]).await;
    let v = version(&e, &mut a, 1).await;
    a.req(&e, slot_write(1, v, vec![1; HREG as usize])).await;
    let mut b = paired(&e, [2; 32]).await;
    assert_eq!(read(&e, &mut b, 1).await[0], 1);

    // a stale header write changes neither the entry block nor the key
    let new_key = |w: Value| with(w, "access", Value::Bytes(access_key(5).to_vec()));
    let stale = slot_write(0, vec![0; 16], vec![9; HREG as usize]);
    assert_eq!(err_code(&a.req(&e, new_key(stale)).await), api::ERR_STALE);
    assert_eq!(read(&e, &mut b, 1).await[0], 1);
    let vault = e.state.vault(1).unwrap();
    assert_eq!(vault.entry(), Some(entry(1)));

    let v = version(&e, &mut a, 0).await;
    let w = slot_write(0, v, vec![2; HREG as usize]);
    assert!(a.req(&e, new_key(w)).await.get("ok").is_some());
    assert_eq!(read(&e, &mut a, 0).await[0], 2, "the writer stays open");
    let r = with(op("read"), "slot", Value::Uint(0));
    assert_eq!(err_code(&b.req(&e, r).await), api::ERR_LOCKED);
    assert_eq!(err_code(&b.prove(&e, 1).await), api::ERR_NOT_ALLOWED);
    // the entry block is where it finds the new key
    let r = b.req(&e, op("entry")).await;
    assert_eq!(ok_field(&r, "entry"), &Value::Bytes(entry(2)));
    assert!(b.prove(&e, 5).await.get("ok").is_some());

    // malformed extras write nothing
    let v = version(&e, &mut a, 1).await;
    let w = slot_write(1, v.clone(), vec![3; HREG as usize]);
    let bad = [
        with(w.clone(), "entry", Value::Bytes(vec![0; 100])),
        with(w.clone(), "access", Value::Bytes(vec![0; 31])),
    ];
    for w in bad {
        assert_eq!(err_code(&a.req(&e, w).await), api::ERR_BAD_REQUEST);
    }
    assert_eq!(version(&e, &mut a, 1).await, v);

    // Link off everywhere: no entry block, anyone paired may start over
    let w = with(w, "entry", Value::Bytes(vec![]));
    assert!(a.req(&e, w).await.get("ok").is_some());
    assert_eq!(info(&e, &mut a, "init").await, Value::Bool(false));
    assert!(b.claim(&e, 6).await.get("ok").is_some());
    let r = with(op("read"), "slot", Value::Uint(0));
    assert_eq!(err_code(&a.req(&e, r).await), api::ERR_LOCKED);
}

#[tokio::test]
async fn a_linked_device_invites_another_one() {
    let e = env();
    e.state.create_vault(None).unwrap();
    let mut a = paired_to(&e, 2, [1; 32]).await;
    let token = async |c: &mut Client| {
        let r = c.req(&e, op("invite")).await;
        ok_field(&r, "tok").as_bytes().unwrap().to_vec()
    };
    let refused = async |sk: [u8; 32], t: &[u8]| {
        let r = connect_locked(&e, sk, hello(Some(t), None)).await;
        assert_eq!(r.err(), Some(StatusCode::FORBIDDEN));
    };
    // the code of the admin page stays valid next to it
    let (_, code, _) = e.state.new_pairing(1);
    let t = token(&mut a).await;
    let (b, w) = connect(&e, [2; 32], hello(Some(&t), None)).await.unwrap();
    assert_eq!(w.get("paired"), Some(&Value::Bool(true)));
    assert_eq!(
        e.state.devices.lock().unwrap()[&b.pk].vault,
        2,
        "same vault"
    );
    refused([3; 32], &t).await; // single use
    connect(&e, [4; 32], hello(None, Some(&code)))
        .await
        .unwrap();

    // a newer one replaces it, cancel withdraws it
    let first = token(&mut a).await;
    let second = token(&mut a).await;
    refused([3; 32], &first).await;
    a.req(&e, with(op("invite"), "cancel", Value::Bool(true)))
        .await;
    refused([3; 32], &second).await;

    // revoking a device voids the invitation it may have made
    let cookie = set_up_admin(&e).await;
    let t = token(&mut a).await;
    let fp = hex::encode(enclave_link_server::codes::device_fp(&a.pk));
    let path = format!("/admin/v1/devices/{fp}/revoke");
    let (s, _) = admin_call(&e, &cookie, "POST", &path, serde_json::json!({})).await;
    assert_eq!(s, StatusCode::OK);
    refused([3; 32], &t).await;
}

#[tokio::test]
async fn a_device_takes_itself_off_the_list() {
    let e = env();
    let mut a = paired(&e, [1; 32]).await;
    let v = version(&e, &mut a, 1).await;
    a.req(&e, slot_write(1, v, vec![7; HREG as usize])).await;
    let mut b = paired(&e, [2; 32]).await;
    let mut b2 = connect_locked(&e, [2; 32], hello(None, None))
        .await
        .unwrap()
        .0;
    // also without the proof; its other sessions end as well
    assert!(b2.req(&e, op("leave")).await.get("ok").is_some());
    for c in [&mut b, &mut b2] {
        assert_eq!(
            c.raw(&e, &op("info").encode()).await.err(),
            Some(StatusCode::NOT_FOUND)
        );
    }
    assert_eq!(
        connect_locked(&e, [2; 32], hello(None, None)).await.err(),
        Some(StatusCode::FORBIDDEN)
    );
    assert_eq!(device_count(&e, &mut a).await, 1);
    assert_eq!(read(&e, &mut a, 1).await, vec![7; HREG as usize]);
}

#[tokio::test]
async fn a_purge_reaches_every_device_of_the_vault() {
    let e = env();
    e.state.create_vault(None).unwrap();
    let mut other = paired_to(&e, 2, [9; 32]).await;
    let mut a = paired(&e, [1; 32]).await;
    let v = version(&e, &mut a, 1).await;
    a.req(&e, slot_write(1, v, vec![7; HREG as usize])).await;
    let v = version(&e, &mut a, 2).await;
    a.req(&e, slot_write(2, v, vec![7; SLOT as usize])).await;
    let mut b = paired(&e, [2; 32]).await;
    let order = vec![0x5a; enclave_link_server::vault::ORDER_LEN];
    let purge = |o: &[u8]| with(op("purge"), "order", Value::Bytes(o.to_vec()));

    // not without the link key, not malformed
    let (mut locked, _) = connect_locked(&e, [2; 32], hello(None, None))
        .await
        .unwrap();
    assert_eq!(
        err_code(&locked.req(&e, purge(&order)).await),
        api::ERR_LOCKED
    );
    assert_eq!(
        err_code(&a.req(&e, purge(&[1])).await),
        api::ERR_BAD_REQUEST
    );
    assert_eq!(info(&e, &mut b, "purge").await, Value::Null);

    assert!(a.req(&e, purge(&order)).await.get("ok").is_some());
    let slot = with(op("read"), "slot", Value::Uint(1));
    assert_eq!(err_code(&b.req(&e, slot).await), api::ERR_LOCKED);
    assert_eq!(info(&e, &mut b, "init").await, Value::Bool(false));
    // everybody of then is told, also without a proof and after a restart of the session
    for sk in [[1; 32], [2; 32]] {
        let (mut c, _) = connect_locked(&e, sk, hello(None, None)).await.unwrap();
        let told = info(&e, &mut c, "purge").await;
        assert_eq!(told, Value::Bytes(order.clone()));
    }
    // a new vault moves in at once; what it has written stays, all the rest goes
    let vault = e.state.vault(1).unwrap();
    let path = e.state.cfg.data_dir.join("heap-1.zeh");
    let at = |slot: u64| std::fs::read(&path).unwrap()[(slot * SLOT) as usize..][..64].to_vec();
    let mut new = paired(&e, [4; 32]).await;
    let v = loop {
        let v = version(&e, &mut new, 1).await;
        let write = slot_write(1, v, vec![8; HREG as usize]);
        if let Some(Value::Bytes(v)) = new.req(&e, write).await.get("ok").and_then(|o| o.get("v")) {
            break v.clone();
        }
    };
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while at(2) == [7; 64] && std::time::Instant::now() < end {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_ne!(at(2), [7; 64], "the old content is destroyed");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(at(1), [8; 64], "the new vault is untouched");
    assert_eq!(version(&e, &mut new, 1).await, v);

    // a restart goes on with what is left, but never under a new vault
    assert_eq!(e.state.store.purging_vaults().unwrap(), [1]);
    assert!(vault.leftover().is_none());
    let v = e.state.vault(2).unwrap().heap().stat(0, 3).unwrap();
    let two = e.state.vault(2).unwrap();
    two.heap().write(1, &vec![9; HREG as usize], &v[1]).unwrap();
    two.overwrite(&v).unwrap();
    let now = two.heap().stat(0, 3).unwrap();
    assert!(now[0] != v[0] && now[2] != v[2]);
    assert_eq!(two.heap().read(1).unwrap().0[..64], [9; 64]);

    // another vault notices nothing, a new device is not told, leaving ends it
    assert_eq!(info(&e, &mut other, "purge").await, Value::Null);
    let mut new = paired(&e, [3; 32]).await;
    assert_eq!(info(&e, &mut new, "purge").await, Value::Null);
    let (mut c, _) = connect_locked(&e, [2; 32], hello(None, None))
        .await
        .unwrap();
    c.req(&e, op("leave")).await;
    let pk = handshake::device_id(&[2; 32]);
    assert_eq!(e.state.store.purge_for(&pk).unwrap(), None);
}

// --- Replays, forged frames, limits --------------------------------------------------------------

/// One recorded `msg1` of a paired device, replayed from anywhere and as
/// often as the attacker likes, no longer ends the device's sessions.
#[tokio::test]
async fn a_replayed_handshake_ends_no_session() {
    let e = env();
    let mut c = paired(&e, [7; 32]).await;
    let hello = map([("v", Value::Uint(1))]).encode();
    let hs = Initiator::start(&[7; 32], &hello, &enclave_link_server::state::random());
    let recorded = [&[tunnel::FRAME_HS_REQ], hs.message()].concat();
    for _ in 0..20 {
        let (status, _) = post_tunnel(&e.app, recorded.clone()).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "answered, but of no use without the ML-KEM secret"
        );
    }
    c.req(&e, op("info")).await;
    let confirmed = e
        .state
        .sessions
        .lock()
        .unwrap()
        .values()
        .filter(|s| s.confirmed.load(std::sync::atomic::Ordering::Acquire))
        .count();
    assert_eq!(confirmed, 1, "replays take no place of a confirmed session");
    assert!(
        e.state.sessions.lock().unwrap().len()
            <= 1 + enclave_link_server::state::UNCONFIRMED_PER_DEVICE,
        "and only a few unconfirmed ones"
    );
    // and none of them shows up as a sync
    e.state.end_sessions(|_| true);
    assert_eq!(e.state.syncs.lock().unwrap().len(), 1);
}

/// A forged frame with the id of a pairing session does not take it away.
#[tokio::test]
async fn a_forged_frame_does_not_take_a_pairing_session() {
    let e = env();
    let (_, code, _) = e.state.new_pairing(1);
    let mut c = handshake(&e, handshake::code_key(&code.replace('-', "")))
        .await
        .unwrap();
    let (mut f, _) = c.frame(0, &enroll_request([5; 32]));
    let last = f.len() - 1;
    f[last] ^= 1;
    assert_eq!(post_tunnel(&e.app, f).await.0, StatusCode::BAD_REQUEST);
    let r = c.raw(&e, &enroll_request([5; 32])).await.unwrap();
    assert!(r.get("ok").is_some(), "{r:?}");
}

/// While the first device sets the vault up, a second paired device cannot claim it.
#[tokio::test]
async fn no_second_claim_while_the_first_device_sets_up() {
    let e = env();
    let mut a = paired(&e, [1; 32]).await;
    let mut b = connect_locked(&e, [2; 32], hello_admission(&e))
        .await
        .unwrap()
        .0;
    assert_eq!(err_code(&b.claim(&e, 9).await), api::ERR_NOT_ALLOWED);
    let r = with(op("read"), "slot", Value::Uint(2));
    assert!(a.req(&e, r).await.get("ok").is_some(), "the owner goes on");
}

fn hello_admission(e: &Env) -> Admission {
    let (_, code, _) = e.state.new_pairing(1);
    hello(None, Some(&code))
}

/// A handshake body is capped at its size, and a transport frame for a
/// session that does not exist is refused before its body is taken in.
#[tokio::test]
async fn bodies_are_capped_by_frame_type() {
    let e = env();
    let big = [&[tunnel::FRAME_HS_REQ][..], &vec![0u8; 100_000]].concat();
    assert_eq!(
        post_tunnel(&e.app, big).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let mut unknown = vec![tunnel::FRAME_REQ];
    unknown.extend_from_slice(&[9; 8]);
    unknown.extend(vec![0u8; 1_000_000]);
    assert_eq!(post_tunnel(&e.app, unknown).await.0, StatusCode::NOT_FOUND);
}

/// Wrong logins sent together do not pass the limit, and a right login afterwards
/// gives the total count back.
#[tokio::test]
async fn parallel_logins_do_not_pass_the_limit() {
    let e = env();
    let _cookie = set_up_admin(&e).await;
    let wrong = || {
        admin_req(
            "POST",
            "/admin/v1/login",
            serde_json::json!({"password": "nope nope nope"}),
            None,
        )
    };
    let mut tries = tokio::task::JoinSet::new();
    for _ in 0..24 {
        let (app, req) = (e.app.clone(), wrong());
        tries.spawn(async move { send(&app, req, Listener::Admin, "10.0.0.9:1").await.0 });
    }
    let answers = tries.join_all().await;
    let checked = answers
        .iter()
        .filter(|s| **s == StatusCode::UNAUTHORIZED)
        .count();
    assert!(checked <= 5, "{checked} wrong passwords were checked");
}
