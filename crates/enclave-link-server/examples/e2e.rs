//! End-to-end test client (test code, not the app). Runs against a real, freshly started server
//! over the network: first-run setup, pairing, slots through the tunnel, revoke.
//!
//!   cargo run --release --example e2e -- setup  https://192.168.1.10:8443 <setup token> <state file>
//!   cargo run --release --example e2e -- again  <state file>      # after a restart: same identity, still paired
//!   cargo run --release --example e2e -- vault  <state file>      # a second vault next to the first
//!   cargo run --release --example e2e -- bad    <state file>      # bad connection: cut and slow uploads
//!   cargo run --release --example e2e -- revoke <state file>
//!
//! The TLS certificate is pinned by its SPKI hash from the pairing QR, like the app does it.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use enclave_link_server::cbor::{Value, map};
use enclave_link_server::codes::{HREG, SLOT, spki_fp};
use enclave_link_server::state::random;
use enclave_link_server::vault::ENTRY_LEN;
use enclave_link_server::zelt::handshake::{self, Initiator, Transport};
use enclave_link_server::zelt::tunnel;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value as J, json};

type R<T> = Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "e2e test password only";

/// Records the SPKI hash; refuses a certificate that does not match the pin, if there is one.
#[derive(Debug)]
struct Pin {
    want: Option<[u8; 32]>,
    seen: Mutex<Option<[u8; 32]>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki = rustls::server::ParsedCertificate::try_from(cert)?.subject_public_key_info();
        let fp = spki_fp(&spki);
        *self.seen.lock().unwrap() = Some(fp);
        if self.want.is_some_and(|w| w != fp) {
            return Err(rustls::Error::General(
                "certificate does not match the pin".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct Resp {
    status: u16,
    cookie: Option<String>,
    body: Vec<u8>,
    spki: Option<[u8; 32]>,
    kx: String,
}

/// `E2E_VIA=https://…`: sync through this reverse proxy, whose certificate is not the server's.
fn via() -> Option<String> {
    std::env::var("E2E_VIA").ok()
}

/// How the connection behaves for the next requests.
#[derive(Clone, Copy)]
enum Line {
    Good,
    /// Breaks off after this many bytes of the body.
    CutAt(usize),
    /// The request arrives, the answer does not.
    LoseAnswer,
    /// The body takes this long.
    Slow(Duration),
}

static LINE: Mutex<Line> = Mutex::new(Line::Good);

/// One HTTPS request on its own connection.
fn http(
    base: &str,
    pin: Option<[u8; 32]>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> R<Resp> {
    let pin = pin.filter(|_| via().as_deref() != Some(base));
    let host = base.strip_prefix("https://").ok_or("https url")?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(Pin {
        want: pin,
        seen: Mutex::new(None),
        provider: provider.clone(),
    });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let target = match host.contains(':') {
        true => host.to_owned(),
        false => format!("{host}:443"),
    };
    let addr = target.to_socket_addrs()?.next().ok_or("no address")?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    tcp.set_read_timeout(Some(Duration::from_secs(120)))?;
    let conn =
        rustls::ClientConnection::new(Arc::new(cfg), ServerName::IpAddress(addr.ip().into()))?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes())?;
    match *LINE.lock().unwrap() {
        Line::Good => s.write_all(body)?,
        Line::CutAt(n) => {
            s.write_all(&body[..n])?;
            s.flush()?;
            std::thread::sleep(Duration::from_millis(200));
            s.sock.shutdown(std::net::Shutdown::Both)?;
            return Err("cut".into());
        }
        Line::LoseAnswer => {
            s.write_all(body)?;
            s.flush()?;
            std::thread::sleep(Duration::from_secs(2));
            return Err("answer lost".into());
        }
        Line::Slow(total) => {
            for part in body.chunks(body.len().div_ceil(100)) {
                s.write_all(part)?;
                s.flush()?;
                std::thread::sleep(total / 100);
            }
        }
    }
    s.flush()?;
    let mut raw = Vec::new();
    match s.read_to_end(&mut raw) {
        Err(e) if e.kind() != std::io::ErrorKind::UnexpectedEof => return Err(e.into()),
        _ => {}
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no response head")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let cookie = head.lines().find_map(|l| {
        l.to_ascii_lowercase()
            .starts_with("set-cookie:")
            .then(|| l[11..].trim().split(';').next().unwrap().to_owned())
    });
    let kx = s
        .conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_default();
    let spki = *verifier.seen.lock().unwrap();
    Ok(Resp {
        status: head.split(' ').nth(1).ok_or("status")?.parse()?,
        cookie,
        body: raw[split + 4..].to_vec(),
        spki,
        kx,
    })
}

fn admin(
    base: &str,
    pin: Option<[u8; 32]>,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: J,
) -> R<Resp> {
    let origin = base.to_owned();
    let mut h = vec![
        ("X-ELS", "1"),
        ("Content-Type", "application/json"),
        ("Origin", origin.as_str()),
    ];
    if let Some(c) = cookie {
        h.push(("Cookie", c));
    }
    http(base, pin, method, path, &h, body.to_string().as_bytes())
}

fn crockford(s: &str) -> Vec<u8> {
    const A: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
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

struct Tunnel {
    base: String,
    pin: [u8; 32],
    sid: Vec<u8>,
    t: Transport,
    next: u64,
    hash: [u8; 32],
}

/// Handshake; `Err(status)` inside `Ok` when the server refuses it.
fn connect(
    base: &str,
    pin: [u8; 32],
    server_id: &[u8; 32],
    sk: &[u8; 32],
    tok: Option<&[u8]>,
) -> R<Result<(Tunnel, bool), u16>> {
    let mut paired = false;
    if let Some(t) = tok {
        let mut s = match open(base, pin, server_id, &handshake::token_key(t.try_into()?))? {
            Ok(s) => s,
            Err(status) => return Ok(Err(status)),
        };
        let key = Value::Bytes(sk.to_vec());
        let r = s
            .req(map([("op", Value::Text("enroll".into())), ("key", key)]))?
            .map_err(|s| format!("enroll: status {s}"))?;
        paired = r.get("ok").and_then(|ok| ok.get("new")) == Some(&Value::Bool(true));
    }
    Ok(open(base, pin, server_id, sk)?.map(|t| (t, paired)))
}

fn open(base: &str, pin: [u8; 32], server_id: &[u8; 32], psk: &[u8; 32]) -> R<Result<Tunnel, u16>> {
    let hello = map([("v", Value::Uint(1))]).encode();
    let hs = Initiator::start(psk, &hello, &random());
    let frame = [&[tunnel::FRAME_HS_REQ], hs.message()].concat();
    let r = http(base, Some(pin), "POST", "/v1/tunnel", &[], &frame)?;
    if r.status != 200 {
        return Ok(Err(r.status));
    }
    let (t, hash, w) = hs.finish(&r.body[1..]).ok_or("not our server")?;
    let w = Value::decode(&w).map_err(|_| "welcome")?;
    if w.get("srv") != Some(&Value::Bytes(server_id.to_vec())) {
        return Err("another server".into());
    }
    let sid = w
        .get("sid")
        .and_then(Value::as_bytes)
        .ok_or("sid")?
        .to_vec();
    Ok(Ok(Tunnel {
        base: base.to_owned(),
        pin,
        sid,
        t,
        next: 0,
        hash,
    }))
}

impl Tunnel {
    fn req(&mut self, v: Value) -> R<Result<Value, u16>> {
        let (recs, count) = tunnel::seal_records(&self.t, self.next, &v.encode());
        let mut f = vec![tunnel::FRAME_REQ];
        f.extend_from_slice(&self.sid);
        f.extend_from_slice(&self.next.to_be_bytes());
        f.extend_from_slice(&recs);
        self.next += count;
        let r = http(&self.base, Some(self.pin), "POST", "/v1/tunnel", &[], &f)?;
        if r.status != 200 {
            return Ok(Err(r.status));
        }
        let n = u64::from_be_bytes(r.body[1..9].try_into()?);
        let recs = tunnel::split_records(&r.body[9..]).ok_or("records")?;
        Ok(Ok(Value::decode(
            &tunnel::open_records(&self.t, n, &recs).ok_or("records")?,
        )
        .map_err(|_| "cbor")?))
    }

    /// Proves the link key, or claims an empty vault with it.
    fn open(&mut self, how: &str, seed: &[u8; 32]) -> R<Value> {
        let mac = handshake::proof(seed, &self.hash).to_vec();
        let key = Value::Bytes(seed.to_vec());
        let fields = vec![("key", key), ("mac", Value::Bytes(mac))];
        self.req(op(how, fields))?
            .map_err(|s| format!("status {s}").into())
    }

    fn ok(&mut self, v: Value) -> R<Value> {
        let r = self.req(v)?.map_err(|s| format!("status {s}"))?;
        r.get("ok")
            .cloned()
            .ok_or_else(|| format!("error response {r:?}").into())
    }
}

fn op(name: &str, fields: Vec<(&str, Value)>) -> Value {
    let mut m = vec![("op".to_owned(), Value::Text(name.into()))];
    m.extend(fields.into_iter().map(|(k, v)| (k.to_owned(), v)));
    Value::Map(m.into_iter().collect())
}

fn check(what: &str, ok: bool) -> R<()> {
    println!("{} {what}", if ok { "ok  " } else { "FAIL" });
    if ok { Ok(()) } else { Err(what.into()) }
}

/// Reads the 8 MiB slot and returns its SHA-256.
fn slot_hash(t: &mut Tunnel) -> R<String> {
    let v = t.ok(op("read", vec![("slot", Value::Uint(5))]))?;
    Ok(hex::encode(spki_fp(
        v.get("data").and_then(Value::as_bytes).ok_or("data")?,
    )))
}

fn slots(t: &mut Tunnel) -> R<()> {
    for (slot, len) in [(1u64, HREG as usize), (5, SLOT as usize)] {
        let v = t.ok(op(
            "stat",
            vec![("from", Value::Uint(slot)), ("n", Value::Uint(1))],
        ))?;
        let Some(Value::Array(a)) = v.get("v") else {
            return Err("stat".into());
        };
        let exp = a[0].clone();
        let seed: [u8; 32] = random();
        let data: Vec<u8> = (0..len)
            .map(|i| seed[i % 32] ^ (i / 32) as u8 ^ (i >> 13) as u8)
            .collect();
        let write = op(
            "write",
            vec![
                ("slot", Value::Uint(slot)),
                ("exp", exp),
                ("entry", Value::Bytes(vec![7; ENTRY_LEN])), // ignored for slot 5
                ("data", Value::Bytes(data.clone())),
            ],
        );
        let at = std::time::Instant::now();
        t.ok(write.clone())?;
        let up = at.elapsed();
        let at = std::time::Instant::now();
        let back = t.ok(op("read", vec![("slot", Value::Uint(slot))]))?;
        let same = back.get("data").and_then(Value::as_bytes) == Some(data.as_slice());
        check(
            &format!(
                "slot {slot}: {len} bytes written ({up:.0?}) and read back ({:.0?})",
                at.elapsed()
            ),
            same,
        )?;
        let again = t.req(write)?.map_err(|s| format!("status {s}"))?;
        check(
            &format!("slot {slot}: old version is Stale"),
            again.get("err") == Some(&Value::Uint(3)),
        )?;
    }
    Ok(())
}

fn arr(v: &J) -> R<[u8; 32]> {
    Ok(hex::decode(v.as_str().ok_or("hex")?)?
        .try_into()
        .map_err(|_| "32 bytes")?)
}

fn main() -> R<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["setup", base, token, file] => {
            let r = http(base, None, "GET", "/", &[], b"")?;
            check(
                &format!("admin page over TLS ({}), HTTP {}", r.kx, r.status),
                r.status == 200,
            )?;
            let seen = r.spki.ok_or("spki")?;
            let r = admin(
                base,
                Some(seen),
                "POST",
                "/admin/v1/setup",
                None,
                json!({"token": token, "password": PASSWORD}),
            )?;
            check(
                &format!("first-run setup, HTTP {}", r.status),
                r.status == 200,
            )?;
            let cookie = r.cookie.ok_or("cookie")?;
            let r = admin(
                base,
                Some(seen),
                "POST",
                "/admin/v1/setup",
                None,
                json!({"token": token, "password": PASSWORD}),
            )?;
            check("setup token works only once", r.status == 409)?;
            let r = admin(
                base,
                Some(seen),
                "POST",
                "/admin/v1/vaults/1/pairing",
                Some(&cookie),
                json!({}),
            )?;
            let p: J = serde_json::from_slice(&r.body)?;
            let raw = crockford(
                p["qr"]
                    .as_str()
                    .ok_or("qr")?
                    .strip_prefix("ZELP1:")
                    .ok_or("prefix")?,
            );
            let qr = Value::decode(&raw[..raw.len() - 4]).map_err(|_| "qr cbor")?;
            let server_id: [u8; 32] = qr
                .get("k")
                .and_then(Value::as_bytes)
                .ok_or("k")?
                .try_into()?;
            let tok = qr.get("t").and_then(Value::as_bytes).ok_or("t")?.to_vec();
            let Some(Value::Array(addrs)) = qr.get("a") else {
                return Err("a".into());
            };
            let addrs: Vec<&str> = addrs.iter().filter_map(Value::as_text).collect();
            println!("     addresses in the QR: {addrs:?}");
            // the sync address is the one on the same host as the admin page
            let host = base.rsplit_once(':').ok_or("admin port")?.0;
            let same = |a: &&&str| **a == host || a.starts_with(&format!("{host}:"));
            let sync = *addrs
                .iter()
                .find(same)
                .ok_or("QR does not name this host")?;
            let through = via();
            let sync = through.as_deref().unwrap_or(sync);
            println!("     syncing with {sync}");
            let r = http(sync, Some(seen), "GET", "/", &[], b"")?;
            check("no admin page on the sync port: 404", r.status == 404)?;
            let r = http(base, Some(seen), "GET", "/v1/hello", &[], b"")?;
            check("no sync on the admin port: 404", r.status == 404)?;
            let Some(Value::Array(pins)) = qr.get("c") else {
                return Err("c".into());
            };
            check(
                "QR pin matches the TLS certificate",
                pins.iter().any(|x| x.as_bytes() == Some(&seen)),
            )?;
            let sk: [u8; 32] = random();
            let refused = connect(sync, seen, &server_id, &sk, None)?;
            check(
                "unknown device without a token: 403",
                matches!(refused, Err(403)),
            )?;
            let (mut t, paired) = connect(sync, seen, &server_id, &sk, Some(&tok))?
                .map_err(|s| format!("status {s}"))?;
            check("paired with the QR token", paired)?;
            let locked = t.req(op("devices", vec![]))?.map_err(|s| format!("status {s}"))?;
            check(
                "nothing before the proof",
                locked.get("err") == Some(&Value::Uint(7)),
            )?;
            let seed: [u8; 32] = random();
            check(
                "empty vault claimed",
                t.open("claim", &seed)?.get("ok").is_some(),
            )?;
            let other = connect(sync, seen, &server_id, &random(), Some(&tok))?;
            check("the token is single use: 403", matches!(other, Err(403)))?;
            t.ok(op(
                "report",
                vec![
                    ("used", Value::Uint(6 * SLOT)),
                    ("model", Value::Text("e2e".into())),
                    ("app", Value::Text("test".into())),
                    ("name", Value::Text("E2E client".into())),
                ],
            ))?;
            slots(&mut t)?;
            let hash = slot_hash(&mut t)?;
            t.ok(op("close", vec![]))?;
            let st = json!({"hash": hash, "base": base, "sync": sync, "pin": hex::encode(seen), "server_id": hex::encode(server_id), "sk": hex::encode(sk), "seed": hex::encode(seed), "cookie": cookie});
            std::fs::write(file, st.to_string())?;
        }
        ["again", file] => {
            let mut st: J = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            let sync = st["sync"].as_str().ok_or("sync")?.to_owned();
            let sync = sync.as_str();
            let c = connect(
                sync,
                arr(&st["pin"])?,
                &arr(&st["server_id"])?,
                &arr(&st["sk"])?,
                None,
            )?;
            let (mut t, paired) = c.map_err(|s| format!("status {s}"))?;
            check(
                "same certificate key, same server key, device still paired",
                !paired,
            )?;
            let wrong = t.open("prove", &random())?;
            check(
                "wrong link key refused",
                wrong.get("err") == Some(&Value::Uint(4)),
            )?;
            check(
                "link key proven",
                t.open("prove", &arr(&st["seed"])?)?.get("ok").is_some(),
            )?;
            let info = t.ok(op("info", vec![]))?;
            check(
                "container still initialised",
                info.get("init") == Some(&Value::Bool(true)),
            )?;
            check(
                "8 MiB slot survived the restart",
                st["hash"] == slot_hash(&mut t)?,
            )?;
            slots(&mut t)?;
            st["hash"] = slot_hash(&mut t)?.into();
            std::fs::write(file, st.to_string())?;
            t.ok(op("close", vec![]))?;
        }
        ["vault", file] => {
            let st: J = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            let base = st["base"].as_str().ok_or("base")?;
            let sync = st["sync"].as_str().ok_or("sync")?;
            let (pin, server_id, sk) = (arr(&st["pin"])?, arr(&st["server_id"])?, arr(&st["sk"])?);
            let call = |cookie: Option<&str>, method: &str, path: &str, body: J| {
                admin(base, Some(pin), method, path, cookie, body)
            };
            let login = call(
                None,
                "POST",
                "/admin/v1/login",
                json!({"password": PASSWORD}),
            )?;
            let cookie = login.cookie.ok_or("login")?;
            let cookie = Some(cookie.as_str());
            let (mut first, _) =
                connect(sync, pin, &server_id, &sk, None)?.map_err(|s| format!("status {s}"))?;
            first.open("prove", &arr(&st["seed"])?)?;
            let r = call(cookie, "POST", "/admin/v1/vaults", json!({"name": "e2e"}))?;
            let id = serde_json::from_slice::<J>(&r.body)?["id"].clone();
            check(&format!("vault {id} created"), r.status == 200)?;
            let r = call(
                cookie,
                "POST",
                &format!("/admin/v1/vaults/{id}/pairing"),
                json!({}),
            )?;
            let p: J = serde_json::from_slice(&r.body)?;
            let raw = crockford(p["qr"].as_str().ok_or("qr")?.trim_start_matches("ZELP1:"));
            let qr = Value::decode(&raw[..raw.len() - 4]).map_err(|_| "qr cbor")?;
            let tok = qr.get("t").and_then(Value::as_bytes).ok_or("t")?.to_vec();
            let sk2: [u8; 32] = random();
            let (mut second, _) = connect(sync, pin, &server_id, &sk2, Some(&tok))?
                .map_err(|s| format!("status {s}"))?;
            let info = second.ok(op("info", vec![]))?;
            check(
                "the new vault is empty",
                info.get("init") == Some(&Value::Bool(false)),
            )?;
            let seed: [u8; 32] = random();
            second.open("claim", &seed)?;
            slots(&mut second)?;
            let invite = second.ok(op("invite", vec![]))?;
            let tok = invite.get("tok").and_then(Value::as_bytes).ok_or("tok")?;
            let (mut third, _) = connect(sync, pin, &server_id, &random(), Some(tok))?
                .map_err(|s| format!("status {s}"))?;
            let entry = third.ok(op("entry", vec![]))?;
            check(
                "invited device gets the entry block",
                entry.get("entry") == Some(&Value::Bytes(vec![7; ENTRY_LEN])),
            )?;
            third.open("prove", &seed)?;
            check(
                "and the data after its proof",
                slot_hash(&mut third)? == slot_hash(&mut second)?,
            )?;
            check(
                "the first vault still has its data",
                st["hash"] == slot_hash(&mut first)?,
            )?;
            let path = format!("/admin/v1/vaults/{id}");
            if std::env::var_os("E2E_KEEP").is_none() {
                let r = call(cookie, "DELETE", &path, json!({"password": PASSWORD}))?;
                check("vault deleted", r.status == 200)?;
                check(
                    "its open session is gone: 404",
                    matches!(second.req(op("info", vec![]))?, Err(404)),
                )?;
                check(
                    "its device is refused: 403",
                    matches!(connect(sync, pin, &server_id, &sk2, None)?, Err(403)),
                )?;
                first.ok(op("info", vec![]))?;
                check("the first vault is still connected", true)?;
            }
        }
        ["bad", file] => {
            let st: J = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            let sync = st["sync"].as_str().ok_or("sync")?;
            let (pin, server_id, sk) = (arr(&st["pin"])?, arr(&st["server_id"])?, arr(&st["sk"])?);
            let mut t = {
                let c = connect(sync, pin, &server_id, &sk, None)?;
                c.map_err(|s| format!("status {s}"))?.0
            };
            t.open("prove", &arr(&st["seed"])?)?;
            let version = |t: &mut Tunnel, slot: u64| -> R<Value> {
                let fields = vec![("from", Value::Uint(slot)), ("n", Value::Uint(1))];
                match t.ok(op("stat", fields))?.get("v") {
                    Some(Value::Array(a)) => Ok(a[0].clone()),
                    _ => Err("stat".into()),
                }
            };
            let write = |slot: u64, exp: &Value, x: u8| {
                let len = if slot < 2 { HREG } else { SLOT } as usize;
                let mut fields = vec![
                    ("slot", Value::Uint(slot)),
                    ("exp", exp.clone()),
                    ("data", Value::Bytes(vec![x; len])),
                ];
                if slot < 2 {
                    fields.push(("entry", Value::Bytes(vec![x; ENTRY_LEN])));
                }
                op("write", fields)
            };
            let content = |t: &mut Tunnel, slot: u64| -> R<Value> {
                t.ok(op("read", vec![("slot", Value::Uint(slot))]))
            };
            for (slot, cuts) in [
                (5u64, [1usize, 100_000, 4_000_000, 8_300_000]),
                (0, [1, 1000, 40_000, 65_000]),
            ] {
                let before = (content(&mut t, slot)?, t.ok(op("entry", vec![]))?);
                let v = version(&mut t, slot)?;
                for cut in cuts {
                    *LINE.lock().unwrap() = Line::CutAt(cut);
                    assert!(t.req(write(slot, &v, 0xee)).is_err());
                    *LINE.lock().unwrap() = Line::Good;
                    let after = (content(&mut t, slot)?, t.ok(op("entry", vec![]))?);
                    check(
                        &format!("slot {slot}: upload cut after {cut} bytes, nothing changed"),
                        before == after && version(&mut t, slot)? == v,
                    )?;
                }
                *LINE.lock().unwrap() = Line::LoseAnswer;
                assert!(t.req(write(slot, &v, 0x11)).is_err());
                *LINE.lock().unwrap() = Line::Good;
                let again = t
                    .req(write(slot, &v, 0x11))?
                    .map_err(|s| format!("status {s}"))?;
                let now = content(&mut t, slot)?;
                check(
                    &format!("slot {slot}: answer lost, the repetition is Stale, written once"),
                    again.get("err") == Some(&Value::Uint(3))
                        && now.get("v") == again.get("v")
                        && now.get("data").and_then(Value::as_bytes).map(|d| d[9]) == Some(0x11),
                )?;
            }
            let v = version(&mut t, 5)?;
            *LINE.lock().unwrap() = Line::Slow(Duration::from_secs(150));
            t.ok(write(5, &v, 0x22))?;
            *LINE.lock().unwrap() = Line::Good;
            check(
                "slot 5: 8 MiB in 150 s arrive in the same session",
                content(&mut t, 5)?
                    .get("data")
                    .and_then(Value::as_bytes)
                    .map(|d| d[9])
                    == Some(0x22),
            )?;
        }
        ["revoke", file] => {
            let st: J = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            let base = st["base"].as_str().ok_or("base")?;
            let sync = st["sync"].as_str().ok_or("sync")?;
            let (pin, server_id, sk) = (arr(&st["pin"])?, arr(&st["server_id"])?, arr(&st["sk"])?);
            let (mut t, _) =
                connect(sync, pin, &server_id, &sk, None)?.map_err(|s| format!("status {s}"))?;
            t.ok(op("info", vec![]))?;
            let login = admin(
                base,
                Some(pin),
                "POST",
                "/admin/v1/login",
                None,
                json!({"password": PASSWORD}),
            )?;
            let cookie = login.cookie.ok_or("login")?;
            let fp = hex::encode(enclave_link_server::codes::device_fp(
                &handshake::device_id(&sk),
            ));
            let r = admin(
                base,
                Some(pin),
                "POST",
                &format!("/admin/v1/devices/{fp}/revoke"),
                Some(&cookie),
                json!({}),
            )?;
            check(&format!("revoke, HTTP {}", r.status), r.status == 200)?;
            check(
                "open session is gone: 404",
                matches!(t.req(op("info", vec![]))?, Err(404)),
            )?;
            check(
                "new handshake is refused: 403",
                matches!(connect(sync, pin, &server_id, &sk, None)?, Err(403)),
            )?;
        }
        _ => return Err(
            "usage: e2e setup <https://host:8443> <token> <file> | again <file> | vault <file> | bad <file> | revoke <file>"
                .into(),
        ),
    }
    println!("done");
    Ok(())
}
