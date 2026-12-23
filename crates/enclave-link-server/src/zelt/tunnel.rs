//! ZELT v1 over `POST /v1/tunnel`: frames and sessions.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::http::StatusCode;

use super::handshake::{self as zelt, Key, TAG, Transport};
use crate::api;
use crate::cbor::{Value, map};
use crate::state::{
    AppState, Enrolling, SESSION_ERRORS_MAX, SESSIONS_PER_DEVICE, SESSIONS_PER_VAULT, Session,
    SessionRef, SessionSlot, UNCONFIRMED_PER_DEVICE, now_ms, random,
};

/// Largest message and its plaintext.
pub const MAX_MSG: usize = 65_535;
pub const MAX_PLAIN: usize = MAX_MSG - TAG;
pub const MAX_RECORDS: usize = 256;
/// Largest request body.
pub const MAX_BODY: usize = 8_454_144;
/// Largest handshake request: frame type, `nd`, `who`, ML-KEM key and a short `hello`.
pub const MAX_HANDSHAKE: usize = 4096;

pub const FRAME_HS_REQ: u8 = 0x01;
pub const FRAME_HS_RESP: u8 = 0x02;
pub const FRAME_REQ: u8 = 0x03;
pub const FRAME_RESP: u8 = 0x04;

/// Splits `plain` into messages with nonces `first, first + 1, …` and returns the records
/// (`u16_be(len) || message` each) and their count.
pub fn seal_records(t: &Transport, first: u64, plain: &[u8]) -> (Vec<u8>, u64) {
    let mut out = Vec::with_capacity(plain.len() + plain.len() / MAX_PLAIN * 18 + 18);
    let chunks: Vec<&[u8]> = if plain.is_empty() {
        vec![&[][..]]
    } else {
        plain.chunks(MAX_PLAIN).collect()
    };
    let mut n = 0u64;
    for chunk in chunks {
        let sealed = t.write(first + n, chunk);
        out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        out.extend_from_slice(&sealed);
        n += 1;
    }
    (out, n)
}

/// Parses records; enforces the size rules: every record but the last is full. Returns the raw messages.
pub fn split_records(mut body: &[u8]) -> Option<Vec<&[u8]>> {
    let mut recs = Vec::new();
    while !body.is_empty() {
        if body.len() < 2 || recs.len() == MAX_RECORDS {
            return None;
        }
        let len = u16::from_be_bytes([body[0], body[1]]) as usize;
        if len < 17 || body.len() < 2 + len {
            return None;
        }
        recs.push(&body[2..2 + len]);
        body = &body[2 + len..];
    }
    if recs.is_empty() || recs[..recs.len() - 1].iter().any(|r| r.len() != MAX_MSG) {
        return None;
    }
    Some(recs)
}

/// Opens records with nonces `first, first + 1, …` and concatenates the plaintext.
pub fn open_records(t: &Transport, first: u64, recs: &[&[u8]]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(recs.len() * MAX_PLAIN);
    for (i, r) in recs.iter().enumerate() {
        out.extend_from_slice(&t.read(first + i as u64, r)?);
    }
    Some(out)
}

/// Before any cryptography: keeps one source from keeping the CPU busy.
fn flood_ok(state: &AppState, ip: IpAddr) -> bool {
    let key = format!("hs:{}", AppState::source_key(ip));
    let mut l = state.limits.lock().unwrap();
    l.hit(&key, 600, Duration::from_secs(60))
}

/// For everyone who is not a paired device. Paired devices are not affected, or strangers could
/// keep them out by using up the limits.
fn stranger_ok(state: &AppState, ip: IpAddr) -> bool {
    let key = AppState::source_key(ip);
    let mut l = state.limits.lock().unwrap();
    if l.exhausted(&format!("refused:{key}"), 10, Duration::from_secs(60))
        || l.exhausted("refused:*", 30, Duration::from_secs(60))
    {
        return false;
    }
    l.hit(&format!("new:{key}"), 60, Duration::from_secs(60))
}

/// Counts a refusal; `429` once the stranger has used up the limits.
fn refused(state: &AppState, ip: IpAddr) -> StatusCode {
    if !stranger_ok(state, ip) {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    let key = AppState::source_key(ip);
    let mut l = state.limits.lock().unwrap();
    l.hit(&format!("refused:{key}"), u32::MAX, Duration::from_secs(60));
    l.hit("refused:*", u32::MAX, Duration::from_secs(60));
    StatusCode::FORBIDDEN
}

/// `hello` carries nothing but the version.
fn hello_ok(psk: &Key, msg1: &[u8]) -> bool {
    let hello = zelt::open_hello(psk, msg1).and_then(|h| Value::decode(&h).ok());
    hello.and_then(|h| h.get("v")?.as_uint()) == Some(1)
}

fn welcome(state: &AppState, sid: &[u8; 8], now: u64) -> Vec<u8> {
    map([
        ("v", Value::Uint(1)),
        ("sid", Value::Bytes(sid.to_vec())),
        ("now", Value::Uint(now)),
        ("srv", Value::Bytes(state.server_id.to_vec())),
    ])
    .encode()
}

/// How long a device has to hand over its key, and how many may be at it.
const ENROLL_TIME: Duration = Duration::from_secs(60);
const ENROLLING_MAX: usize = 256;

/// Handshake under a pairing key. Uses nothing up yet: whoever repeats a recorded `msg1` gets a
/// session that is of no use to them.
fn pairing_handshake(
    state: &Arc<AppState>,
    ip: IpAddr,
    psk: Key,
    msg1: &[u8],
) -> Result<Vec<u8>, StatusCode> {
    if !hello_ok(&psk, msg1) {
        return Err(refused(state, ip));
    }
    if !stranger_ok(state, ip) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let sid: [u8; 8] = random();
    let (msg2, transport, _) =
        zelt::respond(&psk, msg1, &random(), &welcome(state, &sid, now_ms()))
            .ok_or(StatusCode::BAD_REQUEST)?;
    let created = Instant::now();
    let mut enrolling = state.enrolling.lock().unwrap();
    enrolling.retain(|_, e| created - e.created < ENROLL_TIME);
    if enrolling.len() >= ENROLLING_MAX {
        let oldest = enrolling.iter().min_by_key(|(_, e)| e.created);
        let oldest = oldest.map(|(sid, _)| *sid);
        enrolling.remove(&oldest.expect("not empty"));
    }
    let session = Enrolling {
        psk,
        transport,
        created,
    };
    enrolling.insert(sid, session);
    Ok([&[FRAME_HS_RESP], &msg2[..]].concat())
}

/// The one request of a session under a pairing key: `enroll` with the key the device
/// shares with the server from now on. Uses the pairing up.
fn enroll(state: &AppState, e: &Enrolling, plain: &[u8]) -> Result<Vec<u8>, StatusCode> {
    let key = || -> Option<Key> {
        let req = Value::decode(plain).ok()?;
        if req.get("op")? != &Value::Text("enroll".into()) {
            return None;
        }
        req.get("key")?.as_bytes()?.try_into().ok()
    };
    let key = key().ok_or(StatusCode::BAD_REQUEST)?;
    let id = zelt::device_id(&key);
    let known = state.devices.lock().unwrap().contains_key(&id);
    let new = if known {
        Some(false)
    } else if let Some(vault) = state.use_pairing(&e.psk) {
        let added = state.add_device(&id, &key, vault);
        let added = added.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        added.then_some(true)
    } else {
        None
    };
    let result = match new {
        Some(new) => ("ok", map([("new", Value::Bool(new))])),
        None => ("err", Value::Uint(4)),
    };
    let answer = map([("now", Value::Uint(now_ms())), result]).encode();
    let (records, _) = seal_records(&e.transport, 0, &answer);
    Ok([&[FRAME_RESP], &0u64.to_be_bytes()[..], &records].concat())
}

/// The oldest session that `which` picks, if it already has `max` of them.
fn oldest_of(
    state: &AppState,
    which: impl Fn(&SessionSlot) -> bool,
    max: usize,
) -> Option<[u8; 8]> {
    let sessions = state.sessions.lock().unwrap();
    let mine: Vec<_> = sessions.iter().filter(|(_, s)| which(s)).collect();
    (mine.len() >= max)
        .then(|| mine.iter().min_by_key(|(_, s)| s.created).map(|(k, _)| **k))
        .flatten()
}

/// The first request of a session has authenticated: from now on it counts. A fifth
/// confirmed session of a device ends its oldest one; a vault with all places taken refuses it.
/// Check and change under one lock, so that sessions confirmed together do not pass the limits.
fn confirm(state: &AppState, sid: &[u8; 8], slot: &SessionSlot) -> Result<(), StatusCode> {
    let oldest = {
        let sessions = state.sessions.lock().unwrap();
        let confirmed = |s: &&SessionRef| s.confirmed.load(Ordering::Acquire);
        if sessions
            .values()
            .filter(confirmed)
            .filter(|s| s.vault == slot.vault)
            .count()
            >= SESSIONS_PER_VAULT
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let mine: Vec<_> = sessions
            .iter()
            .filter(|(k, s)| *k != sid && s.device_id == slot.device_id && confirmed(s))
            .collect();
        slot.confirmed.store(true, Ordering::Release);
        (mine.len() >= SESSIONS_PER_DEVICE)
            .then(|| mine.iter().min_by_key(|(_, s)| s.created).map(|(k, _)| **k))
            .flatten()
    };
    if let Some(old) = oldest {
        state.end_session(&old);
    }
    Ok(())
}

/// Handles a `0x01` frame.
pub fn handshake(state: &Arc<AppState>, ip: IpAddr, msg1: &[u8]) -> Result<Vec<u8>, StatusCode> {
    if !flood_ok(state, ip) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    // The device does not say who it is: the key that fits its message tells.
    let Some((device_id, device)) = state.device_with(|key| zelt::is_from(key, msg1)) else {
        return match state.pairing_with(|key| zelt::is_from(key, msg1)) {
            Some(psk) => pairing_handshake(state, ip, psk, msg1),
            None => Err(refused(state, ip)),
        };
    };
    if !hello_ok(&device.key, msg1) {
        return Err(refused(state, ip));
    }
    let vault_id = device.vault;
    let vault = state.vault(vault_id).ok_or(StatusCode::FORBIDDEN)?;

    // Nothing proves yet that the sender has the session keys: a replayed `msg1` gets this far
    // as well. The session takes no place of a confirmed one until its first request
    // authenticates (`confirm`); of these, a device has at most a few.
    let oldest = oldest_of(
        state,
        |s| s.device_id == device_id && !s.confirmed.load(Ordering::Acquire),
        UNCONFIRMED_PER_DEVICE,
    );
    if let Some(sid) = oldest {
        state.end_session(&sid);
    }

    let sid: [u8; 8] = random();
    let now = now_ms();
    let welcome = welcome(state, &sid, now);
    let (msg2, transport, hash) =
        zelt::respond(&device.key, msg1, &random(), &welcome).ok_or(StatusCode::BAD_REQUEST)?;
    let out = [&[FRAME_HS_RESP], &msg2[..]].concat();
    let t = Instant::now();
    let session = Session {
        device_id,
        vault,
        hash,
        proven: None,
        transport,
        last_recv: None,
        next_send: 0,
        created: t,
        last_active: t,
        started_ms: now,
        up: 0,
        down: 0,
        errors: 0,
    };
    state.sessions.lock().unwrap().insert(
        sid,
        Arc::new(SessionSlot {
            device_id,
            vault: vault_id,
            created: t,
            confirmed: AtomicBool::new(false),
            inner: tokio::sync::Mutex::new(session),
        }),
    );
    // revoked or vault deleted while the handshake ran: the cleanup may have missed this session
    let now = state.devices.lock().unwrap().get(&device_id).copied();
    if now.map(|d| d.vault) != Some(vault_id) {
        state.end_session(&sid);
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(out)
}

/// Handles a `0x03` frame.
pub async fn transport(state: &Arc<AppState>, body: &[u8]) -> Result<Vec<u8>, StatusCode> {
    if body.len() < 1 + 8 + 8 + 2 + 17 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let sid: [u8; 8] = body[1..9].try_into().unwrap();
    let first = u64::from_be_bytes(body[9..17].try_into().unwrap());
    let recs = split_records(&body[17..]).ok_or(StatusCode::BAD_REQUEST)?;
    {
        let mut enrolling = state.enrolling.lock().unwrap();
        if let Some(e) = enrolling.get(&sid) {
            if e.created.elapsed() >= ENROLL_TIME {
                enrolling.remove(&sid);
                return Err(StatusCode::NOT_FOUND);
            }
            // Taken out only once its request authenticates: a forged frame with its id is
            // refused and the device can still hand over its key.
            first
                .checked_add(recs.len() as u64)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let plain = open_records(&e.transport, first, &recs).ok_or(StatusCode::BAD_REQUEST)?;
            let e = enrolling.remove(&sid).expect("just found");
            drop(enrolling);
            return enroll(state, &e, &plain);
        }
    }
    let slot = state
        .sessions
        .lock()
        .unwrap()
        .get(&sid)
        .cloned()
        .ok_or(StatusCode::NOT_FOUND)?;
    let mut s = slot.inner.lock().await;
    if !state.sessions.lock().unwrap().contains_key(&sid) {
        return Err(StatusCode::NOT_FOUND); // ended while we waited (revoke, close)
    }
    if s.expired(Instant::now()) {
        drop(s);
        state.end_session(&sid);
        return Err(StatusCode::NOT_FOUND);
    }
    if s.last_recv.is_some_and(|last| first <= last) {
        return Err(StatusCode::CONFLICT);
    }
    let last = first
        .checked_add(recs.len() as u64 - 1)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let plain = match open_records(&s.transport, first, &recs) {
        Some(p) => p,
        // Anyone who sees the session id can send garbage under it: refused, the session goes on.
        None => {
            s.errors += 1;
            if s.errors >= SESSION_ERRORS_MAX {
                drop(s);
                state.end_session(&sid);
            }
            return Err(StatusCode::BAD_REQUEST);
        }
    };
    if !slot.confirmed.load(Ordering::Acquire) {
        confirm(state, &sid, &slot)?;
    }
    s.last_recv = Some(last);
    s.last_active = Instant::now();

    let outcome = api::handle(state, &mut s, &plain).await;
    let resp = outcome.response.encode();
    let next = s.next_send;
    let (records, count) = seal_records(&s.transport, next, &resp);
    s.next_send = next + count;
    s.last_active = Instant::now();
    let mut out = Vec::with_capacity(9 + records.len());
    out.push(FRAME_RESP);
    out.extend_from_slice(&next.to_be_bytes());
    out.extend_from_slice(&records);
    if outcome.close {
        drop(s);
        state.end_session(&sid);
    }
    Ok(out)
}
