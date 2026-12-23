//! Admin API: setup, login with optional TOTP, status, pairing,
//! revoke, vaults, addresses, settings, password, TOTP.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value as Json_, json};

use crate::codes::{SLOT, compare_string, device_fp, device_short, reserved_slots, server_fp};
use crate::config::{AdminFrom, save_settings, valid_base_url};
use crate::net::Cidr;
use crate::state::{AppState, client_ip, now_ms, random};
use crate::totp;
use crate::vault::{MAX_VAULTS, clean_name};

/// Which listener a request came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listener {
    /// Port 443: sync of the devices.
    Sync,
    /// Port 8443: admin page.
    Admin,
}

/// The login is limited to 5 wrong attempts in 15 minutes, and no content is behind it.
pub const MIN_PASSWORD: usize = 8;
const COOKIE: &str = "els_session";
const ADMIN_SESSION: Duration = Duration::from_secs(12 * 3600);
const FORWARD_HEADERS: [&str; 5] = [
    "forwarded",
    "x-forwarded-for",
    "x-real-ip",
    "cf-connecting-ip",
    "cf-ray",
];

/// Private, loopback or link-local source address.
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local(IpAddr::V4(v4));
            }
            let s = v6.segments()[0];
            v6.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

/// Who may open the admin page with `admin_from = lan`.
pub struct LanRule {
    /// Empty: every private network.
    pub nets: Vec<Cidr>,
    pub proxies: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
}

impl LanRule {
    fn of(state: &AppState) -> LanRule {
        let nets = state.settings.lock().unwrap().admin_nets.clone();
        LanRule {
            nets: nets.iter().filter_map(|n| Cidr::parse(n)).collect(),
            proxies: state.proxies(),
            gateways: state.gateways(),
        }
    }

    /// - A request from a default gateway is never local: Docker's userland proxy (by default every
    ///   IPv6 connection to a published port) and routers that rewrite the source of forwarded
    ///   ports make a client on the internet look like the gateway.
    /// - Through a known reverse proxy the client in `X-Forwarded-For` counts, so a proxy in the
    ///   LAN does not let the internet in. Without the header there is no known client: refused.
    /// - Forwarding headers from anyone else mean an unknown proxy: refused.
    pub fn allows(&self, peer: IpAddr, headers: &HeaderMap) -> bool {
        let peer = peer.to_canonical();
        let client = client_ip(peer, headers, &self.proxies);
        let known = if self.proxies.contains(&peer) {
            !self.proxies.contains(&client)
        } else {
            !FORWARD_HEADERS.iter().any(|h| headers.contains_key(*h))
        };
        let inside = client.is_loopback()
            || match self.nets.as_slice() {
                [] => is_local(client),
                nets => nets.iter().any(|n| n.contains(client)),
            };
        known && inside && !self.gateways.contains(&peer) && !self.gateways.contains(&client)
    }
}

/// Middleware for every `/admin/*` route: address rule (404), `X-ELS` on non-GET (400).
pub async fn gate(
    State(state): State<Arc<AppState>>,
    Extension(listener): Extension<Listener>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let any = state.admin_from() == AdminFrom::Any;
    if listener != Listener::Admin || !(any || from_lan(&state, listener, peer.ip(), req.headers()))
    {
        // Once per start, without an address: otherwise the 404 is hard to explain.
        static HINT: std::sync::Once = std::sync::Once::new();
        if listener == Listener::Admin && state.gateways().contains(&peer.ip().to_canonical()) {
            HINT.call_once(|| {
                eprintln!(
                    "admin page refused: the connection comes from the network gateway, so the real \
                     client is unknown (Docker does this for localhost and IPv6). Open the page with \
                     the IPv4 LAN address of this host; see the README."
                )
            });
        }
        return StatusCode::NOT_FOUND.into_response();
    }
    if req.method() != Method::GET && !same_origin(req.headers()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Err(e) = state.follow_password() {
        eprintln!("error: devices.db: {}", e.kind());
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    // Read the whole body even if the handler does not need it: otherwise the connection is cut
    // and the browser's next request on it fails.
    let (parts, body) = req.into_parts();
    let Ok(body) = axum::body::to_bytes(body, 64 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let req = Request::from_parts(parts, axum::body::Body::from(body));
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; \
             frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    resp
}

/// CSRF protection for state-changing requests: the custom header `X-ELS: 1` (a cross-site
/// form or fetch cannot set it without CORS, which is never allowed), and if the browser sends
/// `Origin` or `Sec-Fetch-Site`, they must say same origin.
pub fn same_origin(h: &HeaderMap) -> bool {
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok());
    if get("x-els") != Some("1") {
        return false;
    }
    if let Some(site) = get("sec-fetch-site")
        && site != "same-origin"
        && site != "none"
    {
        return false;
    }
    match (get("origin"), get("host")) {
        (Some(origin), Some(host)) => origin
            .split_once("://")
            .is_some_and(|(_, rest)| rest == host),
        (Some(_), None) => false,
        _ => true,
    }
}

fn argon() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(65_536, 3, 4, None).expect("argon2 params"),
    )
}

async fn hash_password(pw: String) -> Result<String, StatusCode> {
    tokio::task::spawn_blocking(move || hash(&pw))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn hash(pw: &str) -> std::io::Result<String> {
    argon()
        .hash_password(pw.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// `enclave-link-server set-password`: sets the admin password without the old one. Whoever can
/// run it has the data directory anyway. A running server follows at its next admin request.
/// Returns whether TOTP is still on.
pub fn set_password(data_dir: &std::path::Path, pw: &str, totp_off: bool) -> std::io::Result<bool> {
    let db = data_dir.join("devices.db");
    if !db.exists() {
        return Err(std::io::Error::other(format!(
            "no server data in {}; run it as root (sudo) or set ELS_DATA_DIR",
            data_dir.display()
        )));
    }
    if pw.chars().count() < MIN_PASSWORD {
        return Err(std::io::Error::other(format!(
            "at least {MIN_PASSWORD} characters"
        )));
    }
    let store = crate::store::Store::open(&db)?;
    store.set_admin_password(&hash(pw)?)?;
    if totp_off {
        store.set_totp(None)?;
    }
    Ok(store.admin()?.is_some_and(|(_, totp)| totp.is_some()))
}

async fn verify_password(state: &AppState, pw: String) -> Result<bool, StatusCode> {
    // Two at a time, the rest wait for nothing: each check takes 64 MiB.
    let _permit = state
        .hashing
        .try_acquire()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let Some((phc, _totp)) = state
        .store
        .admin()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    else {
        return Ok(false);
    };
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&phc)
            .map(|h| argon().verify_password(pw.as_bytes(), &h).is_ok())
            .unwrap_or(false)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

/// A QR code as SVG markup (pairing, TOTP).
pub fn qr_svg(text: &str) -> String {
    qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::M)
        .map(|c| {
            c.render::<qrcode::render::svg::Color>()
                .min_dimensions(240, 240)
                .quiet_zone(true)
                .build()
        })
        .unwrap_or_default()
}

fn totp_secret(state: &AppState) -> Result<Option<Vec<u8>>, StatusCode> {
    Ok(state
        .store
        .admin()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .and_then(|(_, t)| t))
}

/// Checks a TOTP code once per time step.
fn totp_ok(state: &AppState, secret: &[u8], code: Option<&str>) -> bool {
    let Some(step) = code.and_then(|c| totp::verify(secret, c, now_ms() / 1000)) else {
        return false;
    };
    let mut last = state.totp_last_step.lock().unwrap();
    if step <= *last {
        return false;
    }
    *last = step;
    true
}

fn session_cookie(state: &AppState) -> HeaderValue {
    let id = hex::encode(random::<32>());
    state
        .admin_sessions
        .lock()
        .unwrap()
        .insert(id.clone(), Instant::now() + ADMIN_SESSION);
    HeaderValue::from_str(&format!(
        "{COOKIE}={id}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
        ADMIN_SESSION.as_secs()
    ))
    .expect("cookie")
}

fn cookie_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            let (k, v) = c.trim().split_once('=')?;
            (k == COOKIE).then(|| v.to_owned())
        })
}

fn logged_in(state: &AppState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let id = cookie_id(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let sessions = state.admin_sessions.lock().unwrap();
    match sessions.get(&id) {
        Some(exp) if *exp > Instant::now() => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

fn normalize_token(t: &str) -> String {
    t.chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// `GET /admin/v1/state`: what the page has to show first (no login needed).
pub async fn page_state(
    State(state): State<Arc<AppState>>,
    Extension(listener): Extension<Listener>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Json_>, StatusCode> {
    let setup = state.setup_token.lock().unwrap().is_some();
    let local = from_lan(&state, listener, peer.ip(), &headers);
    Ok(Json(json!({
        "setup": setup,
        "setup_token": setup && !local,
        "logged_in": logged_in(&state, &headers).is_ok(),
        "totp": totp_secret(&state)?.is_some(),
        "admin_from": admin_from_str(state.admin_from()),
        "container": state.cfg.in_container,
        "version": env!("CARGO_PKG_VERSION"),
    })))
}

/// Whether a request counts as local by the LAN rule, whatever `admin_from` says.
fn from_lan(state: &AppState, listener: Listener, peer: IpAddr, headers: &HeaderMap) -> bool {
    listener == Listener::Admin && LanRule::of(state).allows(peer, headers)
}

fn admin_from_str(a: AdminFrom) -> &'static str {
    match a {
        AdminFrom::Lan => "lan",
        AdminFrom::Any => "any",
    }
}

#[derive(Deserialize)]
pub struct SetupBody {
    #[serde(default)]
    token: String,
    password: String,
    #[serde(default)]
    public: Vec<String>,
}

/// First run. From the local network no token is needed: the server is empty until then. From
/// anywhere else (`admin_from = any`) the token from the log proves who started the server.
pub async fn setup(
    State(state): State<Arc<AppState>>,
    Extension(listener): Extension<Listener>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<SetupBody>,
) -> Result<Response, StatusCode> {
    if state
        .store
        .admin()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .is_some()
    {
        return Err(StatusCode::CONFLICT);
    }
    let expected = state
        .setup_token
        .lock()
        .unwrap()
        .clone()
        .ok_or(StatusCode::CONFLICT)?;
    if !from_lan(&state, listener, peer.ip(), &headers) && normalize_token(&b.token) != expected {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if b.password.chars().count() < MIN_PASSWORD
        || b.public.iter().any(|u| !valid_base_url(u))
        || b.public.len() > 8
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let phc = hash_password(b.password).await?;
    // Two browsers at once: only the first one gets through.
    let token = state.setup_token.lock().unwrap().take();
    let token = token.ok_or(StatusCode::CONFLICT)?;
    if state.store_password(&phc).is_err() {
        *state.setup_token.lock().unwrap() = Some(token);
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    {
        // left empty: keep what config.toml already says
        let mut s = state.settings.lock().unwrap();
        if !b.public.is_empty() {
            s.public = b.public;
        }
        save_settings(&state.cfg.settings_path(), &s)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    Ok((
        [(header::SET_COOKIE, session_cookie(&state))],
        Json(json!({"totp_offer": true})),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct LoginBody {
    password: String,
    #[serde(default)]
    totp: Option<String>,
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<LoginBody>,
) -> Result<Response, StatusCode> {
    let key = format!("login:{}", state.source_ip(peer.ip(), &headers));
    let window = Duration::from_secs(15 * 60);
    // Counted before the check, so requests sent together do not pass the limit together.
    {
        let mut l = state.limits.lock().unwrap();
        if l.exhausted(&key, 5, window) || l.exhausted("login:*", 20, window) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        l.hit(&key, u32::MAX, window);
        l.hit("login:*", u32::MAX, window);
    }
    let mut good = verify_password(&state, b.password).await?;
    if good && let Some(secret) = totp_secret(&state)? {
        good = totp_ok(&state, &secret, b.totp.as_deref());
    }
    if !good {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut l = state.limits.lock().unwrap();
    l.clear(&key);
    l.undo("login:*");
    drop(l);
    Ok((
        [(header::SET_COOKIE, session_cookie(&state))],
        Json(json!({})),
    )
        .into_response())
}

pub async fn logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(id) = cookie_id(&headers) {
        state.admin_sessions.lock().unwrap().remove(&id);
    }
    let clear = HeaderValue::from_static(
        "els_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0",
    );
    ([(header::SET_COOKIE, clear)], Json(json!({}))).into_response()
}

pub async fn status(
    State(state): State<Arc<AppState>>,
    Extension(listener): Extension<Listener>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    if state.settings.lock().unwrap().lan_hosts.is_empty() {
        learn_lan_address(&state, listener, peer.ip(), &headers);
    }
    let st = state.status.lock().unwrap().clone();
    let connected: std::collections::HashSet<[u8; 32]> = state
        .sessions
        .lock()
        .unwrap()
        .values()
        .filter(|s| s.confirmed.load(std::sync::atomic::Ordering::Acquire))
        .map(|s| s.device_id)
        .collect();
    let all = state
        .store
        .devices()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let vaults: Vec<Json_> = state
        .all_vaults()
        .iter()
        .map(|v| {
            let mine = || all.iter().filter(|(_, id)| *id == v.id).map(|(pk, _)| pk);
            let used = mine()
                .filter_map(|pk| st.get(pk).filter(|s| s.used.is_some()))
                .max_by_key(|s| s.last_sync_ms)
                .and_then(|s| s.used);
            let devices: Vec<Json_> = mine()
                .map(|pk| {
                    let s = st.get(pk).cloned().unwrap_or_default();
                    json!({"fp": device_short(pk), "fp_hex": hex::encode(device_fp(pk)), "name": s.name,
                           "model": s.model, "app": s.app, "paired_ms": s.paired_ms,
                           "last_sync_ms": s.last_sync_ms, "connected": connected.contains(pk)})
                })
                .collect();
            let heap = v.heap();
            json!({"id": v.id, "name": *v.name.lock().unwrap(), "file": format!("heap-{}.zeh", v.id),
                   "container_bytes": heap.slots() * SLOT, "slots": heap.slots(), "target_slots": heap.target(),
                   "reserved_bytes": v.reservation_bytes.load(Ordering::Acquire), "used_bytes": used,
                   "full": heap.is_full(), "blocked_slots": heap.blocked_stage(),
                   "devices": devices})
        })
        .collect();
    let syncs: Vec<Json_> = state
        .syncs
        .lock()
        .unwrap()
        .iter()
        .map(|e| json!({"at_ms": e.at_ms, "vault": e.vault, "fp": device_short(&e.device_id), "up_bytes": e.up, "down_bytes": e.down,
                         "duration_ms": e.duration_ms, "errors": e.errors}))
        .collect();
    let disk_free = fs4::available_space(&state.cfg.data_dir).ok();
    let settings = state.settings.lock().unwrap().clone();
    Ok(Json(json!({
        "vaults": vaults,
        "disk_free_bytes": disk_free,
        "connections": state.sessions.lock().unwrap().values()
            .filter(|s| s.confirmed.load(std::sync::atomic::Ordering::Acquire)).count(),
        "syncs": syncs,
        "syncs_max": crate::state::SYNCS_MAX,
        "server": {"version": env!("CARGO_PKG_VERSION"), "started_ms": state.started_ms,
                   "update": state.update.lock().unwrap().clone(), "update_check": settings.update_check,
                   "update_checked": state.update_checked.load(Ordering::Acquire),
                   "public": state.public_addresses(), "public_from_env": state.cfg.env_public.is_some(),
                   "addresses": state.addresses(), "server_fp": compare_string(&server_fp(&state.server_id)),
                   "admin_from": admin_from_str(state.admin_from()), "admin_from_env": state.cfg.env_admin_from.is_some(),
                   "trusted_proxies": settings.trusted_proxies, "admin_nets": settings.admin_nets,
                   "client_ip": state.source_ip(peer.ip(), &headers).to_string(),
                   "sync_port": state.cfg.sync_port, "admin_port": state.cfg.admin_port,
                   "container": state.cfg.in_container, "acme": state.spki_fp.is_none(),
                   "totp": totp_secret(&state)?.is_some()},
    })))
}

/// In a container: remembers the name or address this page was opened with, newest first.
/// Only from a direct request that counts as local.
fn learn_lan_address(state: &AppState, listener: Listener, peer: IpAddr, headers: &HeaderMap) {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return;
    };
    let name = match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    };
    let loopback = name == "localhost" || name.starts_with("127.") || name == "[::1]";
    if !state.learns_lan()
        || loopback
        || name.is_empty()
        || name.len() > 253
        || !valid_base_url(&format!("https://{name}"))
        || state.proxies().contains(&peer.to_canonical())
        || !from_lan(state, listener, peer, headers)
    {
        return;
    }
    let mut s = state.settings.lock().unwrap();
    if s.lan_hosts.first().is_some_and(|h| h == name) {
        return;
    }
    s.lan_hosts.retain(|h| h != name);
    s.lan_hosts.insert(0, name.to_owned());
    s.lan_hosts.truncate(3);
    if let Err(e) = save_settings(&state.cfg.settings_path(), &s) {
        eprintln!("error: cannot store config.toml: {}", e.kind());
    }
}

/// `409` if the server knows no address to put into the QR code.
pub async fn pairing_create(
    State(state): State<Arc<AppState>>,
    Extension(listener): Extension<Listener>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<u32>,
    headers: HeaderMap,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    state.vault(id).ok_or(StatusCode::BAD_REQUEST)?;
    learn_lan_address(&state, listener, peer.ip(), &headers);
    if state.addresses().is_empty() {
        return Err(StatusCode::CONFLICT);
    }
    let (qr, code, expires_ms) = state.new_pairing(id);
    Ok(Json(
        json!({"vault": id, "qr": qr, "qr_svg": qr_svg(&qr), "code": code, "expires_ms": expires_ms}),
    ))
}

pub async fn pairing_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    *state.pairing.lock().unwrap() = None;
    Ok(Json(json!({})))
}

pub async fn revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(fp_hex): Path<String>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    let (pk, vault) = state
        .store
        .devices()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .into_iter()
        .find(|(pk, _)| hex::encode(device_fp(pk)) == fp_hex.to_ascii_lowercase())
        .ok_or(StatusCode::BAD_REQUEST)?;
    state
        .remove_device(&pk, vault)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
pub struct ReservationBody {
    bytes: u64,
}

pub async fn reservation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(b): Json<ReservationBody>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    let v = state.vault(id).ok_or(StatusCode::BAD_REQUEST)?;
    if b.bytes > 1 << 50 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let r = reserved_slots(b.bytes);
    if r > v.heap().target() {
        let heap = v.heap();
        tokio::task::spawn_blocking(move || heap.grow(r, r))
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .map_err(|_| StatusCode::CONFLICT)?;
    }
    state
        .store
        .set_reservation(id, b.bytes)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    v.reservation_bytes.store(b.bytes, Ordering::Release);
    Ok(Json(json!({"target_slots": v.heap().target()})))
}

#[derive(Deserialize)]
pub struct VaultBody {
    #[serde(default)]
    name: String,
}

/// Runs work on the vaults to its end, even if the browser goes away meanwhile.
async fn vault_work<T: Send + 'static>(
    state: &Arc<AppState>,
    work: impl FnOnce(&AppState) -> Result<T, StatusCode> + Send + 'static,
) -> Result<T, StatusCode> {
    let state = Arc::clone(state);
    let task = tokio::spawn(async move {
        let _one = state.vault_work.lock().await;
        let inner = Arc::clone(&state);
        tokio::task::spawn_blocking(move || work(&inner)).await
    });
    let failed = |_| StatusCode::INTERNAL_SERVER_ERROR;
    task.await.map_err(failed)?.map_err(failed)?
}

fn io_status(e: std::io::Error) -> StatusCode {
    eprintln!("error: vault: {}", e.kind());
    match e.kind() {
        std::io::ErrorKind::StorageFull => StatusCode::INSUFFICIENT_STORAGE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// `POST /admin/v1/vaults`: `409` at the limit, `507` without room for another container.
pub async fn vault_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(b): Json<VaultBody>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    let name = clean_name(&b.name).ok_or(StatusCode::BAD_REQUEST)?;
    let id = vault_work(&state, move |state| {
        if state.vaults.read().unwrap().len() >= MAX_VAULTS {
            return Err(StatusCode::CONFLICT);
        }
        let need = state.cfg.initial_slots * SLOT + (1 << 30);
        if fs4::available_space(&state.cfg.data_dir).map_err(io_status)? < need {
            return Err(StatusCode::INSUFFICIENT_STORAGE);
        }
        state.create_vault(name).map_err(io_status)
    })
    .await?;
    Ok(Json(json!({"id": id})))
}

/// `PUT /admin/v1/vaults/{id}`: the name, for the admin page only.
pub async fn vault_rename(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(b): Json<VaultBody>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    let v = state.vault(id).ok_or(StatusCode::BAD_REQUEST)?;
    let name = clean_name(&b.name).ok_or(StatusCode::BAD_REQUEST)?;
    state
        .store
        .set_vault_name(id, name.as_deref())
        .map_err(io_status)?;
    *v.name.lock().unwrap() = name;
    Ok(Json(json!({})))
}

/// `DELETE /admin/v1/vaults/{id}`: container, devices, name. `409` for the last vault.
pub async fn vault_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(b): Json<ResetBody>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    if !verify_password(&state, b.password).await? {
        return Err(StatusCode::UNAUTHORIZED);
    }
    vault_work(&state, move |state| {
        state.vault(id).ok_or(StatusCode::BAD_REQUEST)?;
        if state.vaults.read().unwrap().len() < 2 {
            return Err(StatusCode::CONFLICT);
        }
        state.delete_vault(id).map_err(io_status)
    })
    .await?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
pub struct AddressesBody {
    public: Vec<String>,
}

pub async fn addresses(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(b): Json<AddressesBody>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    if b.public.len() > 8 || b.public.iter().any(|u| !valid_base_url(u)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut s = state.settings.lock().unwrap();
    s.public = b.public;
    save_settings(&state.cfg.settings_path(), &s).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
pub struct SettingsBody {
    admin_from: Option<AdminFrom>,
    update_check: Option<bool>,
    trusted_proxies: Option<Vec<String>>,
    admin_nets: Option<Vec<String>>,
    password: Option<String>,
}

/// `409` if the change would lock the sender out.
pub async fn settings(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<SettingsBody>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    let proxies = b.trusted_proxies.map(|list| {
        let ips = list.iter().map(|p| p.trim().parse::<IpAddr>());
        ips.map(|ip| ip.map(|ip| ip.to_canonical().to_string()))
            .collect::<Result<Vec<_>, _>>()
    });
    let proxies = proxies.transpose().map_err(|_| StatusCode::BAD_REQUEST)?;
    let nets = b
        .admin_nets
        .map(|n| n.iter().map(|x| x.trim().to_owned()).collect::<Vec<_>>());
    if proxies.as_ref().is_some_and(|p| p.len() > 8)
        || nets
            .as_ref()
            .is_some_and(|n| n.len() > 16 || n.iter().any(|x| Cidr::parse(x).is_none()))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if b.admin_from == Some(AdminFrom::Any) {
        let pw = b.password.ok_or(StatusCode::BAD_REQUEST)?;
        if !verify_password(&state, pw).await? {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    let gateways = state.gateways();
    let mut current = state.settings.lock().unwrap();
    let mut s = current.clone();
    if let Some(a) = b.admin_from {
        s.admin_from = a;
    }
    if let Some(u) = b.update_check {
        s.update_check = u;
    }
    if let Some(n) = nets {
        s.admin_nets = n;
    }
    if let Some(p) = proxies {
        s.trusted_proxies = p;
    }
    let rule = LanRule {
        nets: s.admin_nets.iter().filter_map(|n| Cidr::parse(n)).collect(),
        proxies: s
            .trusted_proxies
            .iter()
            .filter_map(|p| p.parse().ok())
            .collect(),
        gateways,
    };
    let from = state.cfg.env_admin_from.unwrap_or(s.admin_from);
    if from == AdminFrom::Lan && !rule.allows(peer.ip(), &headers) {
        return Err(StatusCode::CONFLICT);
    }
    save_settings(&state.cfg.settings_path(), &s).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    *current = s;
    drop(current);
    let totp_on = totp_secret(&state)?.is_some();
    Ok(Json(
        json!({"totp": totp_on, "env_override": state.cfg.env_admin_from.is_some()}),
    ))
}

#[derive(Deserialize)]
pub struct PasswordBody {
    old: String,
    new: String,
}

/// `PUT /admin/v1/password`: ends every admin session, including this one.
pub async fn password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(b): Json<PasswordBody>,
) -> Result<Response, StatusCode> {
    logged_in(&state, &headers)?;
    if b.new.chars().count() < MIN_PASSWORD {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !verify_password(&state, b.old).await? {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let phc = hash_password(b.new).await?;
    state
        .store_password(&phc)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    state.admin_sessions.lock().unwrap().clear();
    Ok(logout(State(state), headers).await)
}

/// `POST /admin/v1/totp`: a new secret to scan, pending until confirmed.
pub async fn totp_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    let secret = random::<20>().to_vec();
    let uri = totp::uri(&secret);
    let out = json!({"uri": uri, "secret": totp::base32(&secret), "qr_svg": qr_svg(&uri)});
    *state.totp_pending.lock().unwrap() = Some(secret);
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct TotpBody {
    code: String,
    #[serde(default)]
    password: Option<String>,
}

/// `PUT /admin/v1/totp`: confirms the pending secret with a code.
pub async fn totp_confirm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(b): Json<TotpBody>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    let secret = state
        .totp_pending
        .lock()
        .unwrap()
        .clone()
        .ok_or(StatusCode::CONFLICT)?;
    if !totp_ok(&state, &secret, Some(&b.code)) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state
        .store
        .set_totp(Some(&secret))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    *state.totp_pending.lock().unwrap() = None;
    Ok(Json(json!({"totp": true})))
}

/// `DELETE /admin/v1/totp`: password and a current code.
pub async fn totp_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(b): Json<TotpBody>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    let secret = totp_secret(&state)?.ok_or(StatusCode::CONFLICT)?;
    if !verify_password(&state, b.password.unwrap_or_default()).await?
        || !totp_ok(&state, &secret, Some(&b.code))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state
        .store
        .set_totp(None)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({"totp": false})))
}

#[derive(Deserialize)]
pub struct ResetBody {
    password: String,
}

/// `POST /admin/v1/vaults/{id}/recreate`: a new random container without an entry block. The
/// devices of this vault stay paired; other vaults notice nothing.
pub async fn vault_recreate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(b): Json<ResetBody>,
) -> Result<Json<Json_>, StatusCode> {
    logged_in(&state, &headers)?;
    if !verify_password(&state, b.password).await? {
        return Err(StatusCode::UNAUTHORIZED);
    }
    vault_work(&state, move |state| {
        let v = state.vault(id).ok_or(StatusCode::BAD_REQUEST)?;
        state.end_sessions(|s| s.vault == id);
        state.invites.lock().unwrap().remove(&id);
        v.recreate_heap(&state.cfg.data_dir, state.cfg.initial_slots, &state.store)
            .map_err(io_status)?;
        // sessions opened meanwhile hold versions of the old container
        state.end_sessions(|s| s.vault == id);
        let devices = state.devices.lock().unwrap().clone();
        let mut st = state.status.lock().unwrap();
        st.iter_mut()
            .filter(|(pk, _)| devices.get(*pk).map(|d| d.vault) == Some(id))
            .for_each(|(_, s)| s.used = None);
        Ok(())
    })
    .await?;
    Ok(Json(json!({})))
}
