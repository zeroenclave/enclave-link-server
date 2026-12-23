//! Router, listeners and start-up.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Router, middleware};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tower::ServiceExt;

use crate::admin::{self, Listener};
use crate::codes::{crockford, hello_body};
use crate::config::{AdminFrom, Config, TlsMode, load_settings};
use crate::net;
use crate::state::{AppState, Windows, base_url, now_ms, random};
use crate::store::{Head, Store, load_or_create_server_key};
use crate::tls::{self, Tls};
use crate::vault::Vault;
use crate::web;
use crate::zelt::tunnel::{self, FRAME_HS_REQ, FRAME_REQ, MAX_BODY, MAX_HANDSHAKE};

/// Requests currently inside a tunnel handler (graceful stop).
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// TLS of both ports.
pub struct Certs {
    /// Self-signed, always on the admin port and usually on the sync port too.
    pub own: Tls,
    /// Let's Encrypt via TLS-ALPN-01 on the sync port for these domains.
    pub acme: Option<Vec<String>>,
}

/// Opens or creates everything in the data directory and builds the state.
pub fn build(cfg: Config) -> io::Result<(Arc<AppState>, Certs)> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    let server_key = load_or_create_server_key(&cfg.data_dir.join("server.key"))?;
    let store = Store::open(&cfg.data_dir.join("devices.db"))?;
    let settings = load_settings(&cfg.settings_path())?;
    // left over from a vault that was being created
    for f in std::fs::read_dir(&cfg.data_dir)?.flatten() {
        if f.file_name().to_string_lossy().ends_with(".zeh.new") {
            std::fs::remove_file(f.path())?;
        }
    }
    let mut vaults = BTreeMap::new();
    for row in store.vaults()? {
        let id = row.id;
        let (v, created) = Vault::open(&cfg.data_dir, row, cfg.initial_slots)?;
        if created {
            store.set_head(id, &Head::default())?;
        }
        vaults.insert(id, Arc::new(v));
    }
    // In a container the interface address is the container's; the LAN address is learned from
    // the admin page instead (admin::learn_lan_address).
    let ips = if cfg.detect_lan && !cfg.in_container {
        net::lan_ips()
    } else {
        Vec::new()
    };
    let public = cfg
        .env_public
        .clone()
        .unwrap_or_else(|| settings.public.clone());
    let acme = match cfg.tls {
        TlsMode::SelfSigned => None,
        TlsMode::Acme => {
            let domains = tls::acme_domains(&public);
            if domains.is_empty() {
                return Err(io::Error::other(
                    "ELS_TLS=acme needs ELS_PUBLIC_URL with a domain name (https://link.example.org)",
                ));
            }
            Some(domains)
        }
    };
    let mut names: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
    for u in settings.lan_hosts.iter().chain(&public) {
        let host = u.trim_start_matches("https://");
        let host = match host.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
            _ => host,
        };
        names.push(host.trim_matches(['[', ']']).to_owned());
    }
    names.push("localhost".into());
    let certs = Certs {
        own: tls::self_signed(&cfg.data_dir, &names)?,
        acme,
    };
    // LAN addresses go into info.addr only with a pinned self-signed certificate: an ACME
    // certificate is not valid for an IP address.
    let pinned = certs.acme.is_none();
    let lan_addresses = if pinned {
        ips.iter()
            .map(|ip| base_url(&ip.to_string(), cfg.sync_port))
            .collect()
    } else {
        Vec::new()
    };
    let devices = store.links()?.into_iter().collect();
    let seen_password = store.admin()?.map(|(pw, _)| pw);
    let setup_token = if seen_password.is_none() {
        Some(crockford(&random::<16>()))
    } else {
        None
    };
    let state = AppState {
        vaults: std::sync::RwLock::new(vaults),
        vault_work: tokio::sync::Mutex::new(()),
        store,
        server_id: crate::zelt::handshake::server_id(&server_key),
        server_key,
        spki_fp: pinned.then_some(certs.own.spki_fp),
        lan_addresses,
        settings: Mutex::new(settings),
        devices: Mutex::new(devices),
        sessions: Mutex::new(HashMap::new()),
        enrolling: Mutex::new(HashMap::new()),
        status: Mutex::new(HashMap::new()),
        syncs: Mutex::new(VecDeque::new()),
        pairing: Mutex::new(None),
        invites: Mutex::new(HashMap::new()),
        limits: Mutex::new(Windows::default()),
        hashing: tokio::sync::Semaphore::new(2),
        setup_token: Mutex::new(setup_token),
        admin_sessions: Mutex::new(HashMap::new()),
        seen_password: Mutex::new(seen_password),
        started_ms: now_ms(),
        update: Mutex::new(None),
        update_checked: AtomicBool::new(false),
        totp_pending: Mutex::new(None),
        totp_last_step: Mutex::new(0),
        cfg,
    };
    if state.vaults.read().unwrap().is_empty() {
        state.create_vault(None)?;
    }
    Ok((Arc::new(state), certs))
}

fn octets(body: Vec<u8>) -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}

async fn hello(
    State(state): State<Arc<AppState>>,
    Extension(listener): Extension<Listener>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if listener != Listener::Sync {
        return StatusCode::NOT_FOUND.into_response();
    }
    let ip = state.source_ip(peer.ip(), &headers);
    if !state
        .limits
        .lock()
        .unwrap()
        .hit(&format!("hello:{ip}"), 60, Duration::from_secs(60))
    {
        return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "60")]).into_response();
    }
    octets(hello_body(&state.server_id))
}

/// A whole request may take this long: a slot at 120 kbit/s.
const BODY_TIME: Duration = Duration::from_secs(600);
/// And this long without a byte.
const BODY_IDLE: Duration = Duration::from_secs(60);

/// Reads a tunnel frame. The size is capped by its type, a transport frame for a session that
/// does not exist is refused after 9 bytes, and a body that comes too slowly is dropped, so a
/// client without any key cannot make the server hold large bodies.
async fn read_frame(state: &AppState, mut body: Body) -> Result<Vec<u8>, StatusCode> {
    let end = tokio::time::Instant::now() + BODY_TIME;
    let mut buf: Vec<u8> = Vec::new();
    let mut checked = false;
    loop {
        let wait = end
            .saturating_duration_since(tokio::time::Instant::now())
            .min(BODY_IDLE);
        let frame = match tokio::time::timeout(wait, body.frame()).await {
            Err(_) => return Err(StatusCode::REQUEST_TIMEOUT),
            Ok(None) => return Ok(buf),
            Ok(Some(Err(_))) => return Err(StatusCode::BAD_REQUEST),
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        buf.extend_from_slice(&data);
        let limit = match buf.first() {
            None => continue,
            Some(&FRAME_HS_REQ) => MAX_HANDSHAKE,
            Some(&FRAME_REQ) => MAX_BODY,
            Some(_) => return Err(StatusCode::BAD_REQUEST),
        };
        if buf.len() > limit {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if !checked && buf[0] == FRAME_REQ && buf.len() >= 9 {
            checked = true;
            if !state.knows_session(&buf[1..9]) {
                return Err(StatusCode::NOT_FOUND);
            }
        }
    }
}

async fn tunnel_post(
    State(state): State<Arc<AppState>>,
    Extension(listener): Extension<Listener>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if listener != Listener::Sync {
        return StatusCode::NOT_FOUND.into_response();
    }
    let body = match read_frame(&state, body).await {
        Ok(b) => b,
        Err(code) => return code.into_response(),
    };
    IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
    let result = match body.first() {
        Some(&FRAME_HS_REQ) => {
            tunnel::handshake(&state, state.source_ip(peer.ip(), &headers), &body[1..])
        }
        Some(&FRAME_REQ) => tunnel::transport(&state, &body).await,
        _ => Err(StatusCode::BAD_REQUEST),
    };
    IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    match result {
        Ok(b) => octets(b),
        Err(StatusCode::TOO_MANY_REQUESTS) => {
            (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "60")]).into_response()
        }
        Err(code) => code.into_response(),
    }
}

/// The whole HTTP surface. Requests need `Extension<Listener>` and `ConnectInfo<SocketAddr>`.
pub fn router(state: Arc<AppState>) -> Router {
    let admin_routes = Router::new()
        .route("/admin/v1/setup", post(admin::setup))
        .route("/admin/v1/login", post(admin::login))
        .route("/admin/v1/logout", post(admin::logout))
        .route("/admin/v1/status", get(admin::status))
        .route("/admin/v1/pairing", delete(admin::pairing_delete))
        .route("/admin/v1/devices/{fp}/revoke", post(admin::revoke))
        .route("/admin/v1/addresses", put(admin::addresses))
        .route("/admin/v1/settings", put(admin::settings))
        .route("/admin/v1/state", get(admin::page_state))
        .route("/admin/v1/password", put(admin::password))
        .route(
            "/admin/v1/totp",
            post(admin::totp_create)
                .put(admin::totp_confirm)
                .delete(admin::totp_delete),
        )
        .route("/admin/v1/vaults", post(admin::vault_create))
        .route(
            "/admin/v1/vaults/{id}",
            put(admin::vault_rename).delete(admin::vault_delete),
        )
        .route("/admin/v1/vaults/{id}/pairing", post(admin::pairing_create))
        .route("/admin/v1/vaults/{id}/reservation", put(admin::reservation))
        .route(
            "/admin/v1/vaults/{id}/recreate",
            post(admin::vault_recreate),
        )
        .route("/", get(web::index))
        .route("/setup", get(web::index))
        .route("/app.js", get(web::app_js))
        .route("/app.css", get(web::app_css))
        .route("/icon.png", get(web::icon))
        .route("/favicon.png", get(web::favicon))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            admin::gate,
        ));
    Router::new()
        .route("/health", get(health_page))
        .route("/v1/hello", get(hello))
        .route(
            "/v1/tunnel",
            post(tunnel_post).layer(DefaultBodyLimit::max(MAX_BODY)),
        )
        .merge(admin_routes)
        .fallback(|| async { StatusCode::NOT_FOUND })
        .with_state(state)
}

/// Open connections per address and in all. A reverse proxy counts as one address.
const CONNECTIONS_PER_ADDRESS: usize = 128;
const CONNECTIONS_MAX: usize = 2048;
static CONNECTIONS: Mutex<Option<HashMap<IpAddr, usize>>> = Mutex::new(None);

/// Holds one place until the connection ends.
struct Connection(IpAddr);

impl Connection {
    fn open(ip: IpAddr) -> Option<Self> {
        let mut all = CONNECTIONS.lock().unwrap();
        let all = all.get_or_insert_with(HashMap::new);
        let total: usize = all.values().sum();
        let mine = all.entry(ip).or_default();
        if *mine >= CONNECTIONS_PER_ADDRESS || total >= CONNECTIONS_MAX {
            return None;
        }
        *mine += 1;
        Some(Self(ip))
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut all = CONNECTIONS.lock().unwrap();
        if let Some(all) = all.as_mut()
            && let Some(n) = all.get_mut(&self.0)
        {
            *n -= 1;
            if *n == 0 {
                all.remove(&self.0);
            }
        }
    }
}

pub async fn serve_conn<S>(io: S, app: Router, mut peer: SocketAddr, listener: Listener)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // The sockets are dual-stack: turn ::ffff:192.168.1.5 back into 192.168.1.5, so that
    // address rules and `trusted_proxies` compare the real address.
    peer.set_ip(peer.ip().to_canonical());
    let Some(_place) = Connection::open(peer.ip()) else {
        return;
    };
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        req.extensions_mut().insert(listener);
        app.clone().oneshot(req)
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .serve_connection(TokioIo::new(io), svc)
        .await;
}

async fn acme_loop(
    listener: TcpListener,
    app: Router,
    challenge: Arc<rustls::ServerConfig>,
    default: Arc<rustls::ServerConfig>,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let (app, challenge, default) = (app.clone(), Arc::clone(&challenge), Arc::clone(&default));
        tokio::spawn(async move {
            let start =
                tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
            let Ok(Ok(start)) = tokio::time::timeout(Duration::from_secs(10), start).await else {
                return;
            };
            if rustls_acme::is_tls_alpn_challenge(&start.client_hello()) {
                if let Ok(mut tls) = start.into_stream(challenge).await {
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls).await;
                }
            } else if let Ok(tls) = start.into_stream(default).await {
                serve_conn(tls, app, peer, Listener::Sync).await;
            }
        });
    }
}

async fn accept_loop(
    listener: TcpListener,
    app: Router,
    kind: Listener,
    tls: tokio_rustls::TlsAcceptor,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let (app, tls) = (app.clone(), tls.clone());
        tokio::spawn(async move {
            if let Ok(Ok(s)) =
                tokio::time::timeout(Duration::from_secs(10), tls.accept(stream)).await
            {
                serve_conn(s, app, peer, kind).await;
            }
        });
    }
}

async fn bind(port: u16, variable: &str) -> io::Result<TcpListener> {
    let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    match TcpListener::bind(v6).await {
        Ok(l) => Ok(l),
        Err(_) => TcpListener::bind(v4).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("port {port}: {e}; set {variable} to use another one"),
            )
        }),
    }
}

/// `enclave-link-server serve`.
pub async fn serve(cfg: Config) -> io::Result<()> {
    let (sync_port, admin_port) = (cfg.sync_port, cfg.admin_port);
    let dir = cfg.data_dir.clone();
    let (state, certs) = tokio::task::spawn_blocking(move || build(cfg))
        .await
        .map_err(io::Error::other)?
        .map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => io::Error::new(
                e.kind(),
                format!(
                    "no write access to {}: it must belong to the user the server runs as \
                     (Docker image: chown 65532:65532)",
                    dir.display()
                ),
            ),
            _ => e,
        })?;
    let app = router(Arc::clone(&state));
    eprintln!(
        "enclave-link-server {} starting: sync on {sync_port}, admin page on {admin_port}",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(token) = state.setup_token.lock().unwrap().clone() {
        let host = match net::lan_ips().first() {
            Some(ip) if !state.cfg.in_container => ip.to_string(),
            _ => "<address-of-this-host>".to_owned(),
        };
        // On the local network the address is enough; the token is for admin_from = any.
        let path = match state.admin_from() {
            AdminFrom::Lan => "/".to_owned(),
            AdminFrom::Any => format!("/setup#{token}"),
        };
        eprintln!("Setup: https://{host}:{admin_port}{path}");
    }
    let sync = bind(sync_port, "ELS_SYNC_PORT").await?;
    let admin = bind(admin_port, "ELS_ADMIN_PORT").await?;
    let own = tokio_rustls::TlsAcceptor::from(certs.own.config);
    tokio::spawn(accept_loop(
        admin,
        app.clone(),
        Listener::Admin,
        own.clone(),
    ));
    match certs.acme {
        None => {
            tokio::spawn(accept_loop(sync, app, Listener::Sync, own));
        }
        Some(domains) => {
            use futures_util::StreamExt;
            let mut acme = rustls_acme::AcmeConfig::new(domains.clone())
                .contact(state.cfg.acme_email.iter().map(|e| format!("mailto:{e}")))
                .cache(rustls_acme::caches::DirCache::new(
                    state.cfg.data_dir.join("acme"),
                ))
                .directory_lets_encrypt(!state.cfg.acme_staging)
                .state();
            let (challenge, default) =
                (acme.challenge_rustls_config(), acme.default_rustls_config());
            tokio::spawn(async move {
                while let Some(event) = acme.next().await {
                    match event {
                        Ok(ok) => eprintln!("acme: {ok:?}"),
                        Err(e) => eprintln!("error: acme: {e}"),
                    }
                }
            });
            eprintln!(
                "acme: certificate for {} via TLS-ALPN-01 on port {sync_port}",
                domains.join(", ")
            );
            tokio::spawn(acme_loop(sync, app, challenge, default));
        }
    }
    crate::api::resume_purges(&state);
    tokio::spawn(crate::update::run(Arc::clone(&state)));
    let sweeper = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            sweeper.sweep_sessions();
        }
    });
    shutdown_signal().await;
    eprintln!("stopping");
    for _ in 0..300 {
        if IN_FLIGHT.load(Ordering::Acquire) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for v in state.all_vaults() {
        v.heap().wait_growth_for(Duration::from_secs(5));
        v.heap().sync()?;
    }
    eprintln!("stopped");
    Ok(())
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

/// `GET /health` on the admin port, for `enclave-link-server health`. Says nothing else.
async fn health_page(Extension(listener): Extension<Listener>) -> Response {
    match listener {
        Listener::Admin => "ok".into_response(),
        Listener::Sync => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `enclave-link-server health`: the admin port answers and the sync port accepts connections.
pub fn health(cfg: &Config) -> bool {
    use std::io::{Read, Write};
    let connect = |port| {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3))
    };
    if connect(cfg.sync_port).is_err() {
        return false;
    }
    let Ok(tcp) = connect(cfg.admin_port) else {
        return false;
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    // Own certificate of the server in the data directory: nothing else is accepted.
    let Ok(tls) = tls::local_client(&cfg.data_dir, tcp) else {
        return false;
    };
    let mut s = tls;
    if s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    resp.starts_with(b"HTTP/1.1 200") && resp.ends_with(b"ok")
}
