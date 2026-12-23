//! Shared server state. Everything here except `store`, `heap` and the keys is memory only.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::{AdminFrom, Config, Settings, TlsMode};
use crate::store::Store;
use crate::vault::{self, Vault};
use crate::zelt::handshake::{self, Key, Transport};
use crate::zelt::pairing;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random generator");
    b
}

/// Counted between complete requests: long enough for a slot of 8 MiB at 120 kbit/s.
pub const SESSION_IDLE: Duration = Duration::from_secs(600);
pub const SESSION_LIFETIME: Duration = Duration::from_secs(3600);
pub const SESSIONS_PER_DEVICE: usize = 4;
/// Per vault, so that the devices of one cannot take the places of another.
/// Finished syncs the admin page can show.
pub const SYNCS_MAX: usize = 500;
pub const SESSIONS_PER_VAULT: usize = 64;
/// A session counts only after its first authenticated request (key confirmation). Until then it
/// takes no place of a confirmed one, and it is dropped after this time.
pub const UNCONFIRMED_TIME: Duration = Duration::from_secs(60);
pub const UNCONFIRMED_PER_DEVICE: usize = 8;
/// Authenticated records that fail before a session ends: one forged frame does not end it.
pub const SESSION_ERRORS_MAX: u32 = 8;
pub const PAIRING_TTL: Duration = Duration::from_secs(600);

pub struct Session {
    pub device_id: [u8; 32],
    /// The only vault this device can reach.
    pub vault: Arc<Vault>,
    /// Names this session in the proofs of `claim` and `prove`.
    pub hash: [u8; 32],
    /// The access key this session has proven.
    pub proven: Option<[u8; 32]>,
    pub transport: Transport,
    pub last_recv: Option<u64>,
    pub next_send: u64,
    pub created: Instant,
    pub last_active: Instant,
    pub started_ms: u64,
    pub up: u64,
    pub down: u64,
    pub errors: u32,
}

impl Session {
    /// The proven access key, if it is still the vault's: only then slots can be touched.
    pub fn open_key(&self) -> Option<[u8; 32]> {
        self.proven.filter(|k| self.vault.access() == Some(*k))
    }

    pub fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.last_active) > SESSION_IDLE
            || now.duration_since(self.created) > SESSION_LIFETIME
    }
}

/// A session plus its device and vault, readable without waiting for a running request.
pub struct SessionSlot {
    pub device_id: [u8; 32],
    pub vault: u32,
    pub created: Instant,
    /// Set by the first request that authenticates. A replayed `msg1` never gets there.
    pub confirmed: AtomicBool,
    pub inner: tokio::sync::Mutex<Session>,
}

pub type SessionRef = Arc<SessionSlot>;

/// What a device reported, plus what the server observed. RAM only.
#[derive(Clone, Default)]
pub struct DeviceStatus {
    pub name: Option<String>,
    pub model: Option<String>,
    pub app: Option<String>,
    pub used: Option<u64>,
    pub paired_ms: Option<u64>,
    pub last_sync_ms: Option<u64>,
}

#[derive(Clone)]
pub struct SyncEntry {
    pub at_ms: u64,
    pub vault: u32,
    pub device_id: [u8; 32],
    pub up: u64,
    pub down: u64,
    pub duration_ms: u64,
    pub errors: u32,
}

/// A paired device: its vault, and the key it shares with this server.
#[derive(Clone, Copy)]
pub struct Device {
    pub vault: u32,
    pub key: Key,
}

/// A session under a pairing key: good for one request, which hands over the device's key.
pub struct Enrolling {
    pub psk: Key,
    pub transport: Transport,
    pub created: Instant,
}

pub struct Pairing {
    /// The vault the device will belong to.
    pub vault: u32,
    /// From the token in the QR code, and from the code to type in.
    pub keys: [Key; 2],
    pub expires: Instant,
    pub expires_ms: u64,
}

/// `https://host`, with the port unless it is 443.
pub fn base_url(host: &str, port: u16) -> String {
    match port {
        443 => format!("https://{host}"),
        p => format!("https://{host}:{p}"),
    }
}

/// Fixed-window counters per key; each key keeps the window it was counted with.
#[derive(Default)]
pub struct Windows {
    map: HashMap<String, (Instant, u32, Duration)>,
}

impl Windows {
    /// Counts a hit; false if `limit` hits in `per` are already used up.
    pub fn hit(&mut self, key: &str, limit: u32, per: Duration) -> bool {
        let now = Instant::now();
        if self.map.len() > 10_000 {
            // each with its own window: a 15-minute lock is not dropped after a minute
            self.map
                .retain(|_, (start, _, window)| now.duration_since(*start) < *window);
        }
        let e = self.map.entry(key.to_owned()).or_insert((now, 0, per));
        if now.duration_since(e.0) >= per {
            *e = (now, 0, per);
        }
        if e.1 >= limit {
            return false;
        }
        e.1 += 1;
        true
    }

    /// Takes one hit back, e.g. an attempt that was counted first and then succeeded.
    pub fn undo(&mut self, key: &str) {
        if let Some(e) = self.map.get_mut(key) {
            e.1 = e.1.saturating_sub(1);
        }
    }

    pub fn exhausted(&self, key: &str, limit: u32, per: Duration) -> bool {
        self.map
            .get(key)
            .is_some_and(|(start, n, _)| Instant::now().duration_since(*start) < per && *n >= limit)
    }

    pub fn clear_prefix(&mut self, prefix: &str) {
        self.map.retain(|k, _| !k.starts_with(prefix));
    }

    pub fn clear(&mut self, key: &str) {
        self.map.remove(key);
    }
}

/// The TCP peer, or the client a trusted proxy names in `X-Forwarded-For`. Read from the right:
/// each proxy appends the address it saw, everything further left can be made up by the client.
/// For the same reason no other header is used.
pub fn client_ip(peer: IpAddr, headers: &axum::http::HeaderMap, proxies: &[IpAddr]) -> IpAddr {
    let mut client = peer.to_canonical();
    let values: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    for hop in values.iter().rev() {
        if !proxies.contains(&client) {
            break;
        }
        match hop.trim().parse::<IpAddr>() {
            Ok(ip) => client = ip.to_canonical(),
            Err(_) => break,
        }
    }
    client
}

pub struct AppState {
    pub cfg: Config,
    pub vaults: RwLock<BTreeMap<u32, Arc<Vault>>>,
    /// Creating, deleting and recreating vaults, one at a time.
    pub vault_work: tokio::sync::Mutex<()>,
    pub store: Store,
    pub server_key: [u8; 32],
    pub server_id: [u8; 32],
    pub spki_fp: Option<[u8; 32]>,
    pub lan_addresses: Vec<String>,
    pub settings: Mutex<Settings>,
    /// Paired devices by their public name.
    pub devices: Mutex<HashMap<[u8; 32], Device>>,
    pub sessions: Mutex<HashMap<[u8; 8], SessionRef>>,
    pub enrolling: Mutex<HashMap<[u8; 8], Enrolling>>,
    pub status: Mutex<HashMap<[u8; 32], DeviceStatus>>,
    pub syncs: Mutex<VecDeque<SyncEntry>>,
    pub pairing: Mutex<Option<Pairing>>,
    /// Invitations by linked devices, one per vault: pairing key and expiry.
    pub invites: Mutex<HashMap<u32, ([u8; 32], Instant)>>,
    pub limits: Mutex<Windows>,
    /// Admin password checks at the same time; each takes 64 MiB.
    pub hashing: tokio::sync::Semaphore,
    pub setup_token: Mutex<Option<String>>,
    pub admin_sessions: Mutex<HashMap<String, Instant>>,
    /// Password hash the sessions belong to (see `follow_password`).
    pub seen_password: Mutex<Option<String>>,
    pub started_ms: u64,
    /// Newer release from the update check, if any.
    pub update: Mutex<Option<String>>,
    /// Whether an update check has succeeded since the start.
    pub update_checked: AtomicBool,
    /// TOTP secret shown but not yet confirmed.
    pub totp_pending: Mutex<Option<Vec<u8>>>,
    /// Highest TOTP time step used for a login (each code once).
    pub totp_last_step: Mutex<u64>,
}

impl AppState {
    pub fn vault(&self, id: u32) -> Option<Arc<Vault>> {
        self.vaults.read().unwrap().get(&id).cloned()
    }

    pub fn all_vaults(&self) -> Vec<Arc<Vault>> {
        self.vaults.read().unwrap().values().cloned().collect()
    }

    /// Creates a vault with its container. Blocks while the container is filled; the caller holds
    /// `vault_work`.
    pub fn create_vault(&self, name: Option<String>) -> std::io::Result<u32> {
        let dir = &self.cfg.data_dir;
        let mut id = self.store.next_vault_id()?;
        while vault::heap_path(dir, id).exists() {
            id += 1; // never overwrite a container, e.g. after devices.db was lost
        }
        drop(vault::new_heap(dir, id, self.cfg.initial_slots, || {
            self.store.add_vault(id, name.as_deref())
        })?);
        let row = crate::store::VaultRow {
            id,
            name,
            reservation_bytes: 0,
            head: Default::default(),
        };
        let (v, _) = Vault::open(dir, row, self.cfg.initial_slots)?;
        self.vaults.write().unwrap().insert(id, Arc::new(v));
        Ok(id)
    }

    /// Adds a device after a successful pairing; false if the vault has just been deleted.
    pub fn add_device(&self, pk: &[u8; 32], key: &Key, vault: u32) -> std::io::Result<bool> {
        let vaults = self.vaults.read().unwrap(); // `delete_vault` waits
        if !vaults.contains_key(&vault) {
            return Ok(false);
        }
        self.store.add_device(pk, key, vault)?;
        let device = Device { vault, key: *key };
        self.devices.lock().unwrap().insert(*pk, device);
        let status = DeviceStatus {
            paired_ms: Some(now_ms()),
            ..Default::default()
        };
        self.status.lock().unwrap().insert(*pk, status);
        Ok(true)
    }

    /// Removes a vault: its devices lose access at once, the container file is deleted.
    pub fn delete_vault(&self, id: u32) -> std::io::Result<()> {
        {
            let mut vaults = self.vaults.write().unwrap();
            self.store.remove_vault(id)?;
            vaults.remove(&id);
            let mut devices = self.devices.lock().unwrap();
            let mut status = self.status.lock().unwrap();
            status.retain(|pk, _| devices.get(pk).map(|d| d.vault) != Some(id));
            devices.retain(|_, d| d.vault != id);
        }
        self.end_sessions(|s| s.vault == id);
        self.syncs.lock().unwrap().retain(|e| e.vault != id);
        self.drop_pairing(id);
        std::fs::remove_file(vault::heap_path(&self.cfg.data_dir, id))
    }

    /// Withdraws a pairing code and an invitation for this vault.
    pub fn drop_pairing(&self, id: u32) {
        let mut p = self.pairing.lock().unwrap();
        if p.as_ref().is_some_and(|p| p.vault == id) {
            *p = None;
        }
        self.invites.lock().unwrap().remove(&id);
    }

    /// New invitation token for a vault. Returns (token, expires_ms).
    pub fn new_invite(&self, vault: u32) -> ([u8; 32], u64) {
        let token: [u8; 32] = random();
        let entry = (handshake::token_key(&token), Instant::now() + PAIRING_TTL);
        self.invites.lock().unwrap().insert(vault, entry);
        (token, now_ms() + PAIRING_TTL.as_millis() as u64)
    }

    /// The paired device whose key fits.
    pub fn device_with(&self, fits: impl Fn(&Key) -> bool) -> Option<([u8; 32], Device)> {
        let devices = self.devices.lock().unwrap();
        let found = devices.iter().find(|(_, d)| fits(&d.key));
        found.map(|(id, d)| (*id, *d))
    }

    /// The pairing key that fits, if it is still valid. It stays valid until `use_pairing`.
    pub fn pairing_with(&self, fits: impl Fn(&Key) -> bool) -> Option<Key> {
        let now = Instant::now();
        let mut invites = self.invites.lock().unwrap();
        invites.retain(|_, (_, expires)| now < *expires);
        if let Some((key, _)) = invites.values().find(|(key, _)| fits(key)) {
            return Some(*key);
        }
        let mut pairing = self.pairing.lock().unwrap();
        if pairing.as_ref().is_some_and(|p| now >= p.expires) {
            *pairing = None;
        }
        let keys = pairing.as_ref()?.keys;
        keys.into_iter().find(|key| fits(key))
    }

    /// Uses a pairing key up; returns the vault it is for. Only one device gets it.
    pub fn use_pairing(&self, key: &Key) -> Option<u32> {
        self.pairing_with(|k| k == key)?; // not expired
        let mut invites = self.invites.lock().unwrap();
        let invite = invites.iter().find(|(_, (k, _))| k == key).map(|(v, _)| *v);
        if let Some(vault) = invite {
            invites.remove(&vault);
            return Some(vault);
        }
        let mut pairing = self.pairing.lock().unwrap();
        pairing.take_if(|p| p.keys.contains(key)).map(|p| p.vault)
    }

    /// Stores a new admin password set through the admin page.
    pub fn store_password(&self, phc: &str) -> std::io::Result<()> {
        let mut seen = self.seen_password.lock().unwrap();
        self.store.set_admin_password(phc)?;
        *seen = Some(phc.to_owned());
        Ok(())
    }

    /// Notices a password set by `enclave-link-server set-password` (another process): ends all
    /// admin sessions, lifts the login lock and closes the first-run setup.
    pub fn follow_password(&self) -> std::io::Result<()> {
        let mut seen = self.seen_password.lock().unwrap();
        let now = self.store.admin()?.map(|(pw, _)| pw);
        if *seen != now {
            self.admin_sessions.lock().unwrap().clear();
            self.limits.lock().unwrap().clear_prefix("login:");
            if now.is_some() {
                *self.setup_token.lock().unwrap() = None;
            }
            *seen = now;
        }
        Ok(())
    }

    pub fn admin_from(&self) -> AdminFrom {
        self.cfg
            .env_admin_from
            .unwrap_or(self.settings.lock().unwrap().admin_from)
    }

    pub fn public_addresses(&self) -> Vec<String> {
        self.cfg
            .env_public
            .clone()
            .unwrap_or_else(|| self.settings.lock().unwrap().public.clone())
    }

    /// `info.addr`: LAN addresses first, then the public ones.
    pub fn addresses(&self) -> Vec<String> {
        let mut a = self.lan_addresses.clone();
        let hosts = self.settings.lock().unwrap().lan_hosts.clone();
        let learned = if self.learns_lan() { hosts } else { vec![] };
        let learned = learned.iter().map(|h| base_url(h, self.cfg.sync_port));
        for p in learned.chain(self.public_addresses()) {
            if !a.contains(&p) {
                a.push(p);
            }
        }
        a.truncate(8);
        a
    }

    /// In a container with the pinned certificate, the LAN address comes from the admin page
    ///: the server itself sees only the container's address.
    pub fn learns_lan(&self) -> bool {
        self.cfg.in_container && self.cfg.tls == TlsMode::SelfSigned
    }

    /// Default gateways: requests from them are never local.
    pub fn gateways(&self) -> Vec<IpAddr> {
        self.cfg
            .gateways
            .clone()
            .unwrap_or_else(crate::net::default_gateways)
    }

    pub fn pins(&self) -> Vec<[u8; 32]> {
        self.spki_fp.into_iter().collect()
    }

    /// New pairing token and code for a vault, replacing an earlier pair, also one for another vault
    ///. Returns (qr, code, expires_ms).
    pub fn new_pairing(&self, vault: u32) -> (String, String, u64) {
        let token: [u8; 32] = random();
        let code = pairing::pairing_code(random);
        let expires_ms = now_ms() + PAIRING_TTL.as_millis() as u64;
        let qr = pairing::pairing_qr(&self.server_id, &self.addresses(), &self.pins(), &token);
        *self.pairing.lock().unwrap() = Some(Pairing {
            vault,
            keys: [handshake::token_key(&token), handshake::code_key(&code)],
            expires: Instant::now() + PAIRING_TTL,
            expires_ms,
        });
        (qr, pairing::code_groups(&code), expires_ms)
    }

    pub fn source_key(ip: IpAddr) -> String {
        ip.to_string()
    }

    /// The reverse proxies set on the admin page (IP addresses).
    pub fn proxies(&self) -> Vec<IpAddr> {
        let s = self.settings.lock().unwrap();
        s.trusted_proxies
            .iter()
            .filter_map(|p| p.parse().ok())
            .collect()
    }

    /// Client address for rate limits.
    pub fn source_ip(&self, peer: IpAddr, headers: &axum::http::HeaderMap) -> IpAddr {
        client_ip(peer, headers, &self.proxies())
    }

    /// Whether a transport frame for `sid` can go anywhere; checked before its body is read.
    pub fn knows_session(&self, sid: &[u8]) -> bool {
        let Ok(sid) = <[u8; 8]>::try_from(sid) else {
            return false;
        };
        self.sessions.lock().unwrap().contains_key(&sid)
            || self.enrolling.lock().unwrap().contains_key(&sid)
    }

    /// Removes a session and records it in the sync history.
    pub fn end_session(&self, sid: &[u8; 8]) {
        let s = self.sessions.lock().unwrap().remove(sid);
        if let Some(s) = s
            && s.confirmed.load(Ordering::Acquire)
            && let Ok(s) = s.inner.try_lock()
        {
            self.record_sync(&s);
        }
    }

    pub fn record_sync(&self, s: &Session) {
        let entry = SyncEntry {
            at_ms: s.started_ms,
            vault: s.vault.id,
            device_id: s.device_id,
            up: s.up,
            down: s.down,
            duration_ms: s.last_active.duration_since(s.created).as_millis() as u64,
            errors: s.errors,
        };
        let mut h = self.syncs.lock().unwrap();
        h.push_front(entry);
        h.truncate(SYNCS_MAX);
    }

    /// Takes a device off the list (revoked, or it leaves by itself).
    pub fn remove_device(&self, pk: &[u8; 32], vault: u32) -> std::io::Result<()> {
        self.store.remove_device(pk)?;
        self.devices.lock().unwrap().remove(pk);
        self.status.lock().unwrap().remove(pk);
        self.end_device_sessions(pk);
        // it may have invited another one
        self.invites.lock().unwrap().remove(&vault);
        Ok(())
    }

    /// Ends every session of a device (revoke).
    pub fn end_device_sessions(&self, pk: &[u8; 32]) {
        self.end_sessions(|s| &s.device_id == pk);
    }

    pub fn end_sessions(&self, which: impl Fn(&SessionSlot) -> bool) {
        let sids: Vec<[u8; 8]> = {
            let sessions = self.sessions.lock().unwrap();
            sessions
                .iter()
                .filter(|(_, s)| which(s))
                .map(|(k, _)| *k)
                .collect()
        };
        for sid in sids {
            self.end_session(&sid);
        }
    }

    /// Drops expired sessions (called periodically).
    pub fn sweep_sessions(&self) {
        let now = Instant::now();
        let expired: Vec<[u8; 8]> = {
            let sessions = self.sessions.lock().unwrap();
            sessions
                .iter()
                .filter(|(_, s)| {
                    let unconfirmed = !s.confirmed.load(Ordering::Acquire)
                        && now.duration_since(s.created) > UNCONFIRMED_TIME;
                    unconfirmed || s.inner.try_lock().map(|s| s.expired(now)).unwrap_or(false)
                })
                .map(|(k, _)| *k)
                .collect()
        };
        for sid in expired {
            self.end_session(&sid);
        }
        self.admin_sessions
            .lock()
            .unwrap()
            .retain(|_, exp| *exp > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 15-minute login lock is not dropped when many keys with a one-minute window
    /// make the map prune itself.
    #[test]
    fn each_key_keeps_its_own_window() {
        let mut w = Windows::default();
        let long = Duration::from_secs(900);
        for _ in 0..5 {
            w.hit("login:a", u32::MAX, long);
        }
        for i in 0..10_002 {
            w.hit(&format!("hs:{i}"), 600, Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(5));
        w.hit("hs:again", 600, Duration::from_millis(1));
        assert!(w.exhausted("login:a", 5, long));
        w.undo("login:a");
        assert!(!w.exhausted("login:a", 5, long));
    }
}
