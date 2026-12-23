//! Configuration: environment variables over `config.toml`.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    SelfSigned,
    /// Let's Encrypt on the sync port; the admin page stays self-signed.
    Acme,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdminFrom {
    Lan,
    Any,
}

/// Settings kept in `config.toml`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub public: Vec<String>,
    pub admin_from: AdminFrom,
    pub update_check: bool,
    /// Proxies whose `CF-Connecting-IP` / `X-Forwarded-For` name the real client (rate limits).
    pub trusted_proxies: Vec<String>,
    /// Networks (CIDR) that may open the admin page with `admin_from = lan`; empty: all private
    /// ones.
    pub admin_nets: Vec<String>,
    /// In a container: names or addresses the admin page was opened with (newest first, at most 3).
    pub lan_hosts: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            public: Vec::new(),
            admin_from: AdminFrom::Lan,
            update_check: true,
            trusted_proxies: Vec::new(),
            admin_nets: Vec::new(),
            lan_hosts: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub data_dir: PathBuf,
    /// Sync of the devices, TLS.
    pub sync_port: u16,
    /// Admin page, TLS.
    pub admin_port: u16,
    pub tls: TlsMode,
    /// `ELS_PUBLIC_URL`, wins over `config.toml` when set.
    pub env_public: Option<Vec<String>>,
    /// `ELS_ADMIN_FROM`, wins over `config.toml` when set.
    pub env_admin_from: Option<AdminFrom>,
    /// Slots of a new container. 128 per spec; tests use fewer.
    pub initial_slots: u64,
    /// Detect LAN addresses for `info.addr` and the setup line.
    pub detect_lan: bool,
    /// Running in Docker or Podman: the interface address is not one devices can use.
    pub in_container: bool,
    /// Default gateways for the LAN rule of the admin page; None: read from the system.
    pub gateways: Option<Vec<std::net::IpAddr>>,
    /// `ELS_ACME_EMAIL`: contact for Let's Encrypt (optional).
    pub acme_email: Option<String>,
    /// `ELS_ACME_STAGING=1`: Let's Encrypt staging, for trying it out.
    pub acme_staging: bool,
}

fn bad(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

/// Checks a base URL: `https://host[:port]`, no path, query or user info.
pub fn valid_base_url(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    !rest.is_empty() && !rest.contains(['/', '?', '#', '@', ' '])
}

impl Config {
    pub fn from_env() -> io::Result<Config> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let port = |k: &str, d: u16| -> io::Result<u16> {
            var(k).map_or(Ok(d), |v| {
                v.trim()
                    .parse()
                    .map_err(|_| bad(format!("{k}: not a port")))
            })
        };
        let tls = match var("ELS_TLS").as_deref().map(str::trim) {
            None | Some("self") => TlsMode::SelfSigned,
            Some("acme") => TlsMode::Acme,
            Some(v) => return Err(bad(format!("ELS_TLS={v}: expected self or acme"))),
        };
        let env_admin_from = match var("ELS_ADMIN_FROM").as_deref().map(str::trim) {
            None => None,
            Some("lan") => Some(AdminFrom::Lan),
            Some("any") => Some(AdminFrom::Any),
            Some(v) => return Err(bad(format!("ELS_ADMIN_FROM={v}: expected lan or any"))),
        };
        let env_public = match var("ELS_PUBLIC_URL") {
            None => None,
            Some(v) => {
                let urls: Vec<String> = v
                    .split(',')
                    .map(|s| s.trim().trim_end_matches('/').to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                if let Some(u) = urls.iter().find(|u| !valid_base_url(u)) {
                    return Err(bad(format!(
                        "ELS_PUBLIC_URL: {u} is not https://host[:port]"
                    )));
                }
                Some(urls)
            }
        };
        Ok(Config {
            data_dir: PathBuf::from(var("ELS_DATA_DIR").unwrap_or_else(|| "/data".into())),
            sync_port: port("ELS_SYNC_PORT", 443)?,
            admin_port: port("ELS_ADMIN_PORT", 8443)?,
            tls,
            env_public,
            env_admin_from,
            initial_slots: crate::codes::MIN_SLOTS as u64,
            detect_lan: true,
            in_container: crate::net::in_container(),
            gateways: None,
            acme_email: var("ELS_ACME_EMAIL"),
            acme_staging: var("ELS_ACME_STAGING").is_some_and(|v| v.trim() == "1"),
        })
    }

    /// A config for tests: data in `dir`, no TLS, no LAN detection, small container.
    pub fn for_tests(dir: &Path, initial_slots: u64) -> Config {
        Config {
            data_dir: dir.to_owned(),
            sync_port: 0,
            admin_port: 0,
            tls: TlsMode::SelfSigned,
            env_public: None,
            env_admin_from: None,
            initial_slots,
            detect_lan: false,
            in_container: false,
            gateways: Some(Vec::new()),
            acme_email: None,
            acme_staging: false,
        }
    }

    pub fn settings_path(&self) -> PathBuf {
        self.data_dir.join("config.toml")
    }
}

pub fn load_settings(path: &Path) -> io::Result<Settings> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let s: Settings = toml::from_str(&s).map_err(|e| bad(format!("config.toml: {e}")))?;
            let proxy = |p: &&String| p.parse::<std::net::IpAddr>().is_err();
            let net = |n: &&String| crate::net::Cidr::parse(n).is_none();
            if let Some(x) = s.trusted_proxies.iter().find(proxy) {
                return Err(bad(format!(
                    "config.toml: trusted_proxies: {x} is not an IP address"
                )));
            }
            if let Some(x) = s.admin_nets.iter().find(net) {
                return Err(bad(format!(
                    "config.toml: admin_nets: {x} is not a network"
                )));
            }
            Ok(s)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(e) => Err(e),
    }
}

pub fn save_settings(path: &Path, s: &Settings) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let text = toml::to_string(s).map_err(|e| io::Error::other(e.to_string()))?;
    let tmp = path.with_extension("toml.tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}
