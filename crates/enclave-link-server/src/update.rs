//! Daily update check against GitHub Releases. Sends no identifying
//! data beyond a fixed User-Agent.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};

use crate::state::AppState;

const HOST: &str = "api.github.com";
const PATH: &str = "/repos/zeroenclave/enclave-link-server/releases/latest";

/// `1.2.3` from `v1.2.3`, compared numerically.
pub fn newer(latest: &str, current: &str) -> bool {
    let parse = |v: &str| -> Option<(u64, u64, u64)> {
        let v = v.trim().trim_start_matches('v');
        let core = v.split(['-', '+']).next()?;
        let mut it = core.split('.').map(|x| x.parse::<u64>().ok());
        Some((it.next()??, it.next()??, it.next()??))
    };
    matches!((parse(latest), parse(current)), (Some(l), Some(c)) if l > c) && !latest.contains('-')
}

async fn fetch_latest() -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect((HOST, 443)).await?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(HOST)?, tcp)
        .await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(conn);
    let req = hyper::Request::get(PATH)
        .header("host", HOST)
        .header(
            "user-agent",
            concat!("enclave-link-server/", env!("CARGO_PKG_VERSION")),
        )
        .header("accept", "application/vnd.github+json")
        .body(Empty::<Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    if !resp.status().is_success() {
        return Err(format!("status {}", resp.status()).into());
    }
    let body = resp.into_body().collect().await?.to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body)?;
    Ok(v["tag_name"].as_str().ok_or("no tag_name")?.to_owned())
}

/// Runs forever: first check after a minute, then once a day, only while enabled.
pub async fn run(state: Arc<AppState>) {
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        let enabled = state.settings.lock().unwrap().update_check;
        if enabled {
            match tokio::time::timeout(Duration::from_secs(30), fetch_latest()).await {
                Ok(Ok(tag)) => {
                    let v = newer(&tag, env!("CARGO_PKG_VERSION"))
                        .then(|| tag.trim_start_matches('v').to_owned());
                    *state.update.lock().unwrap() = v;
                    state
                        .update_checked
                        .store(true, std::sync::atomic::Ordering::Release);
                }
                Ok(Err(e)) => eprintln!("update check failed: {e}"),
                Err(_) => eprintln!("update check failed: timeout"),
            }
        } else {
            *state.update.lock().unwrap() = None;
        }
        tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn semver() {
        assert!(super::newer("v1.2.0", "1.1.9"));
        assert!(super::newer("v1.10.0", "1.9.0"));
        assert!(!super::newer("v1.2.0", "1.2.0"));
        assert!(!super::newer("v2.0.0-rc.1", "1.0.0"));
        assert!(!super::newer("garbage", "1.0.0"));
    }
}
