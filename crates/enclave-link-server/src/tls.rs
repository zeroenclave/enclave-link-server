//! TLS for port 8443: self-signed ECDSA P-256, no RSA.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::codes::spki_fp;

pub struct Tls {
    pub config: Arc<ServerConfig>,
    pub spki_fp: [u8; 32],
}

fn other<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::other(e.to_string())
}

fn write_private(path: &Path, data: &str) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data.as_bytes())?;
    f.sync_all()
}

/// Loads `tls/key.pem` (or creates an ECDSA P-256 key) and keeps `tls/cert.pem` valid for
/// `names`. When the names change, the certificate is issued again with the **same key**, so
/// the SPKI pin the devices hold stays valid.
pub fn self_signed(dir: &Path, names: &[String]) -> io::Result<Tls> {
    let tls_dir = dir.join("tls");
    let (cert_path, key_path, names_path) = (
        tls_dir.join("cert.pem"),
        tls_dir.join("key.pem"),
        tls_dir.join("names"),
    );
    fs::create_dir_all(&tls_dir)?;
    fs::set_permissions(
        &tls_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    let key = if key_path.exists() {
        KeyPair::from_pem(&fs::read_to_string(&key_path)?).map_err(other)?
    } else {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(other)?;
        write_private(&key_path, &key.serialize_pem())?;
        key
    };
    let mut sans: Vec<String> = names.to_vec();
    if sans.is_empty() {
        sans.push("localhost".into());
    }
    sans.sort();
    sans.dedup();
    let joined = sans.join("\n");
    if !cert_path.exists()
        || fs::read_to_string(&names_path).ok().as_deref() != Some(joined.as_str())
    {
        let mut params = CertificateParams::new(sans).map_err(other)?;
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2036, 1, 1);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Enclave Link Server");
        let cert = params.self_signed(&key).map_err(other)?;
        write_private(&cert_path, &cert.pem())?;
        write_private(&names_path, &joined)?;
    }
    let fp = spki_fp(&key.subject_public_key_info());
    let key_pem = fs::read_to_string(&key_path)?;
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&fs::read(&cert_path)?)
            .collect::<Result<_, _>>()
            .map_err(other)?;
    let pk: PrivateKeyDer<'static> =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(other)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(other)?
        .with_no_client_auth()
        .with_single_cert(certs, pk)
        .map_err(other)?;
    Ok(Tls {
        config: Arc::new(config),
        spki_fp: fp,
    })
}

/// TLS to this server's own admin port (health check): trusts exactly `tls/cert.pem`.
pub fn local_client(
    dir: &Path,
    tcp: std::net::TcpStream,
) -> io::Result<rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&fs::read(dir.join("tls/cert.pem"))?) {
        roots.add(c.map_err(other)?).map_err(other)?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("localhost").map_err(other)?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(other)?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

/// Host names of the public URLs that ACME can certify (no IP addresses).
pub fn acme_domains(urls: &[String]) -> Vec<String> {
    urls.iter()
        .filter_map(|u| {
            let host = u.strip_prefix("https://")?;
            let host = match host.rsplit_once(':') {
                Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
                _ => host,
            };
            (host.parse::<std::net::IpAddr>().is_err()
                && host.contains('.')
                && !host.starts_with('['))
            .then(|| host.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acme_takes_domain_names_only() {
        let urls = [
            "https://link.example.org",
            "https://192.168.1.2:8443",
            "https://[fd00::1]:8443",
            "https://nas:8443",
            "https://a.example.net:443",
        ]
        .map(String::from);
        assert_eq!(acme_domains(&urls), ["link.example.org", "a.example.net"]);
    }

    #[test]
    fn new_names_keep_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let a = self_signed(dir.path(), &["192.168.1.2".into()]).unwrap();
        let cert_a = fs::read(dir.path().join("tls/cert.pem")).unwrap();
        let b = self_signed(dir.path(), &["192.168.1.2".into()]).unwrap();
        assert_eq!(
            fs::read(dir.path().join("tls/cert.pem")).unwrap(),
            cert_a,
            "same names: same certificate"
        );
        let c = self_signed(dir.path(), &["192.168.1.3".into()]).unwrap();
        assert_ne!(
            fs::read(dir.path().join("tls/cert.pem")).unwrap(),
            cert_a,
            "new names: new certificate"
        );
        assert_eq!(
            (a.spki_fp, b.spki_fp),
            (c.spki_fp, c.spki_fp),
            "same key, same pin"
        );
    }
}
