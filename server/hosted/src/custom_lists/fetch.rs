//! Validate and pin the destination at each hop of a list download.

use super::url::resolve_redirect;
use super::{is_public_ip, read_http_response, validate_custom_url, HttpOutcome, MAX_CUSTOM_LIST_BYTES};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const MAX_REDIRECTS: usize = 5;
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

fn tls_connector() -> &'static TlsConnector {
    static TLS: OnceLock<TlsConnector> = OnceLock::new();
    TLS.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring provides the default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    })
}

/// Downloads a custom list over HTTPS with strict SSRF protection on every hop.
pub async fn fetch_https_public(url: String) -> Result<String, String> {
    timeout(FETCH_TIMEOUT, fetch_https_public_inner(url))
        .await
        .map_err(|_| "Timed out downloading custom list.".to_owned())?
}

async fn fetch_https_public_inner(mut current_url: String) -> Result<String, String> {
    for _ in 0..=MAX_REDIRECTS {
        let (canonical, parsed) = validate_custom_url(&current_url)?;
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
            .await
            .map_err(|_| format!("Could not resolve {}.", parsed.host))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("Could not resolve {}.", parsed.host));
        }
        if addrs.iter().any(|a| !is_public_ip(a.ip())) {
            return Err("Custom list host resolves to a private or local address.".into());
        }
        let target = addrs[0];
        let tcp = TcpStream::connect(target).await.map_err(|_| format!("Could not connect to {}.", parsed.host))?;
        let sni = ServerName::try_from(parsed.host.clone())
            .map_err(|_| "Custom list URL has an invalid hostname.".to_owned())?;
        let mut tls = tls_connector()
            .connect(sni, tcp)
            .await
            .map_err(|_| format!("TLS handshake with {} failed.", parsed.host))?;

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: wDNS-Everywhere/1.0\r\nAccept: text/plain, */*;q=0.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            parsed.path_and_query, parsed.host
        );
        tls.write_all(req.as_bytes()).await.map_err(|_| "Failed to send request.".to_owned())?;
        tls.flush().await.map_err(|_| "Failed to send request.".to_owned())?;

        match read_http_response(&mut tls, MAX_CUSTOM_LIST_BYTES).await? {
            HttpOutcome::Redirect(loc) => {
                current_url = resolve_redirect(&parsed, &loc)?;
                continue;
            }
            HttpOutcome::Body { content_type, bytes } => {
                if content_type.to_ascii_lowercase().starts_with("text/html") {
                    return Err(format!("{canonical} returned a web page instead of a plain-text filter list."));
                }
                if bytes.contains(&0) {
                    return Err("Custom list appears to be binary, not a plain-text filter list.".into());
                }
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let head = text.trim_start().as_bytes();
                if head.get(..15).is_some_and(|b| b.eq_ignore_ascii_case(b"<!doctype html>"))
                    || head.get(..6).is_some_and(|b| b.eq_ignore_ascii_case(b"<html>"))
                {
                    return Err("That URL returned an HTML page instead of a plain-text filter list.".into());
                }
                return Ok(text);
            }
        }
    }
    Err("Custom list redirected too many times.".into())
}
