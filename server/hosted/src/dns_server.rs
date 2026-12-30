//! DNS listeners. Plain UDP and TCP answer only addresses a profile has linked,
//! and every other sender gets no reply, so the port can't serve as an open
//! resolver. DNS over TLS names its profile in the SNI and needs no link.

use crate::engine::{Engine, QueryOutcome};
use crate::mobileconfig::sanitize_device_label;
use crate::ratelimit::RateLimiter;
use crate::store::{is_valid_profile_id, Store};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use rustls::ServerConfig;
use std::fs;
use std::future::Future;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

/// Largest DNS message the front ends read or send.
pub const MAX_MESSAGE: usize = 4096;
const MIN_MESSAGE: usize = 12;
/// EDNS0 safe MTU cap for UDP replies to limit amplification.
pub const MAX_UDP_REPLY: usize = 1232;
const MAX_CONCURRENT_CONNS: usize = 2048;
const MAX_CONNS_PER_IP: usize = 32;
const MAX_UDP_INFLIGHT: usize = 4096;
const MAX_INFLIGHT_PER_CONN: usize = 32;
/// Device label for queries that arrive on a linked address.
const LINKED_DEVICE: &str = "linked-ip";
const TCP_IDLE: Duration = Duration::from_secs(15);
const TCP_MAX_QUERIES: usize = 100;
const DOT_IDLE: Duration = Duration::from_secs(30);
const DOT_MAX_QUERIES: usize = 200;
const DOT_HANDSHAKE: Duration = Duration::from_secs(5);
/// Once the 2-byte length prefix arrives, the rest of a <=4 KiB frame must follow promptly.
const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause after a failed accept or receive, so a full descriptor table can't spin the loop.
const ERROR_BACKOFF: Duration = Duration::from_millis(10);

#[derive(Default)]
struct ConnTracker {
    active: DashMap<IpAddr, usize>,
}

struct ConnGuard {
    tracker: Arc<ConnTracker>,
    ip: IpAddr,
}

impl ConnTracker {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr, limit: usize) -> Option<ConnGuard> {
        let mut count = self.active.entry(ip).or_insert(0);
        if *count >= limit {
            return None;
        }
        *count += 1;
        drop(count);
        Some(ConnGuard { tracker: self.clone(), ip })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(mut count) = self.tracker.active.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                drop(count);
                self.tracker.active.remove_if(&self.ip, |_, v| *v == 0);
            }
        }
    }
}

/// Reads a PEM certificate chain and private key and builds the DoT server config.
pub fn load_tls_config(cert_path: &Path, key_path: &Path) -> Result<ServerConfig, String> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let read = |path: &Path| fs::read(path).map_err(|e| format!("{}: {e}", path.display()));

    let cert_pem = read(cert_path)?;
    let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|e| format!("{}: {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificates found", cert_path.display()));
    }

    let key_pem = read(key_path)?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .map_err(|e| format!("{}: {e}", key_path.display()))?
        .ok_or_else(|| format!("{}: no private key found", key_path.display()))?;

    let mut config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| builder.with_no_client_auth().with_single_cert(certs, key))
        .map_err(|e| e.to_string())?;
    config.alpn_protocols = vec![b"dot".to_vec()];
    Ok(config)
}

/// The profile and optional device a DoT server name names, as `[device-]id.{dns_host}`.
/// The device is everything before the last hyphen and the id is what follows it.
pub fn parse_sni(sni: &str, dns_host: &str) -> Option<(String, Option<String>)> {
    let sni = sni.strip_suffix('.').unwrap_or(sni);
    let suffix = format!(".{dns_host}");
    let cut = sni.len().checked_sub(suffix.len())?;
    let (label, tail) = (sni.get(..cut)?, sni.get(cut..)?);
    if !tail.eq_ignore_ascii_case(&suffix) || label.is_empty() || label.contains('.') {
        return None;
    }
    let label = label.to_ascii_lowercase();
    let (device, id) = match label.rsplit_once('-') {
        Some((device, id)) => (sanitize_device_label(device), id),
        None => (None, label.as_str()),
    };
    is_valid_profile_id(id).then(|| (id.to_owned(), device))
}

/// The reply to one query, or None when the engine sends nothing back.
async fn reply(
    engine: &Engine,
    profile: &str,
    device: Option<&str>,
    transport: &'static str,
    query: &[u8],
    linked_ip: Option<IpAddr>,
) -> Option<Vec<u8>> {
    match engine.handle_from(profile, device, transport, query, linked_ip).await {
        QueryOutcome::Response(bytes) if !bytes.is_empty() => Some(bytes),
        _ => None,
    }
}

/// Answers UDP queries from linked addresses. Unlinked and rate-limited senders
/// are dropped before any work is spawned.
pub async fn serve_udp(socket: UdpSocket, store: Arc<Store>, engine: Arc<Engine>, limiter: Arc<RateLimiter>) {
    serve_udp_until(socket, store, engine, limiter, std::future::pending()).await;
}

/// Same as [`serve_udp`], stopping cleanly when `shutdown` completes.
pub async fn serve_udp_until(
    socket: UdpSocket,
    store: Arc<Store>,
    engine: Arc<Engine>,
    limiter: Arc<RateLimiter>,
    shutdown: impl Future<Output = ()>,
) {
    let socket = Arc::new(socket);
    let inflight = Arc::new(Semaphore::new(MAX_UDP_INFLIGHT));
    let mut buf = [0u8; MAX_MESSAGE];
    tokio::pin!(shutdown);
    loop {
        let recv = tokio::select! {
            biased;
            () = &mut shutdown => break,
            res = socket.recv_from(&mut buf) => res,
        };
        let Ok((len, peer)) = recv else {
            tokio::time::sleep(ERROR_BACKOFF).await;
            continue;
        };
        if len < MIN_MESSAGE || engine.blocked_cidrs.load().contains(peer.ip()) {
            continue;
        }
        let Some(profile) = store.profile_for_ip(peer.ip()) else {
            continue;
        };
        if !limiter.allow(peer.ip()) || !engine.allow_profile_client(&profile, Some(peer.ip())) {
            continue;
        }
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            continue;
        };
        let query = buf[..len].to_vec();
        let (socket, engine) = (socket.clone(), engine.clone());
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(answer) = reply(&engine, &profile, Some(LINKED_DEVICE), "UDP", &query, Some(peer.ip())).await {
                let max_udp = wdns_core::dns::edns_info(&query).0.min(MAX_UDP_REPLY);
                let out = wdns_core::dns::truncate_udp(&query, answer, max_udp);
                let _ = socket.send_to(&out, peer).await;
            }
        });
    }
}

/// Answers TCP queries from linked addresses. An unlinked peer's socket is closed
/// without a byte sent.
pub async fn serve_tcp(listener: TcpListener, store: Arc<Store>, engine: Arc<Engine>, limiter: Arc<RateLimiter>) {
    serve_tcp_until(listener, store, engine, limiter, std::future::pending()).await;
}

/// Same as [`serve_tcp`], stopping accept cleanly when `shutdown` completes.
pub async fn serve_tcp_until(
    listener: TcpListener,
    store: Arc<Store>,
    engine: Arc<Engine>,
    limiter: Arc<RateLimiter>,
    shutdown: impl Future<Output = ()>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let per_ip = Arc::new(ConnTracker::default());
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            biased;
            () = &mut shutdown => break,
            res = listener.accept() => res,
        };
        let Ok((stream, peer)) = accepted else {
            tokio::time::sleep(ERROR_BACKOFF).await;
            continue;
        };
        if engine.blocked_cidrs.load().contains(peer.ip()) || store.profile_for_ip(peer.ip()).is_none() || !limiter.allow(peer.ip()) {
            continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let Some(ip_guard) = per_ip.try_acquire(peer.ip(), MAX_CONNS_PER_IP) else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let (store, engine, limiter) = (store.clone(), engine.clone(), limiter.clone());
        tokio::spawn(async move {
            let (_permit, _ip_guard) = (permit, ip_guard);
            let ip = peer.ip();
            serve_frames(stream, TCP_IDLE, TCP_MAX_QUERIES, move |query| {
                let (store, engine, limiter) = (store.clone(), engine.clone(), limiter.clone());
                async move {
                    let profile = store.profile_for_ip(ip)?;
                    if engine.blocked_cidrs.load().contains(ip) || !limiter.allow(ip) || !engine.allow_profile_client(&profile, Some(ip)) {
                        return None;
                    }
                    reply(&engine, &profile, Some(LINKED_DEVICE), "TCP", &query, Some(ip)).await
                }
            })
            .await;
        });
    }
}

/// Answers DNS over TLS. The TLS certificate is read on each accept, so a SIGHUP
/// reload applies to new connections.
pub async fn serve_dot(
    listener: TcpListener,
    tls: Arc<ArcSwap<ServerConfig>>,
    dns_host: String,
    engine: Arc<Engine>,
    limiter: Arc<RateLimiter>,
) {
    serve_dot_until(listener, tls, dns_host, engine, limiter, std::future::pending()).await;
}

/// Same as [`serve_dot`], stopping accept cleanly when `shutdown` completes.
pub async fn serve_dot_until(
    listener: TcpListener,
    tls: Arc<ArcSwap<ServerConfig>>,
    dns_host: String,
    engine: Arc<Engine>,
    limiter: Arc<RateLimiter>,
    shutdown: impl Future<Output = ()>,
) {
    let dns_host = Arc::new(dns_host);
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let per_ip = Arc::new(ConnTracker::default());
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            biased;
            () = &mut shutdown => break,
            res = listener.accept() => res,
        };
        let Ok((tcp, peer)) = accepted else {
            tokio::time::sleep(ERROR_BACKOFF).await;
            continue;
        };
        // Pre-TLS rate limit, global cap, and per-IP cap prevent slowloris / handshake floods.
        if engine.blocked_cidrs.load().contains(peer.ip()) || !limiter.allow(peer.ip()) {
            continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let Some(ip_guard) = per_ip.try_acquire(peer.ip(), MAX_CONNS_PER_IP) else {
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = TlsAcceptor::from(tls.load_full());
        let (dns_host, engine, limiter) = (dns_host.clone(), engine.clone(), limiter.clone());
        tokio::spawn(async move {
            let (_permit, _ip_guard) = (permit, ip_guard);
            let Ok(Ok(stream)) = timeout(DOT_HANDSHAKE, acceptor.accept(tcp)).await else {
                return;
            };
            let Some((profile, device)) = stream.get_ref().1.server_name().and_then(|sni| parse_sni(sni, &dns_host))
            else {
                return;
            };
            // Drop unknown profile SNIs immediately before starting frame loops.
            if !engine.has_profile(&profile) {
                return;
            }
            let ip = peer.ip();
            let profile = Arc::new(profile);
            let device = device.map(Arc::new);
            serve_frames(stream, DOT_IDLE, DOT_MAX_QUERIES, move |query| {
                let (engine, limiter, profile, device) =
                    (engine.clone(), limiter.clone(), profile.clone(), device.clone());
                async move {
                    if engine.blocked_cidrs.load().contains(ip) || !limiter.allow(ip) || !engine.allow_profile_client(&profile, Some(ip)) {
                        return None;
                    }
                    reply(&engine, &profile, device.as_deref().map(String::as_str), "DoT", &query, None).await
                }
            })
            .await;
        });
    }
}

/// Serves RFC 1035 length-prefixed queries with full pipelining (up to
/// `MAX_INFLIGHT_PER_CONN` concurrent queries per connection) so DoT/TCP
/// clients never suffer head-of-line blocking.
async fn serve_frames<S, F, Fut>(stream: S, idle: Duration, max_queries: usize, mut answer: F)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(MAX_INFLIGHT_PER_CONN);
    let write_task = tokio::spawn(async move {
        while let Some(resp) = rx.recv().await {
            let Ok(len) = u16::try_from(resp.len()) else {
                break;
            };
            let mut framed = Vec::with_capacity(2 + resp.len());
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(&resp);
            if !matches!(timeout(idle, writer.write_all(&framed)).await, Ok(Ok(()))) {
                break;
            }
        }
    });
    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_PER_CONN));
    for _ in 0..max_queries {
        if tx.is_closed() {
            break;
        }
        let Some(query) = read_frame(&mut reader, idle).await else {
            break;
        };
        let Ok(slot) = inflight.clone().acquire_owned().await else {
            break;
        };
        let tx = tx.clone();
        let fut = answer(query);
        tokio::spawn(async move {
            let _slot = slot;
            if let Some(resp) = fut.await {
                let _ = tx.send(resp).await;
            }
        });
    }
    drop(tx);
    let _ = write_task.await;
}

async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S, idle: Duration) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    timeout(idle, stream.read_exact(&mut len)).await.ok()?.ok()?;
    let n = usize::from(u16::from_be_bytes(len));
    if !(MIN_MESSAGE..=MAX_MESSAGE).contains(&n) {
        return None;
    }
    let mut query = vec![0u8; n];
    timeout(FRAME_READ_TIMEOUT, stream.read_exact(&mut query)).await.ok()?.ok()?;
    Some(query)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn sni_names_carry_the_profile_and_an_optional_device() {
        let host = "d.wdns.app";
        assert_eq!(parse_sni("a7k9m2.d.wdns.app", host), Some(("a7k9m2".into(), None)));
        assert_eq!(
            parse_sni("Living-Room-TV-a7k9m2.D.WDNS.APP.", host),
            Some(("a7k9m2".into(), Some("living-room-tv".into())))
        );
        assert_eq!(parse_sni("a7k9m2.other.app", host), None);
        assert_eq!(parse_sni("x.a7k9m2.d.wdns.app", host), None, "nested labels are refused");
        assert_eq!(parse_sni("bad!id.d.wdns.app", host), None);
        assert_eq!(parse_sni("tv-ab.d.wdns.app", host), None, "the id must be a valid profile id");
        assert_eq!(parse_sni("d.wdns.app", host), None);
        assert_eq!(parse_sni(".d.wdns.app", host), None);
    }

    #[test]
    fn tls_config_needs_a_readable_cert_and_key() {
        assert!(load_tls_config(Path::new("/nonexistent/cert.pem"), Path::new("/nonexistent/key.pem")).is_err());
    }

    #[test]
    fn tls_config_advertises_dot_alpn() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("fullchain.pem");
        let key = dir.path().join("privkey.pem");
        let ok = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-days", "1", "-subj", "/CN=*.d.wdns.app",
                "-keyout", key.to_str().unwrap(),
                "-out", cert.to_str().unwrap(),
            ])
            .stderr(std::process::Stdio::null())
            .status()
            .expect("openssl is required to generate test cert")
            .success();
        assert!(ok, "openssl failed to generate self-signed cert");
        let config = load_tls_config(&cert, &key).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"dot".to_vec()]);
    }

    #[test]
    fn conn_tracker_enforces_per_ip_limit_and_cleans_up() {
        let tracker = Arc::new(ConnTracker::default());
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let g1 = tracker.try_acquire(a, 2).unwrap();
        let g2 = tracker.try_acquire(a, 2).unwrap();
        assert!(tracker.try_acquire(a, 2).is_none());
        let _gb = tracker.try_acquire(b, 2).unwrap();
        drop(g1);
        let g3 = tracker.try_acquire(a, 2).unwrap();
        drop((g2, g3, _gb));
        assert!(tracker.active.is_empty());
    }

    #[tokio::test]
    async fn read_frame_rejects_runt_and_oversized_frames() {
        let mut runt = std::io::Cursor::new([0u8, 4, 1, 2, 3, 4]);
        assert!(read_frame(&mut runt, Duration::from_secs(1)).await.is_none());

        let mut huge = std::io::Cursor::new((MAX_MESSAGE as u16 + 1).to_be_bytes());
        assert!(read_frame(&mut huge, Duration::from_secs(1)).await.is_none());

        let mut ok_bytes = 12u16.to_be_bytes().to_vec();
        ok_bytes.extend_from_slice(&[0u8; 12]);
        let mut ok = std::io::Cursor::new(ok_bytes);
        assert_eq!(read_frame(&mut ok, Duration::from_secs(1)).await.unwrap().len(), 12);
    }
}
