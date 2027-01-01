//! Upstream resolution. Queries go over DNS-over-TLS to Cloudflare or Quad9,
//! through a small pool of idle TLS connections per resolver address. A test
//! address replaces that with plain UDP so the handlers can run offline.

use crate::store::UpstreamChoice;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, Semaphore};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const POOL_LIMIT: usize = 32;
const MAX_CONCURRENT: usize = 512;
const MAX_QUEUED: usize = 256;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
const TOTAL_DEADLINE: Duration = Duration::from_secs(6);
const UDP_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest UDP reply read; EDNS clients advertise 4096 bytes.
const UDP_BUF: usize = 4096;

struct Endpoint {
    addr: SocketAddr,
    sni: &'static str,
    idle: Mutex<Vec<TlsStream<TcpStream>>>,
}

impl Endpoint {
    fn new(addr: &str, sni: &'static str) -> Self {
        Self { addr: addr.parse().expect("valid upstream address"), sni, idle: Mutex::new(Vec::new()) }
    }

    async fn park(&self, stream: TlsStream<TcpStream>) {
        let mut idle = self.idle.lock().await;
        if idle.len() < POOL_LIMIT {
            idle.push(stream);
        }
    }
}

pub struct UpstreamClient {
    test_addr: Option<SocketAddr>,
    tls: TlsConnector,
    permits: Semaphore,
    queue_permits: Semaphore,
    cloudflare: [Endpoint; 2],
    quad9: [Endpoint; 2],
}

impl UpstreamClient {
    pub fn new(test_addr: Option<SocketAddr>) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring provides the default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"dot".to_vec()];
        Self {
            test_addr,
            tls: TlsConnector::from(Arc::new(config)),
            permits: Semaphore::new(MAX_CONCURRENT),
            queue_permits: Semaphore::new(MAX_CONCURRENT + MAX_QUEUED),
            cloudflare: [
                Endpoint::new("1.1.1.1:853", "cloudflare-dns.com"),
                Endpoint::new("1.0.0.1:853", "cloudflare-dns.com"),
            ],
            quad9: [Endpoint::new("9.9.9.9:853", "dns.quad9.net"), Endpoint::new("149.112.112.112:853", "dns.quad9.net")],
        }
    }

    /// Sends `query` to the chosen resolver and returns its reply. The primary
    /// address is tried first, then the secondary, under one overall deadline.
    pub async fn resolve(&self, choice: UpstreamChoice, query: &[u8]) -> Result<Vec<u8>, String> {
        if query.len() < 12 {
            return Err("query shorter than a DNS header".into());
        }
        if let Some(addr) = self.test_addr {
            return udp_exchange(addr, query).await;
        }
        let endpoints = match choice {
            UpstreamChoice::Cloudflare => &self.cloudflare,
            UpstreamChoice::Quad9 => &self.quad9,
        };
        let _queue = self
            .queue_permits
            .try_acquire()
            .map_err(|_| "upstream overloaded".to_string())?;
        let deadline = tokio::time::Instant::now() + TOTAL_DEADLINE;
        tokio::time::timeout_at(deadline, async {
            let _permit = self.permits.acquire().await.map_err(|_| "upstream closed".to_string())?;
            // A stalled pooled connection, fresh handshake and read together
            // can use at most half the remaining budget on the first address.
            let now = tokio::time::Instant::now();
            let first_deadline = now + deadline.saturating_duration_since(now) / 2;
            resolve_pair(
                self.exchange(&endpoints[0], query, first_deadline),
                self.exchange(&endpoints[1], query, deadline),
            )
            .await
        })
        .await
        .map_err(|_| "timed out".to_string())?
    }

    /// One attempt against one address. A pooled connection that fails (the
    /// server may have closed it while idle) is dropped and retried once on a
    /// fresh connection.
    async fn exchange(&self, ep: &Endpoint, query: &[u8], deadline: tokio::time::Instant) -> Result<Vec<u8>, String> {
        let pooled = ep.idle.lock().await.pop();
        if let Some(mut stream) = pooled {
            if let Ok(reply) = within(deadline, dot_exchange(&mut stream, query)).await {
                ep.park(stream).await;
                return Ok(reply);
            }
        }
        let mut stream = within(deadline, self.connect(ep)).await?;
        let reply = within(deadline, dot_exchange(&mut stream, query)).await?;
        ep.park(stream).await;
        Ok(reply)
    }

    async fn connect(&self, ep: &Endpoint) -> Result<TlsStream<TcpStream>, String> {
        let name = ServerName::try_from(ep.sni).map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect(ep.addr).await.map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        self.tls.connect(name, tcp).await.map_err(|e| e.to_string())
    }
}

/// Retry transport errors and DNS SERVFAIL/REFUSED on the chosen provider's
/// other address only, except when SERVFAIL already carries a DNSSEC failure
/// Extended DNS Error (RFC 8914 info-codes 6..=12).
async fn resolve_pair(
    primary: impl Future<Output = Result<Vec<u8>, String>>,
    secondary: impl Future<Output = Result<Vec<u8>, String>>,
) -> Result<Vec<u8>, String> {
    match primary.await {
        Ok(reply) if !matches!(reply[3] & 0x0f, 2 | 5) => Ok(reply),
        Ok(reply) if (reply[3] & 0x0f) == 2 && is_dnssec_failure_ede(&reply) => Ok(reply),
        _ => secondary.await,
    }
}

/// True when a DNS wire response carries an OPT Extended DNS Error (code 15)
/// indicating an authoritative DNSSEC validation failure (RFC 8914 codes 6..=12).
fn is_dnssec_failure_ede(wire: &[u8]) -> bool {
    if wire.len() < 12 {
        return false;
    }
    let qd = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let an = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let ns = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    let ar = u16::from_be_bytes([wire[10], wire[11]]) as usize;
    if ar == 0 {
        return false;
    }
    let skip_name = |mut i: usize| -> Option<usize> {
        let mut steps = 0;
        loop {
            let b = *wire.get(i)?;
            if b == 0 {
                return Some(i + 1);
            }
            if b & 0xc0 == 0xc0 {
                return (i + 2 <= wire.len()).then_some(i + 2);
            }
            if b & 0xc0 != 0 || steps > 128 {
                return None;
            }
            i += 1 + usize::from(b);
            steps += 1;
        }
    };
    let mut at = 12usize;
    for _ in 0..qd {
        let Some(next) = skip_name(at).and_then(|n| n.checked_add(4)) else { return false };
        at = next;
        if at > wire.len() {
            return false;
        }
    }
    for _ in 0..(an + ns) {
        let Some(hdr) = skip_name(at) else { return false };
        let (Some(&l0), Some(&l1)) = (wire.get(hdr + 8), wire.get(hdr + 9)) else { return false };
        let rdlen = usize::from(u16::from_be_bytes([l0, l1]));
        at = hdr + 10 + rdlen;
        if at > wire.len() {
            return false;
        }
    }
    for _ in 0..ar {
        let Some(hdr) = skip_name(at) else { return false };
        let Some(&t0) = wire.get(hdr) else { return false };
        let Some(&t1) = wire.get(hdr + 1) else { return false };
        let Some(&l0) = wire.get(hdr + 8) else { return false };
        let Some(&l1) = wire.get(hdr + 9) else { return false };
        let rtype = u16::from_be_bytes([t0, t1]);
        let rdlen = usize::from(u16::from_be_bytes([l0, l1]));
        let mut opt_at = hdr + 10;
        let opt_end = opt_at + rdlen;
        if opt_end > wire.len() {
            return false;
        }
        if rtype == 41 {
            while opt_at + 4 <= opt_end {
                let code = u16::from_be_bytes([wire[opt_at], wire[opt_at + 1]]);
                let olen = usize::from(u16::from_be_bytes([wire[opt_at + 2], wire[opt_at + 3]]));
                let next = opt_at + 4 + olen;
                if next > opt_end {
                    return false;
                }
                if code == 15 && olen >= 2 {
                    let info_code = u16::from_be_bytes([wire[opt_at + 4], wire[opt_at + 5]]);
                    if (6..=12).contains(&info_code) {
                        return true;
                    }
                }
                opt_at = next;
            }
        }
        at = opt_end;
    }
    false
}

async fn within<T>(deadline: tokio::time::Instant, fut: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    let cap = (tokio::time::Instant::now() + ATTEMPT_TIMEOUT).min(deadline);
    tokio::time::timeout_at(cap, fut).await.map_err(|_| "timed out".to_string())?
}

/// Writes one length-prefixed query and reads one length-prefixed reply (RFC 7858).
async fn dot_exchange<S>(stream: &mut S, query: &[u8]) -> Result<Vec<u8>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len()).map_err(|_| "query too long".to_string())?;
    if query.len() <= 4096 {
        let mut framed = [0u8; 4098];
        framed[..2].copy_from_slice(&len.to_be_bytes());
        framed[2..2 + query.len()].copy_from_slice(query);
        stream.write_all(&framed[..2 + query.len()]).await.map_err(|e| e.to_string())?;
    } else {
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(query);
        stream.write_all(&framed).await.map_err(|e| e.to_string())?;
    }
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).await.map_err(|e| e.to_string())?;
    let mut reply = vec![0u8; u16::from_be_bytes(prefix) as usize];
    stream.read_exact(&mut reply).await.map_err(|e| e.to_string())?;
    check_response(&reply, query)?;
    Ok(reply)
}

async fn udp_exchange(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    // A connected socket only receives datagrams from `addr`.
    socket.connect(addr).await.map_err(|e| e.to_string())?;
    socket.send(query).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; UDP_BUF];
    let n = tokio::time::timeout(UDP_TIMEOUT, socket.recv(&mut buf))
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| e.to_string())?;
    buf.truncate(n);
    check_response(&buf, query)?;
    Ok(buf)
}

/// A reply must hold a DNS header and carry the query's transaction ID.
fn check_response(reply: &[u8], query: &[u8]) -> Result<(), String> {
    if reply.len() < 12 {
        return Err("reply shorter than a DNS header".into());
    }
    if reply[2] & 0x80 == 0 {
        return Err("upstream returned a query".into());
    }
    if reply.get(0..2) != query.get(0..2) {
        return Err("reply transaction ID does not match the query".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use tokio::net::UdpSocket as TestUdp;
    use wdns_core::dns::query;

    /// `query` turned into a reply: QR set, nothing else changed.
    fn reply_to(q: &[u8]) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2] |= 0x80;
        r
    }

    #[tokio::test]
    async fn only_transport_failures_servfail_and_refused_try_the_other_address() {
        let q = query(7, "example.com", 1);
        let good = reply_to(&q);
        for rcode in [0, 1, 2, 3, 5] {
            let mut reply = good.clone();
            reply[3] |= rcode;
            let result = resolve_pair(async { Ok(reply.clone()) }, async {
                assert!(matches!(rcode, 2 | 5));
                Ok(good.clone())
            }).await.unwrap();
            assert_eq!(result, if matches!(rcode, 2 | 5) { good.clone() } else { reply });
        }
        for failure in ["timed out", "TLS failure", "connection refused"] {
            let result = resolve_pair(async { Err(failure.into()) }, async { Ok(good.clone()) }).await;
            assert_eq!(result.unwrap(), good);
        }
        assert!(resolve_pair(async { Err("a".into()) }, async { Err("b".into()) }).await.is_err());
    }

    #[test]
    fn replies_must_match_the_query_id() {
        let q = query(0x1234, "example.com", 1);
        assert!(check_response(&reply_to(&q), &q).is_ok());
        let mut other = reply_to(&q);
        other[1] ^= 1;
        assert!(check_response(&other, &q).unwrap_err().contains("transaction ID"));
        assert!(check_response(&[0x12, 0x34, 0x80], &q).unwrap_err().contains("shorter"));
    }

    #[tokio::test]
    async fn udp_test_address_returns_the_matching_reply() {
        let mock = TestUdp::bind("127.0.0.1:0").await.unwrap();
        let addr = mock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = mock.recv_from(&mut buf).await.unwrap();
            mock.send_to(&reply_to(&buf[..n]), peer).await.unwrap();
        });

        let client = UpstreamClient::new(Some(addr));
        let q = query(0xbeef, "example.com", 1);
        let r = client.resolve(UpstreamChoice::Cloudflare, &q).await.unwrap();
        assert_eq!(&r[0..2], &[0xbe, 0xef]);
        assert_eq!(r[2] & 0x80, 0x80);
    }

    #[tokio::test]
    async fn udp_test_address_rejects_a_mismatched_txid() {
        let mock = TestUdp::bind("127.0.0.1:0").await.unwrap();
        let addr = mock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = mock.recv_from(&mut buf).await.unwrap();
            let mut bad = reply_to(&buf[..n]);
            bad[1] ^= 0xff;
            mock.send_to(&bad, peer).await.unwrap();
        });

        let client = UpstreamClient::new(Some(addr));
        let err = client.resolve(UpstreamChoice::Quad9, &query(7, "example.com", 1)).await.unwrap_err();
        assert!(err.contains("transaction ID"), "{err}");
    }

    #[tokio::test]
    async fn udp_test_address_times_out_when_silent() {
        let mock = TestUdp::bind("127.0.0.1:0").await.unwrap();
        let addr = mock.local_addr().unwrap();
        let client = UpstreamClient::new(Some(addr));
        let err = client.resolve(UpstreamChoice::Cloudflare, &query(9, "example.com", 1)).await.unwrap_err();
        assert_eq!(err, "timed out");
        drop(mock);
    }

    #[tokio::test]
    async fn dot_framing_round_trips_over_a_stream() {
        let (mut client, mut server) = duplex(4096);
        let q = query(0x0042, "example.com", 1);
        let expected_query = q.clone();
        let answer = reply_to(&q);
        let server_answer = answer.clone();
        tokio::spawn(async move {
            let mut prefix = [0u8; 2];
            server.read_exact(&mut prefix).await.unwrap();
            let mut got = vec![0u8; u16::from_be_bytes(prefix) as usize];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected_query);
            server.write_all(&(server_answer.len() as u16).to_be_bytes()).await.unwrap();
            server.write_all(&server_answer).await.unwrap();
        });
        assert_eq!(dot_exchange(&mut client, &q).await.unwrap(), answer);
    }

    #[tokio::test]
    async fn dot_exchange_fails_on_a_closed_stream() {
        // What a stale pooled connection looks like: the peer is gone.
        let (mut client, server) = duplex(4096);
        drop(server);
        let err = dot_exchange(&mut client, &query(3, "example.com", 1)).await.unwrap_err();
        assert!(!err.is_empty());
    }

    #[tokio::test]
    async fn dot_exchange_rejects_a_reply_with_the_wrong_id() {
        let (mut client, mut server) = duplex(4096);
        let q = query(0x0100, "example.com", 1);
        let mut wrong = reply_to(&q);
        wrong[0] ^= 0xff;
        tokio::spawn(async move {
            let mut sink = vec![0u8; 2 + q.len()];
            server.read_exact(&mut sink).await.unwrap();
            server.write_all(&(wrong.len() as u16).to_be_bytes()).await.unwrap();
            server.write_all(&wrong).await.unwrap();
        });
        let err = dot_exchange(&mut client, &query(0x0100, "example.com", 1)).await.unwrap_err();
        assert!(err.contains("transaction ID"), "{err}");
    }

    #[test]
    fn constructs_both_resolvers_without_network() {
        let client = UpstreamClient::new(None);
        assert_eq!(client.tls.config().alpn_protocols, vec![b"dot".to_vec()]);
        assert_eq!(client.cloudflare[0].addr, "1.1.1.1:853".parse().unwrap());
        assert_eq!(client.quad9[1].addr, "149.112.112.112:853".parse().unwrap());
        assert_eq!(client.quad9[0].sni, "dns.quad9.net");
        assert_eq!(client.queue_permits.available_permits(), MAX_CONCURRENT + MAX_QUEUED);
    }

    #[tokio::test]
    async fn resolve_fails_fast_when_queue_is_full() {
        let client = UpstreamClient::new(None);
        let _held = client.queue_permits.acquire_many((MAX_CONCURRENT + MAX_QUEUED) as u32).await.unwrap();
        let err = client.resolve(UpstreamChoice::Cloudflare, &query(1, "example.com", 1)).await.unwrap_err();
        assert_eq!(err, "upstream overloaded");
    }

    #[tokio::test]
    async fn resolve_pair_skips_retry_for_dnssec_ede_servfail() {
        let mut bogus = reply_to(&query(5, "bad.dnssec.example", 1));
        bogus[3] = (bogus[3] & 0xf0) | 2; // SERVFAIL
        bogus[11] = 1; // 1 additional OPT record
        // OPT with EDE (code 15) info-code 6 (DNSSEC Bogus)
        bogus.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 6, 0, 15, 0, 2, 0, 6]);
        assert!(is_dnssec_failure_ede(&bogus));

        let mut secondary_called = false;
        let result = resolve_pair(async { Ok(bogus.clone()) }, async {
            secondary_called = true;
            Ok(reply_to(&query(5, "bad.dnssec.example", 1)))
        })
        .await
        .unwrap();
        assert!(!secondary_called, "DNSSEC EDE SERVFAIL should not retry secondary");
        assert_eq!(result, bogus);
    }
}
