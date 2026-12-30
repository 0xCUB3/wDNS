//! Asking the resolver the user chose: DNS over HTTPS, DNS over TLS or
//! plain DNS, with the same health rule as the Mac (policy::Health): an
//! encrypted failure answers SERVFAIL, and only the "System" fallback the
//! user picked sends lookups to plaintext DNS while encrypted DNS is down.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wdns_core::policy::{Fallback, Health, Route, Upstream as Kind};
use wdns_core::settings::{self, Resolver, Settings};

const TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_MAX: Duration = Duration::from_secs(20);
const CAPTIVE_HOSTS: &[&str] = &[
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "msftconnecttest.com",
    "www.msftconnecttest.com",
    "nmcheck.gnome.org",
    "detectportal.firefox.com",
];

type Conn = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

pub struct Upstream {
    health: Mutex<Health>,
    applied: Mutex<Option<(Resolver, settings::Fallback)>>,
    tls: Arc<rustls::ClientConfig>,
    system: Mutex<Vec<SocketAddr>>,
    /// The resolver's address, looked up with the network's DNS: asking
    /// the system would come back to wDNS itself.
    addresses: Mutex<HashMap<String, (SocketAddr, Instant)>>,
    /// Open connections to reuse, by SNI host, port and optional pinned IP, with last-used timestamp.
    idle: Mutex<HashMap<(String, u16, Option<IpAddr>), Vec<(Conn, Instant)>>>,
    last_err_log: Mutex<Option<Instant>>,
}

impl Upstream {
    /// `system`: the servers the network gave before wDNS took over.
    pub fn new(system: Vec<SocketAddr>) -> Upstream {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Upstream {
            health: Mutex::new(Health::new(3)),
            applied: Mutex::new(None),
            tls: Arc::new(tls),
            system: Mutex::new(system),
            // Quad9's own address, so choosing Quad9 never needs a lookup.
            addresses: Mutex::new(HashMap::from([(
                "dns.quad9.net".to_string(),
                (SocketAddr::from(([9, 9, 9, 9], 853)), Instant::now() + Duration::from_secs(100 * 365 * 86_400)),
            )])),
            idle: Mutex::new(HashMap::new()),
            last_err_log: Mutex::new(None),
        }
    }

    /// Drops pooled TLS connections and cached bootstrap addresses (called on
    /// network changes even when the router DNS IP stays the same, e.g. 192.168.1.1).
    pub fn reset_connections(&self) {
        self.idle.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.addresses.lock().unwrap_or_else(|e| e.into_inner()).retain(|host, _| host == "dns.quad9.net");
    }

    /// The device moved to another network: update system DNS servers and drop
    /// stale sockets/addresses.
    pub fn set_system(&self, servers: Vec<SocketAddr>) {
        let mut system = self.system.lock().unwrap_or_else(|e| e.into_inner());
        *system = servers;
        drop(system);
        self.reset_connections();
    }

    fn system(&self) -> Vec<SocketAddr> {
        self.system.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn health(&self) -> Health {
        *self.health.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Tells the health rule about the user's choices when they change.
    pub fn configure(&self, s: &Settings) {
        let mut applied = self.applied.lock().unwrap_or_else(|e| e.into_inner());
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        let previous = applied.clone();
        if previous.as_ref().map(|p| &p.0) != Some(&s.resolver) {
            let plain = matches!(s.resolver, Resolver::Plain { .. } | Resolver::System {});
            health.set_upstream(if plain { Kind::System } else { Kind::Encrypted });
        }
        if previous.as_ref().map(|p| p.1) != Some(s.fallback) {
            health.set_fallback(if s.fallback == settings::Fallback::System { Fallback::System } else { Fallback::Refuse });
        }
        *applied = Some((s.resolver.clone(), s.fallback));
    }

    /// Periodically probes encrypted DNS while degraded so plaintext fallback
    /// can never stick permanently after a brief outage.
    pub fn probe_if_needed(&self, s: &Settings) {
        if !self.health().needs_probe() {
            return;
        }
        let q = wdns_core::dns::query(0x7770, "cloudflare.com", wdns_core::dns::TYPE_A);
        if self.resolve_encrypted(s, &q).is_ok() {
            self.health.lock().unwrap_or_else(|e| e.into_inner()).doh_ok();
        }
    }

    fn resolve_encrypted(&self, s: &Settings, query: &[u8]) -> Result<Vec<u8>, String> {
        match &s.resolver {
            Resolver::Tls { server } => self.dot(server, query),
            Resolver::Quad9 {} => self.dot("dns.quad9.net", query),
            other => match other.doh_url() {
                Some(url) => self.doh(url, query).or_else(|e| match secondary_doh(url) {
                    Some(backup) => self.doh(backup, query),
                    None => Err(e),
                }),
                None => Err("no encrypted resolver".into()),
            },
        }
    }

    /// The response and whether the network's own plaintext resolver answered
    /// (`split = true`, so local LAN/intranet answers aren't flagged as rebinding).
    pub fn resolve(&self, s: &Settings, query: &[u8], qname: Option<&str>) -> Option<(Vec<u8>, bool)> {
        let h = self.health();
        // While encrypted DNS is degraded under Refuse, still let OS captive-portal
        // check hosts use system DNS so hotel/airplane sign-in prompts can open.
        let captive_bypass = h.degraded && qname.is_some_and(|n| CAPTIVE_HOSTS.contains(&n));
        if h.route == Route::Plaintext || captive_bypass {
            let resp = match &s.resolver {
                Resolver::Plain { server } if !captive_bypass => {
                    crate::paths::parse_server(server, 53).and_then(|a| plain(query, &[a]))
                }
                _ => plain(query, &self.system()),
            }?;
            return Some((resp, true));
        }
        let result = self.resolve_encrypted(s, query);
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok(response) => {
                health.doh_ok();
                Some((response, false))
            }
            Err(e) => {
                let mut last = self.last_err_log.lock().unwrap_or_else(|e| e.into_inner());
                if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
                    eprintln!("encrypted DNS failed: {e}");
                    *last = Some(Instant::now());
                }
                health.doh_fail();
                None
            }
        }
    }

    /// DNS over HTTPS: an HTTP/1.1 POST on a kept-alive TLS connection.
    fn doh(&self, url: &str, query: &[u8]) -> Result<Vec<u8>, String> {
        let rest = url.strip_prefix("https://").ok_or("not an https address")?;
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let path = if path.is_empty() { "/" } else { path };
        let (host, port) = split_port(authority, 443);
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: wDNS\r\nContent-Type: application/dns-message\r\n\
             Accept: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            query.len()
        );
        self.exchange(&host, port, None, |conn| {
            let mut message = request.clone().into_bytes();
            message.extend_from_slice(query);
            conn.write_all(&message).map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(conn);
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| e.to_string())?;
            let status = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let (mut length, mut close, mut chunked) = (None, false, false);
            loop {
                line.clear();
                reader.read_line(&mut line).map_err(|e| e.to_string())?;
                let header = line.trim_end();
                if header.is_empty() {
                    break;
                }
                if let Some((k, v)) = header.split_once(':') {
                    let v = v.trim().to_ascii_lowercase();
                    match k.trim().to_ascii_lowercase().as_str() {
                        "content-length" => length = v.parse::<usize>().ok(),
                        "connection" => close |= v == "close",
                        "transfer-encoding" => chunked |= v.contains("chunked"),
                        _ => {}
                    }
                }
            }
            if status == "505" {
                return Err("this server takes only HTTP/2. Use its DNS over TLS address (tls://host) instead.".into());
            }
            if status != "200" {
                return Err(format!("HTTP {status}"));
            }
            let mut body = vec![];
            if chunked {
                // Chunks of hex length, then CRLF, until a zero-length one.
                loop {
                    line.clear();
                    reader.read_line(&mut line).map_err(|e| e.to_string())?;
                    let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                        .map_err(|_| "bad chunk")?;
                    if size > 65_535 || body.len().saturating_add(size) > 65_535 {
                        return Err("response too large".into());
                    }
                    let mut chunk = vec![0u8; size + 2];
                    reader.read_exact(&mut chunk).map_err(|e| e.to_string())?;
                    if size == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..size]);
                }
            } else {
                let length = length.filter(|&n| n <= 65_535).ok_or("no usable Content-Length")?;
                body.resize(length, 0);
                reader.read_exact(&mut body).map_err(|e| e.to_string())?;
            }
            Ok((body, !close))
        })
    }

    /// DNS over TLS: two length bytes, then the message.
    fn dot(&self, server: &str, query: &[u8]) -> Result<Vec<u8>, String> {
        let (host, port) = split_port(server, 853);
        if port == 853 && (host.eq_ignore_ascii_case("dns.quad9.net") || host == "9.9.9.9") {
            return self
                .dot_at("dns.quad9.net", 853, Some(IpAddr::from([9, 9, 9, 9])), query)
                .or_else(|_| self.dot_at("dns.quad9.net", 853, Some(IpAddr::from([149, 112, 112, 112])), query));
        }
        self.dot_at(&host, port, None, query)
    }

    fn dot_at(&self, sni: &str, port: u16, ip: Option<IpAddr>, query: &[u8]) -> Result<Vec<u8>, String> {
        self.exchange(sni, port, ip, |conn| {
            let mut message = (query.len() as u16).to_be_bytes().to_vec();
            message.extend_from_slice(query);
            conn.write_all(&message).map_err(|e| e.to_string())?;
            let mut len = [0u8; 2];
            conn.read_exact(&mut len).map_err(|e| e.to_string())?;
            let mut response = vec![0u8; u16::from_be_bytes(len) as usize];
            conn.read_exact(&mut response).map_err(|e| e.to_string())?;
            Ok((response, true))
        })
    }

    /// Runs `talk` on an open connection to `sni` (optionally pinned to `ip`),
    /// or a new one; a reused connection that fails is replaced once. `talk`
    /// says whether the connection can be kept.
    fn exchange(
        &self,
        sni: &str,
        port: u16,
        ip: Option<IpAddr>,
        talk: impl Fn(&mut Conn) -> Result<(Vec<u8>, bool), String>,
    ) -> Result<Vec<u8>, String> {
        let key = (sni.to_string(), port, ip);
        let reused = {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            idle.get_mut(&key).and_then(|pool| {
                while let Some((conn, used)) = pool.pop() {
                    if used.elapsed() <= IDLE_MAX {
                        return Some(conn);
                    }
                }
                None
            })
        };
        let (mut conn, fresh) = match reused {
            Some(conn) => {
                conn.sock.set_read_timeout(Some(Duration::from_secs(2))).ok();
                (conn, false)
            }
            None => (self.connect(sni, port, ip)?, true),
        };
        let result = match talk(&mut conn) {
            Err(_) if !fresh => {
                conn = self.connect(sni, port, ip)?;
                talk(&mut conn)
            }
            other => other,
        };
        let (response, keep) = result?;
        if keep {
            conn.sock.set_read_timeout(Some(TIMEOUT)).ok();
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let pool = idle.entry(key).or_default();
            if pool.len() < 8 {
                pool.push((conn, Instant::now()));
            }
        }
        Ok(response)
    }

    fn connect(&self, sni: &str, port: u16, ip: Option<IpAddr>) -> Result<Conn, String> {
        let address = match ip {
            Some(addr) => SocketAddr::new(addr, port),
            None => self.address(sni, port)?,
        };
        let name = rustls::pki_types::ServerName::try_from(sni.to_string()).map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect_timeout(&address, TIMEOUT).map_err(|e| format!("{sni}: {e}"))?;
        tcp.set_read_timeout(Some(TIMEOUT)).ok();
        tcp.set_write_timeout(Some(TIMEOUT)).ok();
        tcp.set_nodelay(true).ok();
        let conn = rustls::ClientConnection::new(self.tls.clone(), name).map_err(|e| e.to_string())?;
        Ok(rustls::StreamOwned::new(conn, tcp))
    }

    /// The resolver host's address: the host itself when it's an address,
    /// otherwise looked up with the network's DNS and kept for an hour.
    fn address(&self, host: &str, port: u16) -> Result<SocketAddr, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        if let Some((a, until)) = self.addresses.lock().unwrap_or_else(|e| e.into_inner()).get(host) {
            if *until > Instant::now() {
                return Ok(SocketAddr::new(a.ip(), port));
            }
        }
        let servers = self.system();
        let prefer_v6 = !servers.is_empty() && servers.iter().all(|s| s.is_ipv6());
        let types = if prefer_v6 {
            [wdns_core::dns::TYPE_AAAA, wdns_core::dns::TYPE_A]
        } else {
            [wdns_core::dns::TYPE_A, wdns_core::dns::TYPE_AAAA]
        };
        let qid = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0x7764, |d| d.subsec_nanos() as u16))
            ^ 0x5744;
        let mut found_ip = None;
        for (idx, qtype) in types.into_iter().enumerate() {
            let query = wdns_core::dns::query(qid.wrapping_add(idx as u16), host, qtype);
            if let Some(response) = plain(&query, &servers) {
                if let Ok(ans) = wdns_core::dns::answers(&response) {
                    if let Some(&ip) = ans.addresses.first() {
                        found_ip = Some(ip);
                        break;
                    }
                }
            }
        }
        let ip = found_ip.ok_or_else(|| format!("can't look up {host}"))?;
        let address = SocketAddr::new(ip, port);
        self.addresses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host.to_string(), (address, Instant::now() + Duration::from_secs(3600)));
        Ok(address)
    }
}

/// Secondary IP-literal DoH endpoint for Cloudflare or Quad9 failover.
fn secondary_doh(url: &str) -> Option<&'static str> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if path != "/dns-query" {
        return None;
    }
    match host.to_ascii_lowercase().as_str() {
        "1.1.1.1" => Some("https://1.0.0.1/dns-query"),
        "9.9.9.9" => Some("https://149.112.112.112/dns-query"),
        _ => None,
    }
}

/// "host", "host:853", "[::1]:853", "1.2.3.4:853".
fn split_port(text: &str, default: u16) -> (String, u16) {
    if let Some(v6) = text.strip_prefix('[') {
        let (host, rest) = v6.split_once(']').unwrap_or((v6, ""));
        return (host.to_string(), rest.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default));
    }
    match text.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (host.to_string(), port.parse().unwrap_or(default)),
        _ => (text.to_string(), default),
    }
}

/// Plain DNS over UDP to each server in turn, falling back to TCP on TC=1.
fn plain(query: &[u8], servers: &[SocketAddr]) -> Option<Vec<u8>> {
    for server in servers {
        let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().ok()? } else { "[::]:0".parse().ok()? };
        let Ok(socket) = UdpSocket::bind(bind) else { continue };
        socket.set_read_timeout(Some(Duration::from_secs(3))).ok();
        if socket.send_to(query, server).is_err() {
            continue;
        }
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            if from == *server && n >= 12 && buf[..2] == query[..2] {
                if buf[2] & 0x02 != 0 {
                    if let Some(tcp_resp) = plain_tcp(query, *server) {
                        return Some(tcp_resp);
                    }
                }
                return Some(buf[..n].to_vec());
            }
        }
    }
    None
}

fn plain_tcp(query: &[u8], server: SocketAddr) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&server, Duration::from_secs(3)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let mut msg = Vec::with_capacity(2 + query.len());
    msg.extend_from_slice(&(query.len() as u16).to_be_bytes());
    msg.extend_from_slice(query);
    stream.write_all(&msg).ok()?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).ok()?;
    let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut resp).ok()?;
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::{secondary_doh, split_port};

    #[test]
    fn server_addresses_with_and_without_ports() {
        assert_eq!(split_port("dns.quad9.net", 853), ("dns.quad9.net".into(), 853));
        assert_eq!(split_port("dns.example:8853", 853), ("dns.example".into(), 8853));
        assert_eq!(split_port("[2606:4700::1111]:853", 443), ("2606:4700::1111".into(), 853));
        assert_eq!(split_port("one.one.one.one:443", 443), ("one.one.one.one".into(), 443));
    }

    #[test]
    fn secondary_doh_failover_endpoints() {
        assert_eq!(secondary_doh("https://1.1.1.1/dns-query"), Some("https://1.0.0.1/dns-query"));
        assert_eq!(secondary_doh("https://9.9.9.9/dns-query"), Some("https://149.112.112.112/dns-query"));
        assert_eq!(secondary_doh("https://8.8.8.8/dns-query"), None);
        assert_eq!(secondary_doh("http://1.1.1.1/dns-query"), None);
        assert_eq!(secondary_doh("https://1.1.1.1/other"), None);
    }
}
