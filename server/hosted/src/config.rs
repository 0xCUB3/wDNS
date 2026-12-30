//! Runtime configuration from `WDNS_*` environment variables.

use crate::cluster::Cluster;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

const DEFAULT_CATALOG: &str = include_str!("../../../catalog/dns-lists.json");
const DEFAULT_EXCEPTIONS: &str = include_str!("../../../catalog/compat-exceptions.json");
const DEFAULT_HTTP_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);

pub const DEFAULT_LINK_TTL: u64 = 30 * 24 * 3600;

/// Keep only a fixed-size digest, including in cloned configuration.
#[derive(Clone)]
pub struct Secret([u8; 32]);

impl Secret {
    pub fn new(value: &str) -> Self {
        Self(Sha256::digest(value.as_bytes()).into())
    }

    pub fn matches(&self, candidate: &str) -> bool {
        crate::store::ct_eq(&self.0, &Self::new(candidate).0)
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Sorted, disjoint ranges for logarithmic lookups even with a country's full
/// allocation list. The public listener never trusts client country headers.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BlockedNetworks(Vec<(IpAddr, IpAddr)>);

impl BlockedNetworks {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut ranges = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let cidr = line.split('#').next().unwrap_or_default().trim();
            if cidr.is_empty() {
                continue;
            }
            let invalid = || format!("invalid CIDR at line {}", i + 1);
            let (ip, bits) = cidr.split_once('/').ok_or_else(invalid)?;
            let bits = bits.parse::<u32>().map_err(|_| invalid())?;
            let range: (IpAddr, IpAddr) = match ip.parse().map_err(|_| invalid())? {
                IpAddr::V4(addr) if bits <= 32 => {
                    let hosts = u32::MAX.checked_shr(bits).unwrap_or(0);
                    ((u32::from(addr) & !hosts).to_be_bytes().into(), (u32::from(addr) | hosts).to_be_bytes().into())
                }
                IpAddr::V6(addr) if bits <= 128 => {
                    let hosts = u128::MAX.checked_shr(bits).unwrap_or(0);
                    ((u128::from(addr) & !hosts).to_be_bytes().into(), (u128::from(addr) | hosts).to_be_bytes().into())
                }
                _ => return Err(invalid()),
            };
            ranges.push(range);
        }
        Ok(Self::merged(ranges))
    }

    pub(crate) fn including(mut self, local: &Self) -> Self {
        self.0.extend_from_slice(&local.0);
        Self::merged(self.0)
    }

    fn merged(mut ranges: Vec<(IpAddr, IpAddr)>) -> Self {
        ranges.sort_unstable();
        let mut merged: Vec<(IpAddr, IpAddr)> = Vec::new();
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut().filter(|r| start <= r.1) {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        Self(merged)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let n = self.0.partition_point(|(start, _)| *start <= ip);
        n > 0 && ip <= self.0[n - 1].1
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub data_dir: PathBuf,
    pub index_path: PathBuf,
    pub catalog_path: Option<PathBuf>,
    pub exceptions_path: Option<PathBuf>,
    pub http_addr: SocketAddr,
    pub dns_addr: Option<SocketAddr>,
    pub dot_addr: Option<SocketAddr>,
    pub dot_cert: Option<PathBuf>,
    pub dot_key: Option<PathBuf>,
    pub dns_host: String,
    pub portal_host: String,
    pub public_ipv4: Option<String>,
    pub public_ipv6: Option<String>,
    pub trust_proxy: bool,
    pub invite_code: Option<Secret>,
    pub admin_token: Option<Secret>,
    pub linked_ip_ttl_secs: u64,
    pub blocked_cidrs: BlockedNetworks,
    pub cache_max_entries: usize,
    pub upstream_test_addr: Option<SocketAddr>,
    /// The private address other nodes reach (`cluster.rs`). Unset, there are no others.
    pub cluster_addr: Option<SocketAddr>,
    pub cluster_secret_path: Option<PathBuf>,
    /// The primary's cluster address, `host:port`. Set, this node is a replica.
    pub primary: Option<String>,
    /// This replica's cluster address as the primary reaches it.
    pub node_addr: Option<SocketAddr>,
}

/// One list from `catalog/dns-lists.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: String,
    pub name: String,
    pub flavor: String,
    #[serde(default)]
    pub description: String,
    pub maintainer: String,
    pub license: String,
    pub homepage: String,
    #[serde(default)]
    pub recommended: bool,
}

#[derive(Deserialize)]
struct CatalogFile {
    lists: Vec<CatalogEntry>,
}

#[derive(Deserialize)]
struct ExceptionFile {
    exceptions: Vec<Exception>,
}

#[derive(Deserialize)]
struct Exception {
    domain: String,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let data_dir = var(&get, "WDNS_DATA_DIR").map(PathBuf::from).unwrap_or_else(|| "./data".into());
        let index_path = var(&get, "WDNS_INDEX_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("multi.bin"));
        let linked_ip_ttl_secs = parse_var(&get, "WDNS_LINKED_IP_TTL_SECS")?.unwrap_or(DEFAULT_LINK_TTL);
        if linked_ip_ttl_secs == 0 {
            return Err("WDNS_LINKED_IP_TTL_SECS must be positive".into());
        }
        let blocked_cidrs = match var(&get, "WDNS_BLOCKED_CIDRS_FILE") {
            Some(path) => {
                let text = std::fs::read_to_string(&path).map_err(|e| format!("WDNS_BLOCKED_CIDRS_FILE {path}: {e}"))?;
                BlockedNetworks::parse(&text).map_err(|e| format!("WDNS_BLOCKED_CIDRS_FILE {path}: {e}"))?
            }
            None => BlockedNetworks::default(),
        };
        Ok(Self {
            invite_code: var(&get, "WDNS_INVITE_CODE").map(|v| Secret::new(&v)),
            admin_token: var(&get, "WDNS_ADMIN_TOKEN").map(|v| Secret::new(&v)),
            linked_ip_ttl_secs,
            blocked_cidrs,
            data_dir,
            index_path,
            catalog_path: var(&get, "WDNS_CATALOG_PATH").map(PathBuf::from),
            exceptions_path: var(&get, "WDNS_EXCEPTIONS_PATH").map(PathBuf::from),
            http_addr: parse_var(&get, "WDNS_HTTP_ADDR")?.unwrap_or(DEFAULT_HTTP_ADDR),
            dns_addr: parse_var(&get, "WDNS_DNS_ADDR")?,
            dot_addr: parse_var(&get, "WDNS_DOT_ADDR")?,
            dot_cert: var(&get, "WDNS_DOT_CERT").map(PathBuf::from),
            dot_key: var(&get, "WDNS_DOT_KEY").map(PathBuf::from),
            dns_host: var(&get, "WDNS_DNS_HOST").unwrap_or_else(|| "d.wdns.app".into()),
            portal_host: var(&get, "WDNS_PORTAL_HOST").unwrap_or_else(|| "my.wdns.app".into()),
            public_ipv4: var(&get, "WDNS_PUBLIC_IPV4"),
            public_ipv6: var(&get, "WDNS_PUBLIC_IPV6"),
            trust_proxy: parse_var(&get, "WDNS_TRUST_PROXY")?.unwrap_or(false),
            cache_max_entries: parse_var(&get, "WDNS_CACHE_MAX_ENTRIES")?.unwrap_or(100_000),
            upstream_test_addr: parse_var(&get, "WDNS_UPSTREAM_TEST_ADDR")?,
            cluster_addr: parse_var(&get, "WDNS_CLUSTER_ADDR")?,
            cluster_secret_path: var(&get, "WDNS_CLUSTER_SECRET_FILE").map(PathBuf::from),
            primary: var(&get, "WDNS_PRIMARY"),
            node_addr: parse_var(&get, "WDNS_NODE_ADDR")?,
        })
    }

    /// The other nodes, if this one is part of a cluster.
    pub fn load_cluster(&self) -> Result<Cluster, String> {
        if self.cluster_addr.is_none() && self.primary.is_none() {
            return Ok(Cluster::default());
        }
        if self.primary.is_some() && (self.cluster_addr.is_none() || self.node_addr.is_none()) {
            return Err("WDNS_PRIMARY needs WDNS_CLUSTER_ADDR and WDNS_NODE_ADDR".into());
        }
        let path = self.cluster_secret_path.as_ref().ok_or("WDNS_CLUSTER_ADDR needs WDNS_CLUSTER_SECRET_FILE")?;
        let secret = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Cluster::new(secret, self.primary.clone(), self.node_addr)
    }

    /// The list catalog: `catalog_path` if set, else the copy built into the binary.
    pub fn load_catalog(&self) -> Result<Vec<CatalogEntry>, String> {
        let text = read_or(&self.catalog_path, DEFAULT_CATALOG)?;
        let file: CatalogFile = serde_json::from_str(&text).map_err(|e| format!("catalog: {e}"))?;
        Ok(file.lists)
    }

    /// Apple compatibility exceptions as normalized domains.
    pub fn load_exceptions(&self) -> Result<Vec<String>, String> {
        let text = read_or(&self.exceptions_path, DEFAULT_EXCEPTIONS)?;
        let file: ExceptionFile = serde_json::from_str(&text).map_err(|e| format!("exceptions: {e}"))?;
        file.exceptions
            .iter()
            .map(|e| wdns_core::domain::normalize(&e.domain).map_err(|err| format!("exception {}: {err:?}", e.domain)))
            .collect()
    }
}

fn var(get: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    get(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn parse_var<T>(get: &impl Fn(&str) -> Option<String>, name: &str) -> Result<Option<T>, String>
where
    T: FromStr,
    T::Err: Display,
{
    var(get, name).map(|v| v.parse::<T>().map_err(|e| format!("{name}: {e}"))).transpose()
}

fn read_or(path: &Option<PathBuf>, fallback: &str) -> Result<String, String> {
    match path {
        Some(p) => std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display())),
        None => Ok(fallback.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_are_optional_and_bad_configuration_fails_closed() {
        let c = Config::from_lookup(|name| match name {
            "WDNS_INVITE_CODE" | "WDNS_ADMIN_TOKEN" => Some("  ".into()),
            _ => None,
        }).unwrap();
        assert!(c.invite_code.is_none() && c.admin_token.is_none());
        assert_eq!(c.linked_ip_ttl_secs, 2592000);
        for (key, value) in [("WDNS_LINKED_IP_TTL_SECS", "0"), ("WDNS_BLOCKED_CIDRS_FILE", "/nonexistent/deny")] {
            let err = Config::from_lookup(|k| (k == key).then(|| value.into())).unwrap_err();
            assert!(err.contains(key));
        }
        let c = Config::from_lookup(|k| (k == "WDNS_INVITE_CODE").then(|| "secret-value".into())).unwrap();
        assert!(!format!("{c:?}").contains("secret-value"));
        assert!(c.invite_code.unwrap().matches("secret-value"));
    }

    #[test]
    fn cidrs_include_both_bounds_nested_ranges_and_mapped_addresses() {
        let ranges = BlockedNetworks::parse(
            "# test\n192.0.2.0/24\n192.0.2.128/30 # nested\n2001:db8::/32\n::1/128\n203.0.113.3/32",
        ).unwrap();
        for address in ["192.0.2.0", "192.0.2.255", "::ffff:192.0.2.7", "2001:db8:ffff::1", "::1", "203.0.113.3"] {
            assert!(ranges.contains(address.parse().unwrap()), "{address}");
        }
        for address in ["192.0.3.0", "2001:db9::", "::2", "203.0.113.4"] {
            assert!(!ranges.contains(address.parse().unwrap()), "{address}");
        }
        for invalid in ["bad", "1.2.3.4/33", "::/129"] {
            assert!(BlockedNetworks::parse(invalid).is_err());
        }
    }

    #[test]
    fn defaults_when_nothing_is_set() {
        let c = Config::from_lookup(|_| None).unwrap();
        assert_eq!(c.data_dir, PathBuf::from("./data"));
        assert_eq!(c.index_path, PathBuf::from("./data/multi.bin"));
        assert_eq!(c.http_addr, DEFAULT_HTTP_ADDR);
        assert_eq!((c.dns_host.as_str(), c.portal_host.as_str()), ("d.wdns.app", "my.wdns.app"));
        assert_eq!(c.cache_max_entries, 100_000);
        assert!(!c.trust_proxy);
        assert!(c.dns_addr.is_none() && c.dot_addr.is_none() && c.upstream_test_addr.is_none());
    }

    #[test]
    fn reads_overrides_and_names_the_bad_variable() {
        let env = |k: &str| match k {
            "WDNS_DATA_DIR" => Some("/var/lib/wdns".to_owned()),
            "WDNS_DOT_ADDR" => Some("0.0.0.0:853".to_owned()),
            "WDNS_TRUST_PROXY" => Some("true".to_owned()),
            _ => None,
        };
        let c = Config::from_lookup(env).unwrap();
        assert_eq!(c.index_path, PathBuf::from("/var/lib/wdns/multi.bin"));
        assert_eq!(c.dot_addr, Some("0.0.0.0:853".parse().unwrap()));
        assert!(c.trust_proxy);

        let err = Config::from_lookup(|k| (k == "WDNS_HTTP_ADDR").then(|| "nope".to_owned())).unwrap_err();
        assert!(err.contains("WDNS_HTTP_ADDR"), "{err}");
    }

    #[test]
    fn bundled_catalog_and_exceptions_load() {
        let c = Config::from_lookup(|_| None).unwrap();
        let lists = c.load_catalog().unwrap();
        assert!(lists.iter().any(|l| l.id == "hagezi-pro" && l.recommended));
        let exceptions = c.load_exceptions().unwrap();
        assert!(exceptions.contains(&"mesu.apple.com".to_owned()));
        assert!(exceptions.contains(&"captive.apple.com".to_owned()));
    }

    #[test]
    fn a_cluster_needs_a_secret_and_a_replica_needs_its_address() {
        assert!(!Config::from_lookup(|_| None).unwrap().load_cluster().unwrap().is_replica());

        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        let load = |vars: &[(&str, &str)]| {
            let get = |k: &str| match k {
                "WDNS_CLUSTER_SECRET_FILE" => Some(secret.to_str().unwrap().to_owned()),
                _ => vars.iter().find(|(name, _)| *name == k).map(|(_, v)| (*v).to_owned()),
            };
            Config::from_lookup(get).unwrap().load_cluster().map(|c| c.is_replica())
        };
        let addr = ("WDNS_CLUSTER_ADDR", "127.0.0.1:0");
        assert!(load(&[addr]).is_err(), "no secret file");
        std::fs::write(&secret, "short").unwrap();
        assert!(load(&[addr]).unwrap_err().contains("at least"));
        std::fs::write(&secret, "0123456789abcdef0123456789abcdef\n").unwrap();
        assert_eq!(load(&[addr]), Ok(false));
        let primary = ("WDNS_PRIMARY", "10.60.0.2:8081");
        assert!(load(&[addr, primary]).unwrap_err().contains("WDNS_NODE_ADDR"));
        assert_eq!(load(&[addr, primary, ("WDNS_NODE_ADDR", "10.60.0.3:8081")]), Ok(true));
    }

    #[test]
    fn missing_override_file_is_an_error() {
        let c = Config::from_lookup(|k| (k == "WDNS_EXCEPTIONS_PATH").then(|| "/nonexistent/x.json".to_owned())).unwrap();
        assert!(c.load_exceptions().unwrap_err().contains("/nonexistent/x.json"));
    }
}
