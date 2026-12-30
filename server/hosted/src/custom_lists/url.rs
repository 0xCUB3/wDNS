//! Canonical HTTPS URLs, redirect targets and public address checks.

use rustls::pki_types::ServerName;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_URL_LEN: usize = 2000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Validates and canonicalizes an HTTPS custom list URL (port 443 only, no
/// userinfo, no control/whitespace characters, `#fragment` stripped).
pub fn validate_custom_url(raw: &str) -> Result<(String, ParsedUrl), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err("Custom list URL must be between 1 and 2000 characters.".into());
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err("Custom list URL contains invalid characters.".into());
    }
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let Some(rest) = without_frag.strip_prefix("https://") else {
        return Err("Custom list URLs must start with https://.".into());
    };
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("Custom list URL has an invalid host.".into());
    }
    let (host, port) = parse_authority(authority)?;
    if port != 443 {
        return Err("Custom list URLs must use standard HTTPS port 443.".into());
    }
    let host_lower = host.to_ascii_lowercase();
    if host_lower.is_empty() || host_lower.starts_with('.') || host_lower.ends_with('.') || host_lower.contains("..") {
        return Err("Custom list URL has an invalid host.".into());
    }
    if !host_lower.contains('.') && host_lower.parse::<IpAddr>().is_err() {
        return Err("Custom list URL must use a public hostname.".into());
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err("Custom list URL cannot point to a private or local address.".into());
        }
    } else if ServerName::try_from(host_lower.clone()).is_err() {
        return Err("Custom list URL has an invalid hostname.".into());
    }

    let host_authority = format_host_authority(&host_lower);
    let path_and_query = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };
    let canonical =
        if tail.is_empty() { format!("https://{host_authority}") } else { format!("https://{host_authority}{tail}") };
    Ok((canonical, ParsedUrl { host: host_lower, port, path_and_query }))
}

fn parse_authority(authority: &str) -> Result<(&str, u16), String> {
    if let Some(v6) = authority.strip_prefix('[') {
        let Some((host, after)) = v6.split_once(']') else {
            return Err("Custom list URL has a malformed IPv6 host.".into());
        };
        let port = if after.is_empty() {
            443
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "Custom list URL has an invalid port.".to_owned())?
        } else {
            return Err("Custom list URL has a malformed host.".into());
        };
        Ok((host, port))
    } else if let Some((host, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| "Custom list URL has an invalid port.".to_owned())?;
        Ok((host, port))
    } else {
        Ok((authority, 443))
    }
}

/// True only for globally routable public unicast addresses. Rejects loopback,
/// RFC1918 private, link-local / cloud metadata, CGNAT, multicast, reserved,
/// documentation, and non-global IPv6.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (CGNAT / shared address space)
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (o[1] & 0xfe) == 18 {
        return false;
    }
    // 240.0.0.0/4 (reserved / Class E)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn format_host_authority(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    // Reject all IPv4-mapped addresses (::ffff:0:0/96) to avoid parser/kernel mismatches.
    if ip.to_ipv4_mapped().is_some() {
        return false;
    }
    let s = ip.segments();
    // Require global unicast 2000::/3, excluding special-purpose/tunneling prefixes.
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    // 2001:0::/32 (Teredo), 2001:2::/48 (benchmarking), 2001:20::/28 (ORCHIDv2),
    // 2001:db8::/32 (documentation), and 2002::/16 (6to4 embedding arbitrary IPv4).
    if s[0] == 0x2002
        || (s[0] == 0x2001
            && (s[1] == 0x0000 || s[1] == 0x0db8 || (s[1] == 0x0002 && s[2] == 0x0000) || (s[1] & 0xfff0) == 0x0020))
    {
        return false;
    }
    true
}

pub(super) fn resolve_redirect(base: &ParsedUrl, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err("Redirect missing Location header.".into());
    }
    if loc.len() >= 8 && loc[..8].eq_ignore_ascii_case("https://") {
        return Ok(loc.to_owned());
    }
    if loc.len() >= 7 && loc[..7].eq_ignore_ascii_case("http://") {
        return Err("Custom list redirected to insecure http://.".into());
    }
    if loc.contains("://") {
        return Err("Custom list redirected to an unsupported URL scheme.".into());
    }
    if let Some(rest) = loc.strip_prefix("//") {
        return Ok(format!("https://{rest}"));
    }
    let authority = format_host_authority(&base.host);
    if loc.starts_with('/') {
        return Ok(format!("https://{authority}{loc}"));
    }
    let base_path = base.path_and_query.split('?').next().unwrap_or("/");
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    Ok(format!("https://{authority}{dir}{loc}"))
}
