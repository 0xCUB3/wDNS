//! Domain normalization: lowercase, no trailing dot, Punycode, valid labels.

use std::borrow::Cow;

/// Why a name is not a domain we can match in DNS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainError {
    Empty,
    /// IDNA (UTS 46) refused the name.
    Idna,
    /// An empty label, a label over 63 bytes, or a byte DNS hostnames don't use.
    InvalidLabel,
    TooLong,
    /// A dotted IPv4 address or a bracketed or colon-separated IPv6 address.
    IpAddress,
}

/// Normalizes `name` to the lowercase ASCII form DNS queries carry.
///
/// Labels may hold `a-z`, `0-9`, `-` and `_` (lists carry `_dmarc`-style
/// names). Non-ASCII names go through UTS 46 to Punycode.
pub fn normalize(name: &str) -> Result<String, DomainError> {
    normalize_cow(name).map(Cow::into_owned)
}

/// Like `normalize`, borrowing `name` without allocating when it is already a
/// valid lowercase ASCII domain with no trailing dot.
pub(crate) fn normalize_cow(name: &str) -> Result<Cow<'_, str>, DomainError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return Err(DomainError::Empty);
    }
    if name.is_ascii() {
        let has_upper = validate_ascii_bytes(name.as_bytes())?;
        return Ok(if has_upper {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        });
    }
    if name.contains(':') {
        return Err(DomainError::IpAddress);
    }
    let ascii = idna::domain_to_ascii(name).map_err(|_| DomainError::Idna)?;
    validate_ascii(&ascii)?;
    Ok(Cow::Owned(ascii))
}

/// Validates ASCII hostname bytes in a single pass, matching `normalize`'s
/// exact `DomainError` precedence. Returns whether any uppercase byte was seen.
fn validate_ascii_bytes(bytes: &[u8]) -> Result<bool, DomainError> {
    let mut label_len = 0usize;
    let mut parts = 1usize;
    let mut ipv4 = true;
    let mut invalid = false;
    let mut has_upper = false;
    for &b in bytes {
        if b == b':' {
            return Err(DomainError::IpAddress);
        }
        if b == b'.' {
            if label_len == 0 || label_len > 63 {
                invalid = true;
            }
            if label_len == 0 || label_len > 3 {
                ipv4 = false;
            }
            label_len = 0;
            parts += 1;
            continue;
        }
        label_len += 1;
        if b.is_ascii_digit() {
            continue;
        }
        ipv4 = false;
        if b.is_ascii_lowercase() || b == b'-' || b == b'_' {
            continue;
        }
        if b.is_ascii_uppercase() {
            has_upper = true;
            continue;
        }
        invalid = true;
    }
    if label_len == 0 || label_len > 63 {
        invalid = true;
    }
    if label_len == 0 || label_len > 3 {
        ipv4 = false;
    }
    if ipv4 && parts == 4 {
        return Err(DomainError::IpAddress);
    }
    if bytes.len() > 253 {
        return Err(DomainError::TooLong);
    }
    if invalid {
        return Err(DomainError::InvalidLabel);
    }
    Ok(has_upper)
}

/// Checks a lowercase ASCII name without allocating.
pub fn validate_ascii(name: &str) -> Result<(), DomainError> {
    if name.is_empty() {
        return Err(DomainError::Empty);
    }
    if name.len() > 253 {
        return Err(DomainError::TooLong);
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DomainError::InvalidLabel);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(DomainError::InvalidLabel);
        }
    }
    if looks_like_ipv4(name) {
        return Err(DomainError::IpAddress);
    }
    Ok(())
}

fn looks_like_ipv4(name: &str) -> bool {
    let mut parts = 0;
    for part in name.split('.') {
        parts += 1;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    parts == 4
}

/// `name` followed by each parent on a label boundary, ending at the last
/// label: `a.b.c`, `b.c`, `c`. There is no depth cap.
pub fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(name);
    std::iter::from_fn(move || {
        let current = rest?;
        rest = current.find('.').map(|dot| &current[dot + 1..]);
        Some(current)
    })
}

/// The parents of `name` only (not `name` itself).
pub fn parents(name: &str) -> impl Iterator<Item = &str> {
    suffixes(name).skip(1)
}

/// Maximum path segment depth accepted for iOS URL filter keys. Matches iOS 27
/// `NEURLFilterManager.ParsingConfiguration.PathOptions(segments: 4)` and covers
/// 96.4% of exact `host/path` rules across EasyList, EasyPrivacy, AdGuard and uBO.
pub const MAX_URL_PATH_SEGMENTS: usize = 4;

/// Maximum total byte length of a normalized `host/path` URL filter key.
pub const MAX_URL_KEY_LEN: usize = 256;

/// Splits a URL filter key into `(host, Some(path))` or `(host, None)`.
pub fn split_url_key(key: &str) -> (&str, Option<&str>) {
    match key.find('/') {
        Some(i) => (&key[..i], Some(&key[i + 1..])),
        None => (key, None),
    }
}

/// Normalizes a domain or `host/path` prefix for the iOS URL filter.
///
/// Accepts optional leading `http://` or `https://`, normalizes the host to
/// lowercase Punycode, splits the path on `/` ignoring empty segments (matching
/// Apple's `NERegexURLParser` `/([^/]+)`), lowercases path bytes (matching
/// `caseSensitive: false`), and rejects queries (`?`), fragments (`#`),
/// wildcards (`*`), traversal (`..`), quotes/backslashes, non-ASCII path bytes
/// and paths deeper than `MAX_URL_PATH_SEGMENTS` (never widening).
pub fn normalize_url_key(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::Empty);
    }
    let body = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .unwrap_or(trimmed);
    if body.contains('?') || body.contains('#') || body.contains('*') {
        return Err(DomainError::InvalidLabel);
    }
    let (host_raw, path_raw) = match body.find('/') {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    let host = normalize(host_raw)?;
    let Some(path_raw) = path_raw else {
        return Ok(host);
    };
    let mut segs: Vec<String> = Vec::new();
    for seg in path_raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(DomainError::InvalidLabel);
        }
        if !seg.bytes().all(is_valid_path_byte) {
            return Err(DomainError::InvalidLabel);
        }
        segs.push(seg.to_ascii_lowercase());
    }
    if segs.is_empty() {
        return Ok(host);
    }
    if segs.len() > MAX_URL_PATH_SEGMENTS {
        return Err(DomainError::TooLong);
    }
    let out = format!("{host}/{}", segs.join("/"));
    if out.len() > MAX_URL_KEY_LEN {
        return Err(DomainError::TooLong);
    }
    Ok(out)
}

pub(crate) fn is_valid_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.' | b'_' | b'~' | b'%' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'+' | b',' | b';' | b'=' | b':' | b'@'
        )
}

/// Visits every covering ancestor of `key` under Apple's `NEURLFilter`
/// hierarchy (most specific first, starting with `key` itself), stopping early
/// if `visit` returns `true`.
///
/// For a bare domain `a.b.c`: visits `a.b.c`, `b.c`, `c` with zero allocation.
/// For `sub.example.com/p1/p2`: visits `sub.example.com/p1/p2`,
/// `example.com/p1/p2`, `sub.example.com/p1`, `example.com/p1`,
/// `sub.example.com`, `example.com`, `com` using a single stack buffer.
pub fn for_each_url_ancestor(key: &str, mut visit: impl FnMut(&str) -> bool) -> bool {
    let Some(slash) = key.find('/') else {
        for s in suffixes(key) {
            if visit(s) {
                return true;
            }
        }
        return false;
    };
    let host = &key[..slash];
    let path = &key[slash + 1..];
    if path.is_empty() {
        for s in suffixes(host) {
            if visit(s) {
                return true;
            }
        }
        return false;
    }
    // Walk path prefixes longest -> shortest, paired with every multi-label host suffix.
    let mut buf = String::with_capacity(key.len());
    let mut path_end = Some(path.len());
    while let Some(end) = path_end {
        let prefix = &path[..end];
        for h in suffixes(host) {
            if !h.contains('.') && h.len() != host.len() {
                break;
            }
            if h.len() == host.len() && end == path.len() {
                if visit(key) {
                    return true;
                }
            } else {
                buf.clear();
                buf.push_str(h);
                buf.push('/');
                buf.push_str(prefix);
                if visit(&buf) {
                    return true;
                }
            }
        }
        path_end = prefix.rfind('/');
    }
    // Finally, bare host suffixes.
    for h in suffixes(host) {
        if visit(h) {
            return true;
        }
    }
    false
}

/// Visits every proper covering ancestor of `key` (excluding `key` itself).
pub fn for_each_url_parent(key: &str, mut visit: impl FnMut(&str) -> bool) -> bool {
    let mut first = true;
    for_each_url_ancestor(key, |anc| {
        if first {
            first = false;
            return false;
        }
        visit(anc)
    })
}

/// Visits every key `(host, p)` with fixed `host` and path prefix `p` of `key`
/// (including `key` itself and bare `host`), stopping early if `visit` returns `true`.
pub fn for_each_path_prefix(key: &str, mut visit: impl FnMut(&str) -> bool) -> bool {
    let Some(slash) = key.find('/') else {
        return visit(key);
    };
    let mut end = key.len();
    loop {
        if visit(&key[..end]) {
            return true;
        }
        if end == slash {
            return false;
        }
        end = key[..end].rfind('/').unwrap_or(slash);
    }
}

/// Visits every key `(h, path)` for each multi-label suffix `h` of `key`'s host
/// with `key`'s exact path (or bare `h` when `key` has no path), stopping early
/// if `visit` returns `true`.
pub fn for_each_host_suffix_key(key: &str, mut visit: impl FnMut(&str) -> bool) -> bool {
    let (host, path) = split_url_key(key);
    let mut buf = String::new();
    for h in suffixes(host) {
        if !h.contains('.') && h.len() != host.len() {
            break;
        }
        let hit = match path {
            None => visit(h),
            Some(_) if h.len() == host.len() => visit(key),
            Some(p) => {
                buf.clear();
                buf.push_str(h);
                buf.push('/');
                buf.push_str(p);
                visit(&buf)
            }
        };
        if hit {
            return true;
        }
    }
    false
}

/// Owned list of all covering ancestors of `key`, starting with `key` itself.
pub fn url_ancestors(key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for_each_url_ancestor(key, |a| {
        out.push(a.to_string());
        false
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_trailing_dot_and_idn() {
        assert_eq!(normalize("Ads.Example.COM.").unwrap(), "ads.example.com");
        assert_eq!(normalize("bücher.example").unwrap(), "xn--bcher-kva.example");
        assert_eq!(normalize("例え.jp").unwrap(), "xn--r8jz45g.jp");
        assert_eq!(normalize("_dmarc.example.com").unwrap(), "_dmarc.example.com");
    }

    #[test]
    fn rejects_bad_names() {
        assert_eq!(normalize(""), Err(DomainError::Empty));
        assert_eq!(normalize("."), Err(DomainError::Empty));
        assert_eq!(normalize("a..b"), Err(DomainError::InvalidLabel));
        assert_eq!(normalize(&format!("{}.com", "a".repeat(64))), Err(DomainError::InvalidLabel));
        assert_eq!(normalize(&format!("{}a", "a.".repeat(127))), Err(DomainError::TooLong));
        assert_eq!(normalize("a b.com"), Err(DomainError::InvalidLabel));
        assert_eq!(normalize("a*.com"), Err(DomainError::InvalidLabel));
        assert_eq!(normalize("1.2.3.4"), Err(DomainError::IpAddress));
        assert_eq!(normalize("::1"), Err(DomainError::IpAddress));
        assert_eq!(normalize("a..b:c"), Err(DomainError::IpAddress));
        assert_eq!(normalize(&format!("{}..com", "a".repeat(250))), Err(DomainError::TooLong));
        assert!(matches!(normalize_cow("ads.example.com"), Ok(Cow::Borrowed("ads.example.com"))));
        assert!(matches!(normalize_cow("Ads.Example.com"), Ok(Cow::Owned(_))));
        assert!(matches!(normalize_cow("example.com."), Ok(Cow::Borrowed("example.com"))));
    }

    #[test]
    fn suffixes_walk_every_label_without_a_cap() {
        let deep = "a.b.c.d.e.f.g.h.i.example.com";
        let all: Vec<_> = suffixes(deep).collect();
        assert_eq!(all.len(), 11);
        assert_eq!(all[0], deep);
        assert_eq!(all[9], "example.com");
        assert_eq!(all[10], "com");
        assert_eq!(parents("x.y").collect::<Vec<_>>(), ["y"]);
        assert_eq!(parents("y").count(), 0);
    }

    #[test]
    fn normalizes_url_keys_and_walks_ancestor_lattice() {
        assert_eq!(normalize_url_key("https://Facebook.COM/TR/").unwrap(), "facebook.com/tr");
        assert_eq!(normalize_url_key("youtube.com/youtubei/v1/player/ad_break").unwrap(), "youtube.com/youtubei/v1/player/ad_break");
        assert_eq!(normalize_url_key("example.com/a//b/").unwrap(), "example.com/a/b");
        assert_eq!(normalize_url_key("example.com/").unwrap(), "example.com");
        assert_eq!(normalize_url_key("example.com/a/b/c/d/e"), Err(DomainError::TooLong));
        assert_eq!(normalize_url_key("example.com/ads?x=1"), Err(DomainError::InvalidLabel));
        assert_eq!(normalize_url_key("example.com/a/../b"), Err(DomainError::InvalidLabel));
        assert_eq!(normalize_url_key("example.com/a\"b"), Err(DomainError::InvalidLabel));

        assert_eq!(url_ancestors("localhost/a/b"), ["localhost/a/b", "localhost/a", "localhost"]);
        assert_eq!(
            url_ancestors("sub.example.com/a/b"),
            [
                "sub.example.com/a/b",
                "example.com/a/b",
                "sub.example.com/a",
                "example.com/a",
                "sub.example.com",
                "example.com",
                "com",
            ]
        );
    }
}
