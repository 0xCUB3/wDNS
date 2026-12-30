//! The lossless domain-only grammar.
//!
//! A line is accepted only when DNS can enforce exactly what it says. Path
//! rules, regexes, cosmetic rules, modifiers and redirects are rejected with a
//! reason and counted. Nothing is widened: `||a.com/x` never becomes a block
//! of all of a.com.
//!
//! Accepted forms (each blocks the name and its subdomains unless noted):
//! - hosts lines whose address is a sinkhole (`0.0.0.0`, `127.x`, `::`, `::1`)
//! - bare domains
//! - `||host^` and `||host^|` with no path, and no `$` options except those
//!   that wDNS can do without (`$all`, `$important`, `$doc`; `limiting_option`)
//! - `@@||host^` as an allow for the name and its subdomains
//! - `*.host`, which blocks subdomains of host but not host itself
//! - dnsmasq `address=/host/` (sinkhole or empty target) and `local=/host/`

use crate::domain::{self, DomainError};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// The name and every subdomain.
    Block,
    /// Subdomains only (`*.host`).
    BlockSubdomains,
    /// The name and every subdomain are allowed.
    Allow,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Rule {
    pub domain: String,
    pub kind: RuleKind,
}

/// The syntax an accepted entry came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Syntax {
    Hosts,
    Domain,
    Adblock,
    AdblockAllow,
    Wildcard,
    Dnsmasq,
}

impl Syntax {
    const ALL: [Syntax; 6] = [
        Syntax::Hosts,
        Syntax::Domain,
        Syntax::Adblock,
        Syntax::AdblockAllow,
        Syntax::Wildcard,
        Syntax::Dnsmasq,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Syntax::Hosts => "hosts",
            Syntax::Domain => "domain",
            Syntax::Adblock => "adblock",
            Syntax::AdblockAllow => "adblock_allow",
            Syntax::Wildcard => "wildcard",
            Syntax::Dnsmasq => "dnsmasq",
        }
    }
}

/// Lines that carry no rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignored {
    Blank,
    Comment,
    /// `[Adblock Plus 2.0]` and similar.
    Header,
    /// A hosts name such as `localhost` or `broadcasthost`, dropped as uBO does.
    HostsLocalhost,
}

impl Ignored {
    const ALL: [Ignored; 4] = [
        Ignored::Blank,
        Ignored::Comment,
        Ignored::Header,
        Ignored::HostsLocalhost,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Ignored::Blank => "blank",
            Ignored::Comment => "comment",
            Ignored::Header => "header",
            Ignored::HostsLocalhost => "hosts_localhost",
        }
    }
}

/// Why a line was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reject {
    /// The rule names a path, so blocking the whole host would widen it.
    Path,
    Regex,
    Cosmetic,
    /// A `$` option. DNS can't apply these losslessly (`$denyallow`,
    /// `$dnsrewrite`, `$client`, `$third-party`, ...).
    Modifier(String),
    /// `|https://...` or another anchored URL.
    UrlAnchor,
    /// `||host` with no `^`, which also matches `hostname.example`.
    MissingSeparator,
    /// `*` anywhere except a leading `*.`.
    Wildcard,
    /// A hosts line or dnsmasq rule that points a name at a real address.
    Rewrite,
    /// A dnsmasq directive other than `address=` or `local=`.
    DnsmasqOther,
    InvalidDomain(DomainError),
    Unknown,
}

impl Reject {
    fn static_key(&self) -> Option<&'static str> {
        Some(match self {
            Reject::Path => "path",
            Reject::Regex => "regex",
            Reject::Cosmetic => "cosmetic",
            Reject::Modifier(_) => return None,
            Reject::UrlAnchor => "url_anchor",
            Reject::MissingSeparator => "missing_separator",
            Reject::Wildcard => "wildcard",
            Reject::Rewrite => "rewrite",
            Reject::DnsmasqOther => "dnsmasq_other",
            Reject::InvalidDomain(error) => match error {
                DomainError::Empty => "invalid_domain:empty",
                DomainError::Idna => "invalid_domain:idna",
                DomainError::InvalidLabel => "invalid_domain:invalid_label",
                DomainError::TooLong => "invalid_domain:too_long",
                DomainError::IpAddress => "invalid_domain:ip_address",
            },
            Reject::Unknown => "unknown",
        })
    }

    pub fn key(&self) -> String {
        match self.static_key() {
            Some(k) => k.into(),
            None => match self {
                Reject::Modifier(name) => format!("modifier:{name}"),
                _ => unreachable!(),
            },
        }
    }
}

impl From<DomainError> for Reject {
    fn from(error: DomainError) -> Self {
        Reject::InvalidDomain(error)
    }
}

/// What one line became.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    Accepted(Syntax, Vec<Rule>),
    Ignored(Ignored),
    Rejected(Reject),
}

/// Counts per accept, ignore and reject reason, with a few sample lines per
/// reject reason.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Report {
    pub accepted: BTreeMap<String, u64>,
    pub ignored: BTreeMap<String, u64>,
    pub rejected: BTreeMap<String, u64>,
    pub rejected_samples: BTreeMap<String, Vec<String>>,
}

impl Report {
    const SAMPLES: usize = 3;

    pub fn accepted_total(&self) -> u64 {
        self.accepted.values().sum()
    }

    pub fn rejected_total(&self) -> u64 {
        self.rejected.values().sum()
    }

    pub fn merge(&mut self, other: &Report) {
        for (into, from) in [
            (&mut self.accepted, &other.accepted),
            (&mut self.ignored, &other.ignored),
            (&mut self.rejected, &other.rejected),
        ] {
            for (key, count) in from {
                *into.entry(key.clone()).or_default() += count;
            }
        }
        for (key, samples) in &other.rejected_samples {
            let into = self.rejected_samples.entry(key.clone()).or_default();
            for sample in samples {
                if into.len() < Self::SAMPLES {
                    into.push(sample.clone());
                }
            }
        }
    }
}

/// The rules of one list and what happened to each line.
#[derive(Debug, Default)]
pub struct ParsedList {
    pub rules: Vec<Rule>,
    pub report: Report,
}

enum LineStatus {
    Accepted(Syntax, u64),
    Ignored(Ignored),
    Rejected(Reject),
}

fn add_count(map: &mut BTreeMap<String, u64>, key: &str, n: u64) {
    if let Some(c) = map.get_mut(key) {
        *c += n;
    } else {
        map.insert(key.to_owned(), n);
    }
}

/// Streams accepted rules directly to `on_rule` without materializing a `Vec<Rule>`.
pub fn parse_list_into(text: &str, mut on_rule: impl FnMut(Rule)) -> Report {
    parse_list_cow_into(text, |domain, kind| on_rule(Rule { domain: domain.into_owned(), kind }))
}

/// Like `parse_list_into`, borrowing lowercase ASCII domains directly from `text`.
pub(crate) fn parse_list_cow_into<'a>(
    text: &'a str,
    mut on_rule: impl FnMut(Cow<'a, str>, RuleKind),
) -> Report {
    let mut report = Report::default();
    let mut accepted = [0u64; Syntax::ALL.len()];
    let mut ignored = [0u64; Ignored::ALL.len()];
    for raw in text.lines() {
        match parse_line_into(raw, &mut on_rule) {
            LineStatus::Accepted(syntax, count) => accepted[syntax as usize] += count,
            LineStatus::Ignored(reason) => ignored[reason as usize] += 1,
            LineStatus::Rejected(reason) => {
                let owned_key;
                let key = match reason.static_key() {
                    Some(k) => k,
                    None => {
                        owned_key = reason.key();
                        owned_key.as_str()
                    }
                };
                if let Some(samples) = report.rejected_samples.get_mut(key) {
                    if samples.len() < Report::SAMPLES {
                        samples.push(raw.trim().chars().take(120).collect());
                    }
                } else {
                    report
                        .rejected_samples
                        .insert(key.to_owned(), vec![raw.trim().chars().take(120).collect()]);
                }
                add_count(&mut report.rejected, key, 1);
            }
        }
    }
    for (syntax, count) in Syntax::ALL.into_iter().zip(accepted) {
        if count > 0 {
            report.accepted.insert(syntax.as_str().to_owned(), count);
        }
    }
    for (reason, count) in Ignored::ALL.into_iter().zip(ignored) {
        if count > 0 {
            report.ignored.insert(reason.as_str().to_owned(), count);
        }
    }
    report
}

pub fn parse_list(text: &str) -> ParsedList {
    let mut rules = Vec::new();
    let report = parse_list_into(text, |rule| rules.push(rule));
    ParsedList { rules, report }
}

pub fn parse_line(raw: &str) -> Line {
    let mut rules = Vec::new();
    match parse_line_into(raw, &mut |domain, kind| rules.push(Rule { domain: domain.into_owned(), kind })) {
        LineStatus::Accepted(syntax, _) => Line::Accepted(syntax, rules),
        LineStatus::Ignored(reason) => Line::Ignored(reason),
        LineStatus::Rejected(reason) => Line::Rejected(reason),
    }
}

fn parse_line_into<'a>(
    raw: &'a str,
    on_rule: &mut impl FnMut(Cow<'a, str>, RuleKind),
) -> LineStatus {
    let line = raw.trim_start_matches('\u{feff}').trim();
    if line.is_empty() {
        return LineStatus::Ignored(Ignored::Blank);
    }
    if line.starts_with('[') && line.ends_with(']') {
        return LineStatus::Ignored(Ignored::Header);
    }
    if is_comment(line) {
        return LineStatus::Ignored(Ignored::Comment);
    }
    if is_cosmetic(line) {
        return LineStatus::Rejected(Reject::Cosmetic);
    }
    match parse_rule_into(without_harmless_options(line), on_rule) {
        Ok(status) => status,
        Err(reason) => LineStatus::Rejected(reason),
    }
}

/// Options a rule can lose without blocking more than it says:
/// - `all`: every kind of request, which is what wDNS blocks anyway
/// - `important`: only ranks the rule above exceptions. Here an exception
///   always wins, so a block without it can only block less.
/// - `reason=...` (uBO's note to the reader) and `_` (AdGuard's filler)
fn is_harmless_option(option: &str) -> bool {
    let option = option.trim();
    let (name, has_eq) = match option.split_once('=') {
        Some((k, _)) => (k, true),
        None => (option, false),
    };
    if name.eq_ignore_ascii_case("all") || name.eq_ignore_ascii_case("important") {
        !has_eq
    } else if name.eq_ignore_ascii_case("reason") {
        has_eq
    } else {
        !name.is_empty() && name.bytes().all(|b| b == b'_')
    }
}

/// The first option a rule can't lose, if any.
///
/// `$doc` says the site can't be opened. DNS can't tell opening a site from
/// loading a part of it, so the block covers both, as AdGuard's DNS lists do.
/// Beside `doc` or `all`, `popup` and `frame` only name more of the same. On
/// their own they'd block sites people open on purpose. An exception with
/// `$doc` turns off filtering for the whole page, which wDNS can't do.
fn limiting_option(options: &str, allow: bool) -> Option<&str> {
    let is_any = |option: &str, names: &[&str]| names.iter().any(|n| option.trim().eq_ignore_ascii_case(n));
    let whole_page = !allow && options.split(',').any(|o| is_any(o, &["doc", "document", "all"]));
    options.split(',').find(|o| {
        !is_harmless_option(o) && !(whole_page && is_any(o, &["doc", "document", "popup", "frame", "subdocument"]))
    })
}

/// The rule without its `$` options when it can lose every one of them,
/// otherwise the line as it is: one option that narrows the rule
/// (`$third-party`, `$domain=`, `$badfilter`) and the rest have to stay.
fn without_harmless_options(line: &str) -> &str {
    match line.split_once('$') {
        Some((rule, options)) if limiting_option(options, line.starts_with("@@")).is_none() => rule,
        _ => line,
    }
}

/// One adblock rule a person typed or pasted, as `(allow, key)`. The key is a
/// domain, or with `paths` also `host/path`. `None` for a rule that can't be
/// kept as written. `||example.com` counts as `||example.com^`: it's what
/// people mean, and it blocks less than the rule says.
pub fn convert_rule(raw: &str, paths: bool) -> Option<(bool, String)> {
    let line = raw.trim();
    if line.is_empty() || is_comment(line) || is_cosmetic(line) {
        return None;
    }
    let line = without_harmless_options(line);
    // Lists read a scoped exception as a reason not to block. Here it would
    // allow the site everywhere.
    if line.contains('$') {
        return None;
    }
    let bare_host = line.trim_start_matches("@@").strip_prefix("||").is_some_and(|b| !b.contains(['^', '/', '|']));
    let line = if bare_host { format!("{line}^") } else { line.to_string() };
    let mut found = if paths {
        parse_url_list(&line).rules.into_iter().map(|r| (r.kind, r.key)).collect::<Vec<_>>()
    } else {
        parse_list(&line).rules.into_iter().map(|r| (r.kind.into(), r.domain)).collect()
    };
    match (found.pop(), found.is_empty()) {
        (Some((UrlRuleKind::Block, key)), true) if key.contains('.') => Some((false, key)),
        (Some((UrlRuleKind::Allow, key)), true) if key.contains('.') => Some((true, key)),
        _ => None,
    }
}

fn parse_rule_into<'a>(
    line: &'a str,
    on_rule: &mut impl FnMut(Cow<'a, str>, RuleKind),
) -> Result<LineStatus, Reject> {
    if let Some(rest) = line.strip_prefix("@@") {
        let domain = adblock_host(rest, true)?;
        on_rule(domain, RuleKind::Allow);
        return Ok(LineStatus::Accepted(Syntax::AdblockAllow, 1));
    }
    if line.starts_with("||") {
        let domain = adblock_host(line, false)?;
        on_rule(domain, RuleKind::Block);
        return Ok(LineStatus::Accepted(Syntax::Adblock, 1));
    }
    if line.starts_with('|') {
        return Err(Reject::UrlAnchor);
    }
    if line.len() > 1 && line.starts_with('/') && line.ends_with('/') {
        return Err(Reject::Regex);
    }
    if let Some(rest) = line.strip_prefix("address=") {
        return dnsmasq(rest, true, on_rule);
    }
    if let Some(rest) = line.strip_prefix("local=") {
        return dnsmasq(rest, false, on_rule);
    }
    if line.starts_with("server=") || line.starts_with("rev-server=") || line.starts_with("ipset=") {
        return Err(Reject::DnsmasqOther);
    }

    let entry = strip_inline_comment(line);
    let mut fields = entry.split_ascii_whitespace();
    let first = fields.next().ok_or(Reject::Unknown)?;
    if let Some(second) = fields.next() {
        return hosts(first, second, fields, on_rule);
    }
    bare(first, on_rule)
}

/// `||host^` or `||host^|`. `line` starts with `||`.
fn adblock_host(line: &str, allow: bool) -> Result<Cow<'_, str>, Reject> {
    let body = line.strip_prefix("||").ok_or(if line.starts_with('|') {
        Reject::UrlAnchor
    } else {
        Reject::Unknown
    })?;
    if let Some(dollar) = body.find('$') {
        let first = limiting_option(&body[dollar + 1..], allow).unwrap_or("");
        let name = first.trim_start_matches('~');
        let name = name.split('=').next().unwrap_or(name);
        return Err(Reject::Modifier(name.to_ascii_lowercase()));
    }
    let host = if let Some(host) = body.strip_suffix("^|") {
        host
    } else if let Some(host) = body.strip_suffix('^') {
        host
    } else if body.contains('/') || body.contains('^') {
        return Err(Reject::Path);
    } else {
        return Err(Reject::MissingSeparator);
    };
    if host.contains('/') || host.contains('^') || host.contains('?') {
        return Err(Reject::Path);
    }
    if host.contains('*') {
        return Err(Reject::Wildcard);
    }
    if host.contains(':') {
        // `||host:8080^` names a port, which DNS can't see.
        return Err(Reject::Path);
    }
    Ok(domain::normalize_cow(host)?)
}

fn bare<'a>(
    token: &'a str,
    on_rule: &mut impl FnMut(Cow<'a, str>, RuleKind),
) -> Result<LineStatus, Reject> {
    if token.contains('/') {
        return Err(Reject::Path);
    }
    if token.contains('$') {
        return Err(Reject::Modifier(String::new()));
    }
    if let Some(host) = token.strip_prefix("*.") {
        if host.contains('*') {
            return Err(Reject::Wildcard);
        }
        let domain = domain::normalize_cow(host)?;
        on_rule(domain, RuleKind::BlockSubdomains);
        return Ok(LineStatus::Accepted(Syntax::Wildcard, 1));
    }
    if token.contains('*') {
        return Err(Reject::Wildcard);
    }
    if token.contains('^') || token.contains('|') {
        return Err(Reject::Unknown);
    }
    let domain = domain::normalize_cow(token)?;
    on_rule(domain, RuleKind::Block);
    Ok(LineStatus::Accepted(Syntax::Domain, 1))
}

/// A hosts line: an address, then one or more names.
fn hosts<'a>(
    address: &str,
    second: &'a str,
    more: impl Iterator<Item = &'a str> + Clone,
    on_rule: &mut impl FnMut(Cow<'a, str>, RuleKind),
) -> Result<LineStatus, Reject> {
    let Some(ip) = parse_ip(address) else {
        return Err(Reject::Unknown);
    };
    if more.clone().next().is_none() {
        if second.contains('/') || second.contains('$') {
            return Err(Reject::Unknown);
        }
        if is_hosts_redirect(second) {
            return Ok(LineStatus::Ignored(Ignored::HostsLocalhost));
        }
        if !is_ip_sinkhole(ip) {
            return Err(Reject::Rewrite);
        }
        on_rule(domain::normalize_cow(second)?, RuleKind::Block);
        return Ok(LineStatus::Accepted(Syntax::Hosts, 1));
    }
    let mut non_redirect = 0usize;
    for n in std::iter::once(second).chain(more.clone()) {
        if n.contains('/') || n.contains('$') {
            return Err(Reject::Unknown);
        }
        if !is_hosts_redirect(n) {
            non_redirect += 1;
        }
    }
    // Localhost-style names are dropped whatever their address (`::1`,
    // `fe80::1%lo0`, `ff00::0 ip6-localnet`), as uBO does.
    if non_redirect == 0 {
        return Ok(LineStatus::Ignored(Ignored::HostsLocalhost));
    }
    if !is_ip_sinkhole(ip) {
        return Err(Reject::Rewrite);
    }
    let mut domains = Vec::with_capacity(non_redirect);
    for n in std::iter::once(second).chain(more) {
        if !is_hosts_redirect(n) {
            domains.push(domain::normalize_cow(n)?);
        }
    }
    let count = domains.len() as u64;
    for domain in domains {
        on_rule(domain, RuleKind::Block);
    }
    Ok(LineStatus::Accepted(Syntax::Hosts, count))
}

/// `address=/a/b/target` or `local=/a/b/`. `rest` follows the `=`.
fn dnsmasq<'a>(
    rest: &'a str,
    is_address: bool,
    on_rule: &mut impl FnMut(Cow<'a, str>, RuleKind),
) -> Result<LineStatus, Reject> {
    let Some(rest) = rest.strip_prefix('/') else {
        return Err(Reject::Unknown);
    };
    let Some((names_part, target)) = rest.rsplit_once('/') else {
        return Err(Reject::Unknown);
    };
    if is_address {
        if !(target.is_empty() || target == "#" || is_sinkhole(target)) {
            return Err(Reject::Rewrite);
        }
    } else if !target.is_empty() {
        return Err(Reject::Unknown);
    }
    if !names_part.contains('/') {
        if names_part == "#" || names_part.is_empty() {
            // `address=/#/` matches every name.
            return Err(Reject::Wildcard);
        }
        on_rule(domain::normalize_cow(names_part)?, RuleKind::Block);
        return Ok(LineStatus::Accepted(Syntax::Dnsmasq, 1));
    }
    let mut domains = Vec::new();
    for name in names_part.split('/') {
        if name == "#" || name.is_empty() {
            return Err(Reject::Wildcard);
        }
        domains.push(domain::normalize_cow(name)?);
    }
    let count = domains.len() as u64;
    for domain in domains {
        on_rule(domain, RuleKind::Block);
    }
    Ok(LineStatus::Accepted(Syntax::Dnsmasq, count))
}

/// A `#` that starts a comment after whitespace.
fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && bytes[i - 1].is_ascii_whitespace() {
            return line[..i].trim_end();
        }
    }
    line
}

/// `! ...`, `# ...` and banners such as `#####` or `### Section`. A `#` run
/// followed directly by a selector (`###ad`, `##.ad`) is a cosmetic rule.
fn is_comment(line: &str) -> bool {
    if line.starts_with('!') {
        return true;
    }
    let Some(rest) = line.strip_prefix('#') else {
        return false;
    };
    let after_hashes = rest.trim_start_matches('#');
    if after_hashes.is_empty() || after_hashes.starts_with(char::is_whitespace) {
        return true;
    }
    !COSMETIC_MARKERS.iter().any(|marker| line.starts_with(marker))
}

// MARK: - Lossless URL-filter parser (iOS NEURLFilter: domains + exact host/path prefixes)

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum UrlRuleKind {
    Block,
    BlockSubdomains,
    Allow,
}

impl From<RuleKind> for UrlRuleKind {
    fn from(kind: RuleKind) -> Self {
        match kind {
            RuleKind::Block => UrlRuleKind::Block,
            RuleKind::BlockSubdomains => UrlRuleKind::BlockSubdomains,
            RuleKind::Allow => UrlRuleKind::Allow,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UrlRule {
    /// Normalized domain or `host/p1/p2` prefix (lowercase, Punycoded host).
    pub key: String,
    pub kind: UrlRuleKind,
    /// True when the rule carries a path (`/`); false for domain-only rules.
    pub is_path: bool,
    /// True for allow rules with a path and no trailing boundary (`/`, `^`, `|`),
    /// which in adblock syntax also match sibling segments sharing the same prefix.
    pub prefix_stem: bool,
}

#[derive(Debug, Default)]
pub struct UrlParsed {
    pub rules: Vec<UrlRule>,
    pub path_blocks: u64,
    pub path_allows: u64,
    pub path_rejected_deep: u64,
}

/// Parses a list for Apple's `NEURLFilter` (domains AND exact `host/path` prefixes).
///
/// Reuses `parse_list` for all domain rules so DNS lists work identically, and
/// additionally accepts lossless exact `host/path` prefixes (`1..=MAX_URL_PATH_SEGMENTS`):
/// - `||host/path`, `||host/path^`, `||host/path|`, `|https://host/path`, bare `host/path`
///   with no `$` modifiers but harmless ones, zero `*` wildcards, zero `?` queries, zero `#` fragments.
/// - `@@||host/path...` and `@@|https://host/path...` (even WITH `$` modifiers, so
///   every exception acts as a conservative safety taint).
pub fn parse_url_list(text: &str) -> UrlParsed {
    let mut out = UrlParsed::default();
    for raw in text.lines() {
        let line = raw.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || is_comment(line) || (line.starts_with('[') && line.ends_with(']')) {
            continue;
        }
        if COSMETIC_MARKERS.iter().any(|m| line.contains(m)) {
            continue;
        }
        let line = without_harmless_options(line);
        // First try the exact lossless domain-only grammar.
        let before = out.rules.len();
        if let Ok(LineStatus::Accepted(_, _)) = parse_rule_into(line, &mut |domain, kind| {
            out.rules.push(UrlRule { key: domain.into_owned(), kind: kind.into(), is_path: false, prefix_stem: false });
        }) {
            continue;
        }
        out.rules.truncate(before);
        // Otherwise check whether it is an exact host/path rule (or @@ exception).
        match parse_url_path_rule(line) {
            PathParse::Rule(rule) => {
                if rule.kind == UrlRuleKind::Allow {
                    out.path_allows += 1;
                } else {
                    out.path_blocks += 1;
                }
                out.rules.push(rule);
            }
            PathParse::TooDeep => out.path_rejected_deep += 1,
            PathParse::Skip => {}
        }
    }
    out
}

enum PathParse {
    Rule(UrlRule),
    TooDeep,
    Skip,
}

/// Modifiers that disable cosmetic/action/meta features rather than network
/// request blocking, so `@@...$mod` with only these is NOT a network allowlist.
const NON_NETWORK_ALLOW_MODS: &[&str] = &[
    "generichide", "ghide", "elemhide", "ehide", "specifichide", "shide",
    "badfilter", "popup", "popunder", "csp", "removeparam", "stealth",
    "jsinject", "content", "extension", "header", "permissions", "cookie",
    "urlskip", "replace", "jsonprune", "hls", "xmlprune", "webrtc",
    "websocket", "inline-script", "inline-font",
];

fn is_non_network_allow_options(opts: &str, is_host_only: bool) -> bool {
    let mut has_domain_scope = false;
    let mut has_network_allow = false;
    let mut has_non_network_mod = false;
    for raw in opts.split(',') {
        let tok = raw.trim().trim_start_matches('~');
        if tok.is_empty() {
            continue;
        }
        let name = tok.split('=').next().unwrap_or(tok).to_ascii_lowercase();
        if name == "domain" || name == "from" || name == "app" {
            has_domain_scope = true;
            continue;
        }
        if NON_NETWORK_ALLOW_MODS.contains(&name.as_str()) {
            has_non_network_mod = true;
        } else {
            has_network_allow = true;
        }
    }
    // Pure cosmetic/action/badfilter exceptions never unblock network paths.
    if !has_network_allow && (has_non_network_mod || !has_domain_scope) {
        return true;
    }
    // A bare-host `@@||host^$domain=...` shouldn't wipe out unrelated first-party
    // ad paths on host, whereas path allows scoped by $domain/$from/$app MUST taint
    // because NEURLFilter cannot scope exceptions by initiator or app.
    is_host_only && has_domain_scope
}

fn parse_url_path_rule(line: &str) -> PathParse {
    let (is_allow, rest) = match line.strip_prefix("@@") {
        Some(r) => (true, r),
        None => (false, line),
    };
    let (body, opts) = match rest.find('$') {
        Some(_) if !is_allow => return PathParse::Skip,
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let candidate = if let Some(b) = body.strip_prefix("||") {
        b
    } else if let Some(b) = body.strip_prefix("|https://").or_else(|| body.strip_prefix("|http://")) {
        b
    } else if !is_allow && !body.starts_with('|') && !body.starts_with('/') && !body.contains(char::is_whitespace) {
        // Bare `host/path` line (submitted.txt, url-paths.txt).
        body
    } else {
        return PathParse::Skip;
    };
    let has_boundary = candidate.ends_with('/') || candidate.ends_with('^') || candidate.ends_with('|');
    // Strip trailing adblock anchors (`^|`, `^`, `|`), reject internal anchors/wildcards/queries.
    let candidate = candidate.trim_end_matches('|').trim_end_matches('^');
    if candidate.contains('^') || candidate.contains('|') || candidate.contains('*') || candidate.contains('?') || candidate.contains('#') {
        return PathParse::Skip;
    }
    let has_slash = candidate.contains('/');
    if !is_allow && !has_slash {
        return PathParse::Skip;
    }
    // Skip partial-segment substring stems like `||amazonaws.com/analytics.` or
    // `||example.com/pixel-` that NEURLFilter's segment boundary matcher can never hit.
    if !is_allow && !has_boundary && candidate.ends_with(['.', '-', '_']) {
        return PathParse::Skip;
    }
    if is_allow {
        if let Some(o) = opts {
            if is_non_network_allow_options(o, !has_slash) {
                return PathParse::Skip;
            }
        }
    }
    match domain::normalize_url_key(candidate) {
        Ok(key) => {
            let host = key.split('/').next().unwrap_or("");
            if !host.contains('.') || host.split('.').any(|l| l.starts_with('-') || l.ends_with('-')) {
                return PathParse::Skip;
            }
            let is_path = key.contains('/');
            if !is_allow && !is_path {
                return PathParse::Skip;
            }
            if is_allow && !is_path && opts.is_some() {
                // Only unconditional `@@||host^` (handled in parse_rule) or `@@||host^$document/$all`
                // without domain scope taints the entire host; resource-typed bare host allows
                // like `@@||youtube.com^$image` don't exempt `/api/stats/ads`.
                let o = opts.unwrap();
                let whole_host = o.split(',').any(|t| {
                    let n = t.trim().to_ascii_lowercase();
                    n == "document" || n == "doc" || n == "all"
                });
                if !whole_host {
                    return PathParse::Skip;
                }
            }
            PathParse::Rule(UrlRule {
                key,
                kind: if is_allow { UrlRuleKind::Allow } else { UrlRuleKind::Block },
                is_path,
                prefix_stem: is_allow && is_path && !has_boundary,
            })
        }
        Err(DomainError::TooLong) => PathParse::TooDeep,
        Err(_) => PathParse::Skip,
    }
}

const COSMETIC_MARKERS: [&str; 8] = ["##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#%#", "#@%#"];

fn is_cosmetic(line: &str) -> bool {
    COSMETIC_MARKERS.iter().any(|marker| line.contains(marker))
        || line.contains("$$")
        || line.contains("$@$")
}

fn parse_ip(text: &str) -> Option<std::net::IpAddr> {
    let text = text.split('%').next().unwrap_or(text);
    text.parse().ok()
}

/// Addresses that mean "nowhere": unspecified, loopback and broadcast.
fn is_ip_sinkhole(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_unspecified() || v4.is_loopback() || v4.is_broadcast(),
        std::net::IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
    }
}

fn is_sinkhole(text: &str) -> bool {
    parse_ip(text).is_some_and(is_ip_sinkhole)
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn eq_prefix_ci(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// uBO `reHostsRedirect`, unanchored: names that mark a localhost entry.
/// Ported from wbe (`parse/network.rs`), which ports uBO.
fn is_hosts_redirect(h: &str) -> bool {
    let b = h.as_bytes();
    let term = |i: usize| i >= b.len() || !(is_word(b[i]) || matches!(b[i], b'.' | b'-'));
    (0..b.len()).any(|i| {
        let r = &b[i..];
        if eq_prefix_ci(r, b"0.0.0.0") {
            return term(i + 7);
        }
        if eq_prefix_ci(r, b"broadcasthost") {
            return term(i + 13);
        }
        if eq_prefix_ci(r, b"localhost") {
            let plain = term(i + 9);
            return plain || (eq_prefix_ci(&r[9..], b".localdomain") && term(i + 21));
        }
        if eq_prefix_ci(r, b"local") {
            return term(i + 5);
        }
        if eq_prefix_ci(r, b"ip6-") {
            let w = r[4..].iter().take_while(|&&c| is_word(c)).count();
            return w > 0 && term(i + 4 + w);
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(d: &str) -> Rule {
        Rule { domain: d.into(), kind: RuleKind::Block }
    }

    fn accepted(line: &str) -> (Syntax, Vec<Rule>) {
        match parse_line(line) {
            Line::Accepted(syntax, rules) => (syntax, rules),
            other => panic!("{line:?} -> {other:?}"),
        }
    }

    fn rejected(line: &str) -> String {
        match parse_line(line) {
            Line::Rejected(reason) => reason.key(),
            other => panic!("{line:?} -> {other:?}"),
        }
    }

    #[test]
    fn hosts_lines() {
        assert_eq!(accepted("0.0.0.0 ads.example.com"), (Syntax::Hosts, vec![block("ads.example.com")]));
        assert_eq!(accepted("127.0.0.1\tAds.Example.com # c").1, vec![block("ads.example.com")]);
        assert_eq!(accepted(":: ads.example.com").1, vec![block("ads.example.com")]);
        assert_eq!(accepted("::1 a.com b.com").1, vec![block("a.com"), block("b.com")]);
        assert_eq!(accepted("0.0.0.0 localhost a.com").1, vec![block("a.com")]);
        for line in [
            "127.0.0.1 localhost",
            "::1 localhost",
            "::1 ip6-localhost ip6-loopback",
            "0.0.0.0 0.0.0.0",
            "255.255.255.255 broadcasthost",
            "127.0.0.1 localhost.localdomain",
            "127.0.0.1 local",
            "fe80::1%lo0 localhost",
            "ff00::0 ip6-localnet",
            "ff02::1 ip6-allnodes",
        ] {
            assert_eq!(parse_line(line), Line::Ignored(Ignored::HostsLocalhost), "{line}");
        }
        assert_eq!(rejected("93.184.216.34 example.com"), "rewrite");
        assert_eq!(rejected("0.0.0.0 a.com/x"), "unknown");
    }

    #[test]
    fn bare_and_wildcard_domains() {
        assert_eq!(accepted("Example.COM."), (Syntax::Domain, vec![block("example.com")]));
        assert_eq!(accepted("bücher.example").1, vec![block("xn--bcher-kva.example")]);
        assert_eq!(
            accepted("*.example.com"),
            (Syntax::Wildcard, vec![Rule { domain: "example.com".into(), kind: RuleKind::BlockSubdomains }])
        );
        assert_eq!(rejected("ads*.example.com"), "wildcard");
        assert_eq!(rejected("*.ads*.example.com"), "wildcard");
        assert_eq!(rejected("example.com/ads"), "path");
        assert_eq!(rejected("1.2.3.4"), "invalid_domain:ip_address");
        assert_eq!(rejected("a..b"), "invalid_domain:invalid_label");
    }

    #[test]
    fn adblock_host_rules() {
        assert_eq!(accepted("||ads.example.com^"), (Syntax::Adblock, vec![block("ads.example.com")]));
        assert_eq!(accepted("||ads.example.com^|").1, vec![block("ads.example.com")]);
        assert_eq!(
            accepted("@@||cdn.example.com^"),
            (Syntax::AdblockAllow, vec![Rule { domain: "cdn.example.com".into(), kind: RuleKind::Allow }])
        );
    }

    #[test]
    fn never_widens_a_path_or_option_rule() {
        assert_eq!(rejected("||a.com/x"), "path");
        assert_eq!(rejected("||a.com^/x"), "path");
        assert_eq!(rejected("||a.com^*"), "path");
        assert_eq!(rejected("||a.com:8080^"), "path");
        assert_eq!(rejected("@@||a.com/x^"), "path");
        assert_eq!(rejected("||a.com"), "missing_separator");
        assert_eq!(rejected("||a.com^$denyallow=b.com"), "modifier:denyallow");
        assert_eq!(rejected("||a.com^$dnsrewrite=1.2.3.4"), "modifier:dnsrewrite");
        assert_eq!(rejected("||a.com^$client=192.168.0.1"), "modifier:client");
        assert_eq!(rejected("||a.com^$~third-party"), "modifier:third-party");
        assert_eq!(rejected("||*.a.com^"), "wildcard");
        assert_eq!(rejected("|https://a.com/"), "url_anchor");
        assert_eq!(rejected("/ads[0-9]+\\.com/"), "regex");
        assert_eq!(rejected("example.com##.ad"), "cosmetic");
        assert_eq!(rejected("##.ad-banner"), "cosmetic");
        assert_eq!(rejected("example.com#@#.ad"), "cosmetic");
        assert_eq!(rejected("example.com#%#//scriptlet('abort')"), "cosmetic");
        assert_eq!(rejected("example.com$$script"), "cosmetic");
    }

    #[test]
    fn options_that_change_nothing_are_dropped_and_the_rest_are_not() {
        for options in ["all", "important", "ALL", "all,important", "_,all,___", "all,reason=malicious", "reason=\"Fake site.\",all",
            "doc", "document", "DOC", "doc,popup", "popup,document", "doc,frame", "all,popup", "important,subdocument,doc"]
        {
            assert_eq!(accepted(&format!("||a.com^${options}")).1, vec![block("a.com")], "{options}");
            assert_eq!(list(&format!("||a.com/x.js${options}")), [("a.com/x.js".to_string(), UrlRuleKind::Block)], "{options}");
        }
        assert_eq!(accepted("@@||a.com^$important").1, vec![Rule { domain: "a.com".into(), kind: RuleKind::Allow }]);
        // Each of these limits the rule or turns it off, alone or beside `all`.
        for options in ["third-party", "3p", "~third-party", "domain=b.com", "domain=~b.com", "to=~b.a.com", "script", "~doc", "doc=1",
            "doc,to=~b.a.com", "doc,domain=b.com", "doc,badfilter", "doc,removeparam=x", "badfilter", "denyallow=b.com", "match-case", "all=1", "~all", "reason", ""]
        {
            for with in [options.to_string(), format!("all,{options}"), format!("{options},important")] {
                assert!(rejected(&format!("||a.com^${with}")).starts_with("modifier:"), "{with}");
                assert!(list(&format!("||a.com/x.js${with}")).is_empty(), "{with}");
            }
        }
        assert_eq!(rejected("||a.com^$important,client=b"), "modifier:client");
        // Without `doc` these are about sites people also open on purpose.
        for options in ["popup", "frame", "subdocument", "popup,frame"] {
            assert!(rejected(&format!("||a.com^${options}")).starts_with("modifier:"), "{options}");
        }
        // An exception for a whole page isn't one for a site.
        assert_eq!(rejected("@@||a.com^$doc"), "modifier:doc");
        assert_eq!(rejected("@@||a.com^$document,important"), "modifier:document");
    }

    fn list(text: &str) -> Vec<(String, UrlRuleKind)> {
        parse_url_list(text).rules.into_iter().map(|r| (r.key, r.kind)).collect()
    }

    #[test]
    fn converts_one_typed_rule() {
        let on = |rule: &str, paths: bool| convert_rule(rule, paths).map(|(allow, key)| format!("{}{key}", if allow { "@@" } else { "" }));
        for paths in [true, false] {
            assert_eq!(on("||Ads.example.com^$all", paths).as_deref(), Some("ads.example.com"));
            assert_eq!(on("||example.com^$doc", paths).as_deref(), Some("example.com"));
            assert_eq!(on(" ||example.com ", paths).as_deref(), Some("example.com"));
            assert_eq!(on("@@||example.com$important", paths).as_deref(), Some("@@example.com"));
            for rule in ["", "! note", "a.com##.ad", "||a.com^$third-party", "@@||a.com/x$domain=b.com", "@@||a.com^$document",
                "||ads*.a.com^", "*.a.com", "/ads[0-9]/", "||com^", "|https://", "$all", "0.0.0.0 a.com b.com"]
            {
                assert_eq!(on(rule, paths), None, "{rule}");
            }
        }
        assert_eq!(on("||bayengage.com/sf.js$all", true).as_deref(), Some("bayengage.com/sf.js"));
        assert_eq!(on("100yangsheng.com/a1/a.js", true).as_deref(), Some("100yangsheng.com/a1/a.js"));
        assert_eq!(on("@@||a.com/ok/", true).as_deref(), Some("@@a.com/ok"));
        assert_eq!(on("|https://a.com/x|", true).as_deref(), Some("a.com/x"));
        // Without paths, a path rule can't be kept, and must not become the whole site.
        assert_eq!(on("||bayengage.com/sf.js$all", false), None);
        assert_eq!(on("||a.com/1/2/3/4/5$all", true), None);
    }

    #[test]
    fn dnsmasq_rules() {
        assert_eq!(accepted("address=/ads.example.com/"), (Syntax::Dnsmasq, vec![block("ads.example.com")]));
        assert_eq!(accepted("address=/a.com/0.0.0.0").1, vec![block("a.com")]);
        assert_eq!(accepted("address=/a.com/::").1, vec![block("a.com")]);
        assert_eq!(accepted("address=/a.com/b.com/#").1, vec![block("a.com"), block("b.com")]);
        assert_eq!(accepted("local=/a.com/").1, vec![block("a.com")]);
        assert_eq!(rejected("address=/a.com/93.184.216.34"), "rewrite");
        assert_eq!(rejected("address=/#/"), "wildcard");
        assert_eq!(rejected("server=/a.com/1.1.1.1"), "dnsmasq_other");
    }

    #[test]
    fn comments_and_headers() {
        assert_eq!(parse_line(""), Line::Ignored(Ignored::Blank));
        assert_eq!(parse_line("! Title: x"), Line::Ignored(Ignored::Comment));
        assert_eq!(parse_line("# hosts comment"), Line::Ignored(Ignored::Comment));
        assert_eq!(parse_line("[Adblock Plus 2.0]"), Line::Ignored(Ignored::Header));
        assert_eq!(parse_line("#comment"), Line::Ignored(Ignored::Comment));
        assert_eq!(parse_line("######################"), Line::Ignored(Ignored::Comment));
        assert_eq!(parse_line("##### Version Information #"), Line::Ignored(Ignored::Comment));
        assert_eq!(rejected("###ad-banner"), "cosmetic");
        assert_eq!(rejected("#@#.ad"), "cosmetic");
        assert_eq!(parse_line("#@ >>>> https://example.com/list.txt => hosts"), Line::Ignored(Ignored::Comment));
        assert_eq!(parse_line("\u{feff}# Title: x"), Line::Ignored(Ignored::Comment));
        assert_eq!(parse_line("\u{feff}[Adblock Plus 3.13]"), Line::Ignored(Ignored::Header));
    }

    #[test]
    fn report_counts_every_reason() {
        let input = "! c\n||a.com^\n||b.com/x\n||c.com/y\n0.0.0.0 d.com e.com\n127.0.0.1 LOCALHOST\n@@||f.com^\n0.0.0.0 good.com bad..com\n";
        let parsed = parse_list(input);
        let r = &parsed.report;
        assert_eq!(r.accepted["adblock"], 1);
        assert_eq!(r.accepted["hosts"], 2);
        assert_eq!(r.accepted["adblock_allow"], 1);
        assert_eq!(r.rejected["path"], 2);
        assert_eq!(r.rejected["invalid_domain:invalid_label"], 1);
        assert_eq!(r.rejected_samples["path"], ["||b.com/x", "||c.com/y"]);
        assert_eq!(r.ignored["comment"], 1);
        assert_eq!(r.ignored["hosts_localhost"], 1);
        assert_eq!(parsed.rules.len(), 4);

        let mut streamed = Vec::new();
        let streamed_report = parse_list_into(input, |rule| streamed.push(rule));
        assert_eq!(streamed, parsed.rules);
        assert_eq!(streamed_report, parsed.report);
    }

    #[test]
    fn url_path_parser_rejects_unanchored_non_host_prefixes() {
        let parsed = parse_url_list("-banners/ads\n-blog.org/layer/layer.js\n||example.com/ads\n");
        let keys: Vec<&str> = parsed.rules.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, vec!["example.com/ads"]);
    }
}
