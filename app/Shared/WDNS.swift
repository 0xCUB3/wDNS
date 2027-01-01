//
//  WDNS.swift
//  wDNS
//
//  Swift over wdns-core's C ABI (core/ffi/include/wdns.h).
//

import Foundation
import Network
import WDNSCore

struct WDNSError: Error, LocalizedError {
    let message: String
    var errorDescription: String? { message }

    static func last() -> WDNSError {
        WDNSError(message: String(cString: wdns_last_error()))
    }
}

struct PrefilterLimitError: Error, LocalizedError, Equatable, Sendable {
    let neededBits: Int
    let limitBits: Int

    var overLimitBits: Int { max(0, neededBits - limitBits) }

    var errorDescription: String? {
        String(localized: "Your selected lists are \(overLimitBits.formatted()) prefilter bits over Apple’s \(limitBits.formatted())-bit limit. Turn off a large list in Filters and try again.")
    }

    static func parse(_ message: String) -> PrefilterLimitError? {
        let prefix = "WDNS_PREFILTER_OVER_LIMIT:"
        guard message.hasPrefix(prefix) else { return nil }
        let parts = message.dropFirst(prefix.count).split(separator: ":")
        guard parts.count == 2, let needed = Int(parts[0]), let limit = Int(parts[1]), limit > 0 else { return nil }
        return PrefilterLimitError(neededBits: needed, limitBits: limit)
    }
}

enum Verdict: UInt32, Codable, Sendable {
    case passDefault = 0
    case passDisabled = 1
    case passPaused = 2
    case passAppAlwaysAllow = 3
    case passAppAllow = 4
    case passUserAllow = 5
    case passException = 6
    case passListAllow = 7
    case blockApp = 16
    case blockUser = 17
    case blockList = 18

    var blocks: Bool { rawValue >= 16 }
    /// A pass due to a pause, an allow or protection being off; its answer
    /// is cached only briefly (policy.rs, verdict_short_ttl).
    var shortTTL: Bool { wdns_verdict_short_ttl(rawValue) }
}

enum Core {
    static func scheduleActive(days: UInt8, start: UInt16, end: UInt16, weekday: UInt8, minute: UInt16) -> Bool {
        wdns_schedule_active(days, start, end, weekday, minute)
    }

    private static func owned(_ pointer: UnsafeMutablePointer<CChar>?) throws -> String {
        guard let pointer else { throw WDNSError.last() }
        defer { wdns_string_free(pointer) }
        return String(cString: pointer)
    }

    /// Builds a snapshot from `request` (see `BuildRequest`) and returns the report.
    static func build(_ request: BuildRequest) throws -> BuildReport {
        let json = String(decoding: try JSONEncoder().encode(request), as: UTF8.self)
        let report = try owned(wdns_build(json))
        return try JSONDecoder().decode(BuildReport.self, from: Data(report.utf8))
    }

    static func listReport(path: String) throws -> ListReport {
        let report = try owned(wdns_list_report(path))
        return try JSONDecoder().decode(ListReport.self, from: Data(report.utf8))
    }

    /// Which of `lists` (id, file path) block or allow `name`, and by which entry.
    static func explain(_ name: String, lists: [(id: String, path: String)]) throws -> [Explanation] {
        let request: [String: Any] = ["name": name, "lists": lists.map { [$0.id, $0.path] }]
        let json = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
        let reply = try owned(wdns_explain(json))
        return try JSONDecoder().decode([Explanation].self, from: Data(reply.utf8))
    }

    /// Lowercase, no trailing dot, Punycode; nil for names DNS can't match.
    static func normalize(domain: String) -> String? {
        try? owned(wdns_normalize_domain(domain))
    }

    /// Lowercase domain or `host/path` prefix (up to 4 path segments) for the
    /// iOS URL filter; nil for invalid entries.
    static func normalize(urlKey: String) -> String? {
        try? owned(wdns_normalize_url_key(urlKey))
    }

    /// One adblock rule (`||example.com^$all`) as a domain, or with `paths`
    /// also `host/path`; nil when it can't be kept as written.
    static func convert(rule: String, paths: Bool) -> (key: String, allow: Bool)? {
        guard let key = try? owned(wdns_convert_rule(rule, paths)) else { return nil }
        return key.hasPrefix("@@") ? (String(key.dropFirst(2)), true) : (key, false)
    }

    /// Builds the iOS URL filter's Bloom filter from the selected lists'
    /// keys, verified to match no other key in the shared database (build
    /// plan §10.1), and writes its bit array to `request.output_bits`.
    static func bloomVerify(_ request: BloomRequest) throws -> BloomSummary {
        let json = String(decoding: try JSONEncoder().encode(request), as: UTF8.self)
        do {
            let summary = try owned(wdns_bloom_verify(json))
            return try JSONDecoder().decode(BloomSummary.self, from: Data(summary.utf8))
        } catch let err as WDNSError {
            if let limitErr = PrefilterLimitError.parse(err.message) {
                throw limitErr
            }
            throw err
        }
    }

    static func pauseUntil(now: UInt64, seconds: UInt64) -> UInt64 {
        wdns_pause_until(now, seconds)
    }

    static func isPaused(now: UInt64, until: UInt64) -> Bool {
        wdns_is_paused(now, until)
    }
}

struct BuildRequest: Encodable {
    struct List: Encodable {
        var id: String
        var path: String
    }

    struct App: Encodable {
        var app: String
        var always_allow: Bool
        var allow: [String]
        var block: [String]
    }

    var generation: UInt64
    var lists: [List]
    var user_block: [String]
    var user_allow: [String]
    var exceptions: [String]
    var apps: [App]
    var output: String
}

struct FixedBloomParams: Encodable {
    var bit_count: UInt32
    var hash_count: UInt32
    var seed: UInt32
}

struct BloomRequest: Encodable {
    var selected_paths: [String]
    var superset_path: String = ""
    var allow: [String]
    var tolerance: Double
    var max_tries: UInt32 = 32
    var base_seed: UInt64 = 0
    var fixed: FixedBloomParams? = nil
    var output_bits: String
}

struct BloomSummary: Decodable, Sendable {
    var seed: UInt32
    var tries: UInt32
    var bit_count: UInt32
    var raw_bit_count: UInt32? = nil
    var hash_count: UInt32
    var item_count: Int
    var excluded_checked: Int
    var allowed_out: Int
    var conflicts: [String]
}

/// Domains in pasted text or a hosts file: one per line or separated by
/// spaces or commas, `0.0.0.0 name` and `127.0.0.1 name` lines, `#`
/// comments. Normalized; `skipped` counts tokens that aren't domains,
/// including words without a dot.
enum DomainText {
    /// Apple’s App Privacy Report is NDJSON. Ignore resource access, browsing context and timestamps.
    static func reportDomains(_ data: Data) -> [String: Set<String>] {
        struct Entry: Decodable { let type, bundleID, domain: String }
        let decoder = JSONDecoder()
        var apps: [String: Set<String>] = [:]
        var remaining = data[...]
        while !remaining.isEmpty {
            let end = remaining.firstIndex(of: 10) ?? remaining.endIndex
            let line = remaining[..<end]
            remaining = remaining[end...].dropFirst()
            guard !line.isEmpty, let entry = try? decoder.decode(Entry.self, from: line), entry.type == "networkActivity",
                  !entry.bundleID.isEmpty, entry.bundleID.utf8.count <= 255,
                  entry.domain.contains("."), let host = Core.normalize(domain: entry.domain) else { continue }
            apps[entry.bundleID, default: []].insert(host)
        }
        return apps
    }

    /// The sites in pasted text: plain domains (with `paths` also `host/path`),
    /// hosts files and adblock rules, whose `@@` exceptions come back in
    /// `allowed`. A rule that can't be kept as written is skipped whole, so
    /// `a.com##.ad` never blocks a.com.
    static func parse(_ text: String, paths: Bool = false) -> (domains: [String], allowed: [String], skipped: Int) {
        var domains: [String] = [], allowed: [String] = [], skipped = 0
        for raw in lines(text) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("!") || (line.hasPrefix("[") && line.hasSuffix("]")) { continue }
            if isCosmetic(line) { skipped += 1; continue }
            let content = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
            var words = content.split(whereSeparator: \.isWhitespace).map(String.init)
            if let first = words.first, ["0.0.0.0", "127.0.0.1", "::", "::1"].contains(first) { words.removeFirst() }
            for word in words {
                if isRule(word) {
                    guard let rule = Core.convert(rule: word, paths: paths) else { skipped += 1; continue }
                    if rule.allow { allowed.append(rule.key) } else { domains.append(rule.key) }
                    continue
                }
                for token in word.split(separator: ",").map(String.init) where token != "localhost" {
                    // A word with no dot is prose or junk, not a domain to block.
                    let site = paths ? sanitizeURLKey(token) : token.contains(".") ? Core.normalize(domain: token) : nil
                    if let site { domains.append(site) } else { skipped += 1 }
                }
            }
        }
        return (domains, allowed, skipped)
    }

    /// A one-line field turns a paste's newlines into spaces, so there each
    /// `||`, `@@` or page rule starts a new line: a comment or a page rule
    /// doesn't take the rest of the paste with it.
    private static func lines(_ text: String) -> [String] {
        let lines = text.split(whereSeparator: \.isNewline).map(String.init)
        guard lines.count == 1 else { return lines }
        return lines[0].split(whereSeparator: \.isWhitespace).reduce(into: []) { out, word in
            if out.isEmpty || word.hasPrefix("||") || word.hasPrefix("@@") || isCosmetic(String(word)) { out.append(String(word)) } else { out[out.count - 1] += " \(word)" }
        }
    }

    /// Adblock syntax, which commas and slashes don't split: `||a.com^$all`,
    /// `@@||a.com^`, `|https://a.com/x`, `/regex/`, `a.com/x.js$all`.
    static func isRule(_ word: String) -> Bool {
        ["||", "@@", "|", "/"].contains(where: word.hasPrefix) || (word.contains("$") && !word.contains("://"))
    }

    /// The site a typed adblock rule is about; anything else as it was typed.
    static func unwrapped(_ text: String, paths: Bool) -> String {
        let word = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return isRule(word) ? Core.convert(rule: word, paths: paths)?.key ?? text : text
    }

    /// `a.com##.ad`, `a.com#@#.ad`, `a.com$$script`: rules for a page's contents.
    /// A `#` after a space, or at the start, is a comment.
    private static func isCosmetic(_ line: String) -> Bool {
        if !line.contains("://"), line.contains("$$") || line.contains("$@$") { return true }
        guard let hash = line.firstIndex(of: "#"), hash > line.startIndex, !line[line.index(before: hash)].isWhitespace else { return false }
        return ["##", "#@", "#?", "#$", "#%"].contains(where: line[hash...].hasPrefix)
    }

    /// Normalizes a single domain (stripping any scheme, port, or path) and
    /// requires at least one dot. An adblock rule gives the site it's about.
    static func sanitize(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if isCosmetic(trimmed) { return nil }
        if isRule(trimmed) {
            guard let key = Core.convert(rule: trimmed, paths: false)?.key, key.contains(".") else { return nil }
            return key
        }
        let noFrag = trimmed.split(separator: "#", maxSplits: 1).first.map(String.init) ?? trimmed
        let noQuery = noFrag.split(separator: "?", maxSplits: 1).first.map(String.init) ?? noFrag
        let body = noQuery
            .replacingOccurrences(of: "https://", with: "", options: [.anchored, .caseInsensitive])
            .replacingOccurrences(of: "http://", with: "", options: [.anchored, .caseInsensitive])
        guard let hostRaw = body.split(separator: "/", maxSplits: 1).first else { return nil }
        let hostOnly = hostRaw.split(separator: ":", maxSplits: 1).first.map(String.init) ?? String(hostRaw)
        guard let host = Core.normalize(domain: hostOnly), host.contains(".") else { return nil }
        return host
    }

    /// Normalizes a single domain or URL (stripping ?query/#fragment and capping
    /// at 4 path segments) and requires at least one dot in the host. An
    /// adblock rule gives the site or path it's about.
    static func sanitizeURLKey(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if isCosmetic(trimmed) { return nil }
        if isRule(trimmed) {
            guard let key = Core.convert(rule: trimmed, paths: true)?.key,
                  key.split(separator: "/", maxSplits: 1).first?.contains(".") == true else { return nil }
            return key
        }
        let noFrag = trimmed.split(separator: "#", maxSplits: 1).first.map(String.init) ?? trimmed
        let noQuery = noFrag.split(separator: "?", maxSplits: 1).first.map(String.init) ?? noFrag
        let body = noQuery
            .replacingOccurrences(of: "https://", with: "", options: [.anchored, .caseInsensitive])
            .replacingOccurrences(of: "http://", with: "", options: [.anchored, .caseInsensitive])
        let parts = body.split(separator: "/", maxSplits: 1)
        guard let hostRaw = parts.first else { return nil }
        let hostOnly = hostRaw.split(separator: ":", maxSplits: 1).first.map(String.init) ?? String(hostRaw)
        let candidate: String
        if parts.count > 1 {
            let segs = parts[1].split(separator: "/").filter { !$0.isEmpty }.prefix(4)
            candidate = segs.isEmpty ? hostOnly : "\(hostOnly)/\(segs.joined(separator: "/"))"
        } else {
            candidate = hostOnly
        }
        guard let normalized = Core.normalize(urlKey: candidate),
              normalized.split(separator: "/", maxSplits: 1).first?.contains(".") == true else { return nil }
        return normalized
    }

    /// Valid URL-key prefix choices for a pasted URL (deepest path prefix down to
    /// bare host, then parent site domain).
    static func prefixChoices(for raw: String) -> [String] {
        guard let full = sanitizeURLKey(raw) else { return [] }
        var out: [String] = []
        let parts = full.split(separator: "/", maxSplits: 1)
        let host = String(parts[0])
        if parts.count > 1 {
            let segs = parts[1].split(separator: "/")
            for n in stride(from: segs.count, through: 1, by: -1) {
                out.append("\(host)/\(segs.prefix(n).joined(separator: "/"))")
            }
        }
        let labels = host.split(separator: ".")
        let second: Set<Substring> = ["co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go", "gob", "nic", "mil", "ltd", "plc", "sch"]
        let shortest = (labels.count >= 3 && labels.last?.count == 2 && second.contains(labels[labels.count - 2])) ? 3 : 2
        if labels.count >= shortest {
            for i in 0...(labels.count - shortest) {
                out.append(labels[i...].joined(separator: "."))
            }
        } else {
            out.append(host)
        }
        return out
    }

    /// More than one domain, so it should be parsed as a list.
    static func isSeveral(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).contains(where: { $0 == " " || $0 == "," || $0.isNewline })
    }

    /// One domain per line, sorted; what `parse` reads back.
    static func exportPlain(_ domains: [String]) -> String {
        guard !domains.isEmpty else { return "" }
        return domains.sorted().joined(separator: "\n") + "\n"
    }

    /// A hosts file that blocks the domains, sorted (path rules are skipped).
    static func exportHosts(_ domains: [String]) -> String {
        let lines = ["# Exported from wDNS"] + domains.filter { !$0.contains("/") }.sorted().map { "0.0.0.0 \($0)" }
        return lines.joined(separator: "\n") + "\n"
    }
}

/// What one list says about a name (Core.explain).
struct Explanation: Codable, Sendable, Hashable {
    var id: String
    var block: String?
    var allow: String?
}

struct ListReport: Decodable, Sendable, Equatable {
    var accepted: [String: UInt64]
    var ignored: [String: UInt64]
    var rejected: [String: UInt64]
    var acceptedTotal: UInt64 { accepted.values.reduce(0, +) }
    var rejectedTotal: UInt64 { rejected.values.reduce(0, +) }
}

struct BuildReport: Decodable, Sendable {
    struct List: Decodable, Sendable {
        var id: String
        var domains: UInt64
        var report: ListReport
    }

    var generation: UInt64
    var lists: [List]
    var block: Int
    var block_subdomains: Int
    var allow: Int
    var invalid_rules: [String]
    var millis: UInt64
}

/// The active snapshot, swapped atomically. Safe to use from many threads.
final class Matcher: @unchecked Sendable {
    private let handle: OpaquePointer

    init() {
        handle = wdns_matcher_new()
    }

    deinit {
        wdns_matcher_free(handle)
    }

    enum SwapResult: Equatable {
        case swapped
        case notNewer
        case rejected(String)
    }

    func swap(to url: URL) -> SwapResult {
        switch wdns_matcher_swap(handle, url.path) {
        case 1: .swapped
        case 0: .notNewer
        default: .rejected(WDNSError.last().message)
        }
    }

    var generation: UInt64 { wdns_matcher_generation(handle) }
    var blockCount: UInt64 { wdns_matcher_block_count(handle) }

    func lookup(_ name: String, app: String?, enabled: Bool, paused: Bool) -> Verdict {
        let code = wdns_matcher_lookup(handle, name, app, enabled, paused)
        return Verdict(rawValue: code) ?? .passDefault
    }

    /// The settings the filter decides with (core filter.rs).
    func use(_ settings: Settings) {
        guard let json = try? JSONEncoder().encode(settings) else { return }
        _ = wdns_matcher_settings(handle, String(decoding: json, as: UTF8.self))
    }

    struct Decision {
        var verdict: Verdict
        /// Why, when not plain lists: "mode:Work", "bypass:doh", "cname:x", "rebinding".
        var reason: String?
        /// Belongs in the lookup log.
        var log: Bool

        fileprivate init(_ p: WdnsPlan) {
            verdict = Verdict(rawValue: p.verdict) ?? .passDefault
            log = p.log
            let text = withUnsafeBytes(of: p.reason) { String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self) }
            reason = text.isEmpty ? nil : text
        }
    }

    enum Plan {
        case answer(Data, Decision)
        case forward(Decision)
    }

    /// Answer `query` (whose question is `name`) now, or forward it.
    func plan(_ query: Data, name: String, app: String?, clock: WdnsClock = .now) -> Plan {
        var plan = WdnsPlan(), clock = clock
        var out = [UInt8](repeating: 0, count: query.count + 64)
        let length = query.withUnsafeBytes { q in
            wdns_matcher_plan(handle, q.bindMemory(to: UInt8.self).baseAddress, query.count, name, app, &clock, &plan, &out, out.count)
        }
        return plan.answer ? .answer(Data(out[0..<length]), Decision(plan)) : .forward(Decision(plan))
    }

    /// The answer to give for the upstream's `response`, blocked after all
    /// when its CNAME points at a blocked name or it rebinds (reason set).
    func review(_ query: Data, name: String, app: String?, verdict: Verdict, log: Bool = false, response: Data, split: Bool, clock: WdnsClock = .now) -> (Data, Decision) {
        var plan = WdnsPlan(), clock = clock
        plan.verdict = verdict.rawValue
        plan.log = log
        var out = [UInt8](repeating: 0, count: max(response.count, query.count + 64))
        let length = query.withUnsafeBytes { q in
            response.withUnsafeBytes { r in
                wdns_matcher_review(handle, q.bindMemory(to: UInt8.self).baseAddress, query.count, name, app,
                                    r.bindMemory(to: UInt8.self).baseAddress, response.count, split, &clock, &plan, &out, out.count)
            }
        }
        return (length > 0 ? Data(out[0..<length]) : response, Decision(plan))
    }

    /// The verdict for a connection's server name, with modes and allows for a while.
    func check(_ name: String, app: String?, clock: WdnsClock = .now) -> Decision {
        var plan = WdnsPlan(), clock = clock
        _ = wdns_matcher_check(handle, name, app, &clock, &plan)
        return Decision(plan)
    }

    /// Paused by hand, or off on this network.
    var paused: Bool {
        var clock = WdnsClock.now
        return wdns_matcher_paused(handle, &clock)
    }
}

extension WdnsClock {
    /// Now, with the local weekday and minute that schedules use.
    static var now: WdnsClock { at(.now) }

    static func at(_ date: Date, calendar: Calendar = .current) -> WdnsClock {
        let c = calendar.dateComponents([.weekday, .hour, .minute], from: date)
        return WdnsClock(now: UInt64(max(0, date.timeIntervalSince1970)), weekday: UInt8((c.weekday ?? 1) - 1),
                         minute: UInt16((c.hour ?? 0) * 60 + (c.minute ?? 0)))
    }
}

/// Resolver and filter health (build plan §10.5), proven in core/proofs.
final class Health: @unchecked Sendable {
    private let handle: OpaquePointer

    init(threshold: UInt32 = 3) {
        handle = wdns_health_new(threshold)
    }

    deinit {
        wdns_health_free(handle)
    }

    enum Event: UInt32 {
        case dohOK = 0
        case dohFail = 1
        case filterLoaded = 2
        case filterFailed = 3
        case setFallback = 4
        case setUpstream = 5
    }

    struct State: Equatable {
        var failures: UInt32
        var degraded: Bool
        var filterAvailable: Bool
        var plaintext: Bool
    }

    @discardableResult
    func send(_ event: Event, _ argument: UInt32 = 0) -> State {
        var out = WdnsHealthState()
        wdns_health_event(handle, event.rawValue, argument, &out)
        return State(out)
    }

    var state: State {
        var out = WdnsHealthState()
        wdns_health_get(handle, &out)
        return State(out)
    }
}

private extension Health.State {
    init(_ s: WdnsHealthState) {
        self.init(
            failures: s.failures,
            degraded: s.degraded,
            filterAvailable: s.filter_available,
            plaintext: s.route == UInt32(WDNS_ROUTE_PLAINTEXT)
        )
    }
}

enum DNSMessage {
    struct Question {
        var name: String
        var type: UInt16
    }

    static func question(_ query: Data) -> Question? {
        var name = [CChar](repeating: 0, count: 256)
        var type: UInt16 = 0
        let length = query.withUnsafeBytes { bytes in
            wdns_dns_question(bytes.bindMemory(to: UInt8.self).baseAddress, query.count, &name, name.count, &type)
        }
        guard length >= 0 else { return nil }
        return Question(name: String(cString: name), type: type)
    }

    static func servfail(_ query: Data) -> Data? {
        answer(query, wdns_dns_servfail)
    }

    private static func answer(
        _ query: Data,
        _ make: (UnsafePointer<UInt8>?, Int, UnsafeMutablePointer<UInt8>?, Int) -> Int
    ) -> Data? {
        var out = [UInt8](repeating: 0, count: query.count + 64)
        let length = query.withUnsafeBytes { bytes in
            make(bytes.bindMemory(to: UInt8.self).baseAddress, query.count, &out, out.count)
        }
        return length > 0 ? Data(out[0..<length]) : nil
    }
}

/// The server name in a TLS ClientHello (core/src/tls.rs).
enum TLSHello {
    enum Result: Equatable {
        case name(String)
        /// This many bytes from the start of the connection are needed.
        case need(Int)
        case none
    }

    /// A TLS record's largest size with its header.
    static let maxRecord = 16_389

    static func serverName(_ bytes: Data) -> Result {
        var name = [CChar](repeating: 0, count: 256)
        let n = bytes.withUnsafeBytes { raw in
            wdns_tls_sni(raw.bindMemory(to: UInt8.self).baseAddress, bytes.count, &name, name.count)
        }
        if n > 0 { return .name(String(cString: name)) }
        if n < 0 { return .need(Int(-n)) }
        return .none
    }
}
