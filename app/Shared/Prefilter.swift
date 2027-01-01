//
//  Prefilter.swift
//  wDNS
//
//  The iOS/macOS URL filter's Bloom filter, built by the app and handed to the
//  system by the extension: the bit array, feed helpers, and metadata.
//

import Compression
import Foundation

/// Server endpoints and token from Info.plist (WDNS_PIR_URL, WDNS_ISSUER_URL,
/// WDNS_DOWNLOADS_URL, WDNS_SUBMIT_URL, WDNS_ACCESS_TOKEN).
enum Server {
    private static func value(_ key: String) -> String {
        Bundle.main.object(forInfoDictionaryKey: key) as? String ?? ""
    }
    private static func pirConfiguration(_ key: String) -> URL? {
        (Bundle.main.object(forInfoDictionaryKey: "NSPIRConfiguration") as? [String: String])?[key].flatMap(URL.init(string:))
    }
    static var pir: URL? { pirConfiguration("PIRServerURL") }
    static var issuer: URL? { pirConfiguration("PrivacyPassIssuerURL") }
    static var downloads: URL? { URL(string: value("WDNSDownloadsURL")) }
    static var submit: URL? { URL(string: value("WDNSSubmitURL")) }
    static var accessToken: String { value("WDNSAccessToken") }
}

struct Manifest: Decodable, Sendable {
    struct List: Decodable, Sendable {
        var id: String
        var keys: Int
        var allowlist: Bool? = nil
        var has_paths: Bool? = nil
        var isAllowlist: Bool { allowlist ?? false }
    }
    struct FixedBloom: Decodable, Sendable {
        var bit_count: UInt32
        var hash_count: UInt32
        var seed: UInt32
        var tolerance: Double?
    }
    var version: String
    /// Where this version's files are, relative to the download server ("v/<version>/").
    var base: String?
    var lists: [List]
    var url_paths_bloom: FixedBloom?
    /// Server-verified Bloom parameters for standard presets, keyed by
    /// canonical sorted comma-joined block list IDs.
    var verified_blooms: [String: FixedBloom]?

    /// Returns server-verified Bloom parameters for an exact set of block list
    /// IDs (only valid when no allow entries or extra block keys are applied).
    func verifiedBloom(for blockIDs: [String]) -> FixedBloom? {
        guard !blockIDs.isEmpty else { return nil }
        let key = blockIDs.sorted().joined(separator: ",")
        if let bloom = verified_blooms?[key] { return bloom }
        if key == "url-paths", let bloom = url_paths_bloom { return bloom }
        return nil
    }

    /// Keep zero counts visible for diagnostics, but never build from an empty feed.
    func usableIDs(_ selected: [String]) -> [String] {
        let available = Set(lists.filter { $0.keys > 0 }.map(\.id))
        return selected.filter(available.contains)
    }

    private static var savedCounts: Saved<[String: Int]> { Saved("publishedRuleCounts") }

    static var cachedCounts: [String: Int] {
        savedCounts.load() ?? [:]
    }

    static func read(_ data: Data) throws -> Manifest {
        let manifest = try JSONDecoder().decode(Self.self, from: data)
        let counts = Dictionary(manifest.lists.map { ($0.id, $0.keys) }, uniquingKeysWith: max)
        if savedCounts.load() != counts {
            savedCounts.save(counts)
        }
        return manifest
    }
}

extension Prefilter {
    /// The filter the system's cache of answers was last cleared for.
    static var cacheResetFor: String? {
        get { Saved("cacheResetFor").load() }
        set { Saved("cacheResetFor").save(newValue) }
    }
}

struct Prefilter: Codable, Equatable, Sendable {
    var tag: String
    var bitCount: Int
    /// Uncapped Bloom bits needed at wDNS's target tolerance before Apple's 60M-bit cap.
    var neededBitCount: Int? = nil
    var hashCount: Int
    var murmurSeed: UInt32
    var databaseVersion: String
    /// Unique bit file per build so saving this record switches bits and params together.
    var bitsFile: String
    var lists: [String]
    var allowed: [String]
    var blocked: [String]
    var customLists: [URL]
    var waiting: [String]
    var probe: String?
    /// An automatic update can be built long before iOS fetches it. Only
    /// test a site known to be on the filter iOS actually has.
    struct PreviousProbe: Codable, Equatable, Sendable {
        let tag: String
        let site: String
    }
    var previousProbe: PreviousProbe?

    func probe(for delivered: String?) -> String? {
        if delivered == tag { return probe }
        guard isSyncingAutomaticUpdate(delivered: delivered), previousProbe?.tag == delivered else { return nil }
        return previousProbe?.site
    }

    func needsCacheRefresh(delivered: String?, resetFor: String?) -> Bool {
        tag == delivered && tag != resetFor
    }

    /// True when the filter contains any host/path key (enables OS 27 path enumeration).
    var hasPathKeys = false
    /// True when rebuilt only for a newer nightly database version.
    var automaticUpdate = false

    init(tag: String, bitCount: Int, neededBitCount: Int? = nil, hashCount: Int, murmurSeed: UInt32, databaseVersion: String,
         bitsFile: String, lists: [String], allowed: [String], blocked: [String], customLists: [URL],
         waiting: [String], hasPathKeys: Bool = false, automaticUpdate: Bool = false) {
        self.tag = tag
        self.bitCount = bitCount
        self.neededBitCount = neededBitCount
        self.hashCount = hashCount
        self.murmurSeed = murmurSeed
        self.databaseVersion = databaseVersion
        self.bitsFile = bitsFile
        self.lists = lists
        self.allowed = allowed
        self.blocked = blocked
        self.customLists = customLists
        self.waiting = waiting
        self.hasPathKeys = hasPathKeys
        self.automaticUpdate = automaticUpdate
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        tag = try c.decode(String.self, forKey: .tag)
        bitCount = try c.decode(Int.self, forKey: .bitCount)
        neededBitCount = try c.decodeIfPresent(Int.self, forKey: .neededBitCount)
        hashCount = try c.decode(Int.self, forKey: .hashCount)
        murmurSeed = try c.decode(UInt32.self, forKey: .murmurSeed)
        databaseVersion = try c.decode(String.self, forKey: .databaseVersion)
        bitsFile = try c.decodeIfPresent(String.self, forKey: .bitsFile) ?? "prefilter.bits"
        lists = try c.decodeIfPresent([String].self, forKey: .lists) ?? []
        allowed = try c.decodeIfPresent([String].self, forKey: .allowed) ?? []
        blocked = try c.decodeIfPresent([String].self, forKey: .blocked) ?? []
        customLists = try c.decodeIfPresent([URL].self, forKey: .customLists) ?? []
        waiting = try c.decodeIfPresent([String].self, forKey: .waiting) ?? []
        probe = try c.decodeIfPresent(String.self, forKey: .probe)
        previousProbe = try c.decodeIfPresent(PreviousProbe.self, forKey: .previousProbe)
        hasPathKeys = try c.decodeIfPresent(Bool.self, forKey: .hasPathKeys) ?? false
        automaticUpdate = try c.decodeIfPresent(Bool.self, forKey: .automaticUpdate) ?? false
    }

    func isSyncingAutomaticUpdate(delivered: String?) -> Bool {
        guard automaticUpdate, let delivered, !delivered.isEmpty else { return false }
        return delivered != tag
    }

    var bitsURL: URL { GroupIdentifier.container.appendingPathComponent(bitsFile) }

    func hasCompleteBits(file: URL? = nil) -> Bool {
        guard bitCount > 0 else { return false }
        let bytes = try? FileManager.default.attributesOfItem(atPath: (file ?? bitsURL).path)[.size] as? Int
        return bytes == (bitCount - 1) / 8 + 1
    }

    #if os(macOS)
    /// A delivery receipt survives a system stop. Only a running filter can use it.
    func runningTag(running: Bool, delivered: String?) -> String? {
        running && delivered == tag ? tag : nil
    }

    /// A refresh checks the manifest. Only changed inputs or missing bits need a new tag.
    func reusable(prefix: String, version: String, lists: [String], allowed: [String],
                  blocked: [String] = [], custom: [URL] = [], file: URL? = nil) -> Bool {
        guard tag.hasPrefix(prefix), databaseVersion == version, Set(self.lists) == Set(lists),
              Set(self.allowed) == Set(allowed), Set(self.blocked) == Set(blocked),
              Set(customLists) == Set(custom) else { return false }
        return hasCompleteBits(file: file)
    }
    #endif

    static func newBitsFile() -> String { "prefilter-\(UUID().uuidString).bits" }
    static var deliveredURL: URL { GroupIdentifier.container.appendingPathComponent("prefilter.delivered") }

    static var delivered: String? {
        (try? String(contentsOf: deliveredURL, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func markDelivered(_ tag: String) {
        try? Data(tag.utf8).write(to: deliveredURL, options: .atomic)
    }

    static func clearDelivered() {
        try? FileManager.default.removeItem(at: deliveredURL)
    }
    static var url: URL { GroupIdentifier.container.appendingPathComponent("prefilter.json") }

    static func load() -> Prefilter? {
        (try? Data(contentsOf: url)).flatMap { try? JSONDecoder().decode(Prefilter.self, from: $0) }
    }

    /// Saves the record, then removes bit files older than the previous build's.
    func save() throws {
        let previous = Self.load()?.bitsFile
        try JSONEncoder().encode(self).write(to: Self.url, options: .atomic)
        let keep = Set([bitsFile, previous].compactMap { $0 })
        let names = (try? FileManager.default.contentsOfDirectory(atPath: GroupIdentifier.container.path)) ?? []
        for name in names where name.hasPrefix("prefilter") && name.hasSuffix(".bits") && !keep.contains(name) {
            try? FileManager.default.removeItem(at: GroupIdentifier.container.appendingPathComponent(name))
        }
    }
}

/// Shared Bloom prefilter capacity math against Apple's 60M-bit (7.5 MB) NEURLFilter limit.
enum PrefilterCapacity {
    static let maxBits = 60_000_000
    /// Tolerance used for superset-verified builds (`FilterFeed.buildBloomRequest`).
    static let tolerance = 1e-8
    /// Exact Bloom bits per unique rule at `tolerance`: -ln(p) / ln(2)^2 (~38.34 bits/rule).
    static let bitsPerRule: Double = -Foundation.log(tolerance) / (Foundation.log(2.0) * Foundation.log(2.0))

    static func bits(forRules rules: Int) -> Int {
        guard rules > 0 else { return 0 }
        return Int(ceil(Double(rules) * bitsPerRule))
    }

    static func overLimitBits(neededBits: Int) -> Int {
        max(0, neededBits - maxBits)
    }

    static func compactBits(_ bits: Int) -> String {
        bits.formatted(.number.notation(.compactName).precision(.fractionLength(0...1)))
    }

    struct OverLimitRecord: Equatable, Sendable {
        var lists: Set<String>
        var blockedCount: Int
        var neededBits: Int
    }

    struct Snapshot: Equatable, Sendable {
        /// Actual built bits (capped at `maxBits`), or estimated bits for a pending selection.
        var bits: Int
        /// Uncapped bits needed at target tolerance (may exceed `maxBits`).
        var neededBits: Int
        /// True when summed from list counts before deduplication.
        var estimated: Bool

        var overLimitBits: Int { PrefilterCapacity.overLimitBits(neededBits: neededBits) }
        var isOverLimit: Bool { overLimitBits > 0 }
        var fraction: Double { Double(neededBits) / Double(PrefilterCapacity.maxBits) }
        var isNearLimit: Bool { fraction >= 0.85 }
    }

    static func snapshot(
        selectedLists: [String],
        allowlistIDs: Set<String>,
        blockedCount: Int,
        ruleCount: (String) -> Int?,
        prefilter: Prefilter?,
        builtMatchesSelection: Bool,
        builtRuleCount: Int,
        overLimitFailure: OverLimitRecord?
    ) -> Snapshot? {
        let blockLists = Set(selectedLists.filter { !allowlistIDs.contains($0) })
        if let failure = overLimitFailure, failure.lists == blockLists, failure.blockedCount == blockedCount {
            return Snapshot(bits: min(failure.neededBits, maxBits), neededBits: failure.neededBits, estimated: false)
        }
        if builtMatchesSelection, let prefilter, prefilter.bitCount > 0 {
            let needed: Int
            if let recorded = prefilter.neededBitCount {
                needed = max(prefilter.bitCount, recorded)
            } else if prefilter.bitCount >= maxBits && builtRuleCount > 0 {
                needed = max(prefilter.bitCount, bits(forRules: builtRuleCount))
            } else {
                needed = prefilter.bitCount
            }
            return Snapshot(bits: prefilter.bitCount, neededBits: needed, estimated: false)
        }
        let summedRules = blockLists.reduce(0) { $0 + (ruleCount($1) ?? 0) } + max(0, blockedCount)
        guard summedRules > 0 else { return nil }
        let estimatedNeeded = bits(forRules: summedRules)
        return Snapshot(bits: min(estimatedNeeded, maxBits), neededBits: estimatedNeeded, estimated: true)
    }
}

/// Shared Foundation-only feed download, caching, and Bloom preparation helpers
/// used by both iOS `FilterBuild` and macOS `MacURLFilter` (safe in URL filter extensions).
enum FilterFeed {
    struct FeedError: Error, LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    struct Partition: Sendable {
        var blockIDs: [String]
        var allowListIDs: [String]
        var fixedBloom: Manifest.FixedBloom?
        var manifestByID: [String: Manifest.List]
    }

    struct CustomBlocked: Sendable {
        var listPath: String?
        var waiting: [String]
        var hasPaths: Bool
    }

    struct PreparedBuild: Sendable {
        var listPaths: [String]
        var superset: URL?
        var effectiveAllowed: [String]
        var waiting: [String]
        var hasPathKeys: Bool
        var fixedBloom: Manifest.FixedBloom?
        var allowListIDs: [String]
    }

    private struct CachedManifest: Codable {
        var url: String
        var etag: String?
        var lastModified: String?
        var data: Data
    }

    private struct SubmitReceipt: Codable, Equatable {
        var url: String
        var domains: [String]
        var lists: [String]
        var at: Double
    }

    private static let savedManifest = Saved<CachedManifest>("cachedManifest")
    private static let savedSubmit = Saved<SubmitReceipt>("lastSubmit")
    /// Re-submit unchanged custom additions weekly (well inside the server's 30-day expiry).
    private static let submitRenewInterval: Double = 7 * 86_400

    static let session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.waitsForConnectivity = false
        cfg.timeoutIntervalForRequest = 30
        return URLSession(configuration: cfg)
    }()

    /// Respects iOS/macOS Low Data Mode for automatic background rebuilds.
    static let backgroundSession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.waitsForConnectivity = false
        cfg.allowsConstrainedNetworkAccess = false
        cfg.timeoutIntervalForRequest = 30
        return URLSession(configuration: cfg)
    }()

    static func fetchManifest(base: URL? = Server.downloads, session: URLSession = session) async throws -> (URL, Manifest) {
        guard let base else { throw FeedError(message: String(localized: "No download server is configured.")) }
        let manifestURL = base.appendingPathComponent("manifest.json")
        var req = URLRequest(url: manifestURL)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let cached = savedManifest.load().flatMap { $0.url == manifestURL.absoluteString ? $0 : nil }
        if let etag = cached?.etag { req.setValue(etag, forHTTPHeaderField: "If-None-Match") }
        if let lastMod = cached?.lastModified { req.setValue(lastMod, forHTTPHeaderField: "If-Modified-Since") }
        let (data, response) = try await session.data(for: req)
        let http = response as? HTTPURLResponse
        let code = http?.statusCode ?? 0
        if code == 304, let cached {
            if let manifest = try? Manifest.read(cached.data) {
                return (base, manifest)
            }
            // Cached payload could not be decoded (e.g. schema change after update): refetch unconditionally.
            savedManifest.save(nil)
            var fresh = URLRequest(url: manifestURL)
            fresh.cachePolicy = .reloadIgnoringLocalCacheData
            let (freshData, freshResponse) = try await session.data(for: fresh)
            let freshHTTP = freshResponse as? HTTPURLResponse
            let freshCode = freshHTTP?.statusCode ?? 0
            guard freshCode == 200 else {
                throw FeedError(message: String(localized: "Couldn't reach the wDNS download server (HTTP \(freshCode))."))
            }
            let manifest = try Manifest.read(freshData)
            savedManifest.save(CachedManifest(
                url: manifestURL.absoluteString,
                etag: freshHTTP?.value(forHTTPHeaderField: "ETag"),
                lastModified: freshHTTP?.value(forHTTPHeaderField: "Last-Modified"),
                data: freshData
            ))
            return (base, manifest)
        }
        guard code == 200 else {
            throw FeedError(message: String(localized: "Couldn't reach the wDNS download server (HTTP \(code))."))
        }
        let manifest = try Manifest.read(data)
        savedManifest.save(CachedManifest(
            url: manifestURL.absoluteString,
            etag: http?.value(forHTTPHeaderField: "ETag"),
            lastModified: http?.value(forHTTPHeaderField: "Last-Modified"),
            data: data
        ))
        return (base, manifest)
    }

    /// Streams a gzipped feed file for `manifest.version` into `root/db-<version>/<name>`.
    static func cached(_ name: String, manifest: Manifest, base: URL, root: URL, session: URLSession = session) async throws -> URL {
        let file = root.appendingPathComponent("db-\(manifest.version)", isDirectory: true).appendingPathComponent(name)
        if let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
           let size = attrs[.size] as? NSNumber, size.int64Value > 0 {
            return file
        }
        let url = base.appendingPathComponent((manifest.base ?? "") + name + ".gz")
        let (downloadedTemp, response) = try await session.download(for: URLRequest(url: url))
        defer { try? FileManager.default.removeItem(at: downloadedTemp) }
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard code == 200 else {
            throw FeedError(message: String(localized: "Couldn't reach the wDNS download server (HTTP \(code))."))
        }
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        let staging = file.appendingPathExtension("tmp-\(UUID().uuidString)")
        do {
            try await Task.detached {
                try Gzip.inflateFile(from: downloadedTemp, to: staging)
                if FileManager.default.fileExists(atPath: file.path) {
                    try? FileManager.default.removeItem(at: staging)
                } else {
                    try FileManager.default.moveItem(at: staging, to: file)
                }
            }.value
        } catch {
            try? FileManager.default.removeItem(at: staging)
            throw error
        }
        return file
    }

    /// Downloads `names` with bounded concurrency (default 4 in flight).
    static func downloadAll(
        _ names: [String],
        manifest: Manifest,
        base: URL,
        root: URL,
        concurrency: Int = 4,
        session: URLSession = session
    ) async throws -> [String: URL] {
        var downloaded: [String: URL] = [:]
        try await withThrowingTaskGroup(of: (String, URL).self) { group in
            var next = 0
            for _ in 0..<min(concurrency, names.count) {
                let name = names[next]; next += 1
                group.addTask { (name, try await cached(name, manifest: manifest, base: base, root: root, session: session)) }
            }
            while let (name, url) = try await group.next() {
                downloaded[name] = url
                if next < names.count {
                    let more = names[next]; next += 1
                    group.addTask { (more, try await cached(more, manifest: manifest, base: base, root: root, session: session)) }
                }
            }
        }
        return downloaded
    }

    /// Removes cached downloads of older database versions.
    static func pruneCaches(in root: URL, keeping version: String) {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? []
        for name in names where name.hasPrefix("db-") && name != "db-\(version)" {
            try? FileManager.default.removeItem(at: root.appendingPathComponent(name))
        }
    }

    /// Sends added domains and list URLs to `/submit` in batches within server limits.
    /// `jws` is `Plan.entitlementJWS`; the server checks it and doesn't keep it.
    /// Returns a diagnostic message on failure or refusal.
    @discardableResult
    static func submit(
        to url: URL?,
        token: String,
        domains: [String],
        lists: [URL],
        jws: String? = nil,
        session: URLSession = session
    ) async -> String? {
        guard !domains.isEmpty || !lists.isEmpty, let url else { return nil }
        let sortedDomains = Array(Set(domains)).sorted()
        let sortedLists = Array(Set(lists.map(\.absoluteString))).sorted()
        let now = Date().timeIntervalSince1970
        if let prev = savedSubmit.load(),
           prev.url == url.absoluteString,
           prev.domains == sortedDomains,
           prev.lists == sortedLists,
           now - prev.at < submitRenewInterval {
            return nil
        }
        let domainChunks = stride(from: 0, to: sortedDomains.count, by: 500).map { Array(sortedDomains[$0..<min($0 + 500, sortedDomains.count)]) }
        let listChunks = stride(from: 0, to: sortedLists.count, by: 25).map { Array(sortedLists[$0..<min($0 + 25, sortedLists.count)]) }
        let batches = max(domainChunks.count, listChunks.count)
        var issues: [String] = []
        for i in 0..<batches {
            let dBatch = i < domainChunks.count ? domainChunks[i] : []
            let lBatch = i < listChunks.count ? listChunks[i] : []
            var req = URLRequest(url: url, timeoutInterval: 15)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            if !token.isEmpty {
                req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            }
            if let jws, !jws.isEmpty {
                req.setValue(jws, forHTTPHeaderField: "X-App-Store-JWS")
            }
            req.httpBody = try? JSONSerialization.data(withJSONObject: ["domains": dBatch, "lists": lBatch])
            do {
                let (data, response) = try await session.data(for: req)
                let code = (response as? HTTPURLResponse)?.statusCode ?? 0
                guard code == 200 else {
                    issues.append("submit answered \(code)")
                    continue
                }
                struct SubmitReply: Decodable {
                    var accepted: Int?
                    var refused: Int?
                    var rejected: Int?
                }
                if let reply = try? JSONDecoder().decode(SubmitReply.self, from: data) {
                    let denied = (reply.refused ?? 0) + (reply.rejected ?? 0)
                    if denied > 0 {
                        issues.append("submit refused \(denied) entries")
                    }
                } else {
                    issues.append("submit returned unexpected response")
                }
            } catch {
                issues.append("submit: \(error.localizedDescription)")
            }
        }
        if issues.isEmpty {
            savedSubmit.save(SubmitReceipt(url: url.absoluteString, domains: sortedDomains, lists: sortedLists, at: now))
        }
        return issues.isEmpty ? nil : issues.joined(separator: "; ")
    }

    /// Splits usable IDs into block lists vs allowlists and enables the server-verified
    /// Bloom fast path whenever the block lists match a verified preset and there are
    /// no custom blocks (allows only shrink the verified key set, and `verify_fixed`
    /// checks every removed key for zero false positives).
    static func partitionLists(
        availableIDs: [String],
        manifest: Manifest,
        catalogAllowIDs: Set<String>,
        hasUserAllows: Bool,
        hasUserBlocks: Bool
    ) -> Partition {
        let manifestByID = Dictionary(manifest.lists.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        let isAllow: (String) -> Bool = { (manifestByID[$0]?.isAllowlist ?? false) || catalogAllowIDs.contains($0) }
        let blockIDs = availableIDs.filter { !isAllow($0) }
        let allowListIDs = availableIDs.filter(isAllow)
        let fixedBloom = !hasUserBlocks ? manifest.verifiedBloom(for: blockIDs) : nil
        return Partition(blockIDs: blockIDs, allowListIDs: allowListIDs, fixedBloom: fixedBloom, manifestByID: manifestByID)
    }

    static func resolveCustomBlocked(
        _ blocked: [String],
        superset: URL?,
        version: String,
        cachesRoot: URL,
        normalize: (String) -> String,
        intersect: (URL, Set<String>) -> Set<String>
    ) throws -> CustomBlocked {
        guard !blocked.isEmpty, let superset else { return CustomBlocked(listPath: nil, waiting: [], hasPaths: false) }
        let found = intersect(superset, Set(blocked.map(normalize)))
        var listPath: String?
        if !found.isEmpty {
            let file = cachesRoot.appendingPathComponent("db-\(version)/yours.txt")
            try (found.sorted().joined(separator: "\n") + "\n").write(to: file, atomically: true, encoding: .utf8)
            listPath = file.path
        }
        return CustomBlocked(
            listPath: listPath,
            waiting: blocked.filter { !found.contains(normalize($0)) },
            hasPaths: found.contains { $0.contains("/") }
        )
    }

    /// Apple OHTTP / Private Relay hosts that NEURLFilter depends on.
    static let appleRelayHosts = ["mask.icloud.com", "mask-h2.icloud.com", "mask-canary.icloud.com"]

    /// Downloads lists (+ superset unless fast path applies), expands allowlists,
    /// intersects custom blocks against `superset.txt`, and computes `hasPathKeys`.
    static func prepare(
        manifest: Manifest,
        base: URL,
        cachesRoot: URL,
        selectedLists: [String],
        allowed: [String],
        blocked: [String],
        customListIDs: [(id: String, url: URL)],
        catalogAllowIDs: Set<String>,
        urlListIDs: Set<String>,
        session: URLSession = session,
        normalize: (String) -> String,
        intersect: (URL, Set<String>) -> Set<String>
    ) async throws -> PreparedBuild {
        let availableIDs = manifest.usableIDs(selectedLists)
        let needsRelayExempt = availableIDs.contains("hagezi-doh-bypass") || !customListIDs.isEmpty
        let part = partitionLists(
            availableIDs: availableIDs,
            manifest: manifest,
            catalogAllowIDs: catalogAllowIDs,
            hasUserAllows: !allowed.isEmpty || needsRelayExempt,
            hasUserBlocks: !blocked.isEmpty
        )
        let targets = (part.fixedBloom == nil ? ["superset.txt"] : []) + availableIDs.map { "lists/\($0).txt" }
        let downloaded = try await downloadAll(targets, manifest: manifest, base: base, root: cachesRoot, session: session)
        let superset = downloaded["superset.txt"]
        if part.fixedBloom == nil && superset == nil {
            throw FeedError(message: String(localized: "Missing superset from download server."))
        }
        var listPaths = part.blockIDs.compactMap { downloaded["lists/\($0).txt"]?.path }
        var effectiveAllowed = allowed
        if needsRelayExempt {
            effectiveAllowed += Self.appleRelayHosts
        }
        for id in part.allowListIDs {
            guard let fileURL = downloaded["lists/\(id).txt"] else {
                throw FeedError(message: String(localized: "Couldn’t read a downloaded allowlist."))
            }
            let text = try String(contentsOf: fileURL, encoding: .utf8)
            effectiveAllowed += text.split(whereSeparator: \.isNewline).filter { !$0.isEmpty }.map(String.init)
        }
        let custom = try resolveCustomBlocked(
            blocked, superset: superset, version: manifest.version, cachesRoot: cachesRoot,
            normalize: normalize, intersect: intersect
        )
        if let path = custom.listPath { listPaths.append(path) }
        let waiting = customListIDs.filter { item in !manifest.lists.contains { $0.id == item.id } }.map(\.url.absoluteString) + custom.waiting
        let hasPaths = part.blockIDs.contains { part.manifestByID[$0]?.has_paths == true || urlListIDs.contains($0) } || custom.hasPaths
        return PreparedBuild(
            listPaths: listPaths, superset: superset, effectiveAllowed: effectiveAllowed,
            waiting: waiting, hasPathKeys: hasPaths, fixedBloom: part.fixedBloom, allowListIDs: part.allowListIDs
        )
    }

    static func buildBloomRequest<Request>(
        listPaths: [String],
        superset: URL?,
        allowed: [String],
        fixedBloom: Manifest.FixedBloom?,
        bitsFile: String,
        make: (_ selectedPaths: [String], _ supersetPath: String, _ allow: [String], _ tolerance: Double,
               _ maxTries: UInt32, _ baseSeed: UInt64, _ fixed: Manifest.FixedBloom?, _ outputBits: String) -> Request
    ) throws -> Request {
        let output = GroupIdentifier.container.appendingPathComponent(bitsFile).path
        if let fixedBloom {
            return make(listPaths, "", allowed, fixedBloom.tolerance ?? 1e-8, 32, 0, fixedBloom, output)
        }
        guard let superset else { throw FeedError(message: String(localized: "Missing superset from download server.")) }
        // At 1e-8 almost every seed is clean against ~2.5M excluded keys (plan §10.1).
        return make(listPaths, superset.path, allowed, 1e-8, 32, UInt64.random(in: 0...UInt64.max), nil, output)
    }
}

/// gzip files made with `gzip -n`: a 10-byte header, raw DEFLATE, an 8-byte trailer.
enum Gzip {
    struct InvalidError: Error, LocalizedError {
        var errorDescription: String? {
            String(localized: "Couldn't read a download. Try again in a few minutes.")
        }
    }

    /// Streams a `gzip -n` file to disk in 128 KB chunks (~80-100 MB less peak RAM on superset.txt).
    static func inflateFile(from source: URL, to destination: URL) throws {
        let reader = try FileHandle(forReadingFrom: source)
        defer { try? reader.close() }
        let total = try reader.seekToEnd()
        guard total > 18 else { throw InvalidError() }
        try reader.seek(toOffset: 0)
        let header = (try? reader.read(upToCount: 10)) ?? Data()
        guard header.count == 10, header[0] == 0x1f, header[1] == 0x8b, header[3] == 0 else {
            throw InvalidError()
        }
        FileManager.default.createFile(atPath: destination.path, contents: nil)
        let writer = try FileHandle(forWritingTo: destination)
        defer { try? writer.close() }
        var writeErr: Error?
        let filter = try OutputFilter(.decompress, using: .zlib) { chunk in
            guard let chunk, !chunk.isEmpty, writeErr == nil else { return }
            do { try writer.write(contentsOf: chunk) } catch { writeErr = error }
        }
        var remaining = Int(total) - 18
        while remaining > 0 {
            let chunk = (try? reader.read(upToCount: min(128 * 1024, remaining))) ?? Data()
            if chunk.isEmpty { break }
            remaining -= chunk.count
            try filter.write(chunk)
            if let writeErr { throw writeErr }
        }
        try filter.finalize()
        if let writeErr { throw writeErr }
    }
}
