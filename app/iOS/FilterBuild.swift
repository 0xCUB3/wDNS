//
//  FilterBuild.swift
//  wDNS (iOS)
//
//  Downloads what a filter needs and builds it, for the app and for the
//  background update. Not tied to the UI.
//

import Foundation
import os

private let log = Logger(subsystem: Bundles.app, category: "build")

/// The last time a filter was built, for Home.
struct BuildRecord: Codable, Sendable {
    var date: Date
    var background: Bool
    var domains: Int
    var error: String?
    /// Blocked domains an allow can't reach, as of this build (Rules shows them).
    var conflicts: [String]? = nil

    static func load() -> BuildRecord? { Saved("lastBuild").load() }

    func save() { Saved("lastBuild").save(self) }
}

enum FilterBuild {
    struct Result: Sendable {
        var prefilter: Prefilter
        var summary: BloomSummary
        var manifest: Manifest
    }

    /// Serializes builds so foreground refreshes, Apply, and background tasks never race.
    /// Code running inside the gate must call `build`, never `run` or `runForNewDatabase`.
    private static let gate = Gate()

    static func run(_ settings: Settings, progress: @escaping @Sendable (String) async -> Void = { _ in }) async throws -> Result {
        try await gate.serialized { try await build(settings, automaticUpdate: false, progress: progress) }
    }

    /// Rebuilds for a newer database version using the active filter's choices.
    static func runForNewDatabase(background: Bool = false) async throws -> Result? {
        let session = background ? FilterFeed.backgroundSession : FilterFeed.session
        return try await gate.serialized {
            guard let current = Prefilter.load(), !current.lists.isEmpty else { return nil }
            let manifest = try await fetchManifest(session: session)
            guard manifest.version != current.databaseVersion else { return nil }
            let delivered = Prefilter.delivered
            let preserveAutomatic = current.tag == delivered || current.isSyncingAutomaticUpdate(delivered: delivered)
            return try await build(current.applied(to: Settings.load()), manifest: manifest, automaticUpdate: preserveAutomatic, session: session, progress: { _ in })
        }
    }

    private static func build(
        _ settings: Settings,
        manifest providedManifest: Manifest? = nil,
        automaticUpdate: Bool,
        session: URLSession = FilterFeed.session,
        progress: @Sendable (String) async -> Void
    ) async throws -> Result {
        guard let base = Server.downloads else {
            throw WDNSError(message: String(localized: "No download server is set."))
        }
        let manifest: Manifest
        if let providedManifest { manifest = providedManifest } else { manifest = try await fetchManifest(session: session) }
        let activeLists = settings.effectiveLists(planAllowed: true)
        let custom = settings.customLists.filter { activeLists.contains($0.id) }
        async let submitTask: Void = submit(domains: settings.blocked, lists: custom.map(\.url), session: session)

        await progress(String(localized: "Downloading lists…"))
        let prepared: FilterFeed.PreparedBuild
        do {
            prepared = try await FilterFeed.prepare(
                manifest: manifest,
                base: base,
                cachesRoot: cachesRoot,
                selectedLists: activeLists,
                allowed: settings.allowed,
                blocked: settings.blocked,
                customListIDs: custom.map { ($0.id, $0.url) },
                catalogAllowIDs: Set(Catalog.lists.filter(\.isAllowlist).map(\.id)),
                urlListIDs: Set(Catalog.urlLists.map(\.id)),
                session: session,
                normalize: ListLookup.key,
                intersect: { ListLookup.intersect($0, with: $1) }
            )
        } catch {
            throw unreachable(error)
        }
        await submitTask
        guard !prepared.listPaths.isEmpty else {
            throw WDNSError(message: String(localized: "Turn on at least one block list first. Any lists or sites you just added will start working after the next nightly update."))
        }

        await progress(String(localized: "Building the filter…"))
        let bitsFile = Prefilter.newBitsFile()
        let makeRequest: (URL?, Manifest.FixedBloom?) throws -> BloomRequest = { superset, fixed in
            try FilterFeed.buildBloomRequest(
                listPaths: prepared.listPaths,
                superset: superset,
                allowed: prepared.effectiveAllowed,
                fixedBloom: fixed,
                bitsFile: bitsFile
            ) { paths, sup, allow, tol, tries, seed, fixedParams, out in
                BloomRequest(
                    selected_paths: paths, superset_path: sup, allow: allow, tolerance: tol,
                    max_tries: tries, base_seed: seed,
                    fixed: fixedParams.map { FixedBloomParams(bit_count: $0.bit_count, hash_count: $0.hash_count, seed: $0.seed) },
                    output_bits: out
                )
            }
        }
        let started = Date()
        var summary: BloomSummary
        do {
            let request = try makeRequest(prepared.superset, prepared.fixedBloom)
            summary = try await Task.detached { try Core.bloomVerify(request) }.value
        } catch where prepared.fixedBloom != nil {
            // Rare collision of an allowed key under the fixed seed: fall back to full superset verification.
            let superset: URL
            do {
                superset = try await FilterFeed.cached("superset.txt", manifest: manifest, base: base, root: cachesRoot, session: session)
            } catch {
                throw unreachable(error)
            }
            let fallback = try makeRequest(superset, nil)
            summary = try await Task.detached { try Core.bloomVerify(fallback) }.value
        }
        if !prepared.allowListIDs.isEmpty {
            let userAllowed = Set(settings.allowed)
            summary.conflicts = summary.conflicts.filter { line in
                userAllowed.contains(line.split(separator: " ", maxSplits: 1).first.map(String.init) ?? line)
            }
        }
        log.info("built \(summary.item_count) keys, \(summary.bit_count) bits, seed \(summary.seed) after \(summary.tries) tries, \(summary.excluded_checked) excluded checked, in \(Date().timeIntervalSince(started), privacy: .public) s")
        let allowSuffix = settings.allowed.isEmpty ? "" : "-\(bitsFile.dropFirst("prefilter-".count).prefix(8))"
        var prefilter = Prefilter(
            tag: "\(manifest.version)-\(summary.seed)-\(summary.item_count)-\(summary.bit_count)\(allowSuffix)",
            bitCount: Int(summary.bit_count),
            neededBitCount: summary.raw_bit_count.map(Int.init),
            hashCount: Int(summary.hash_count),
            murmurSeed: summary.seed,
            databaseVersion: manifest.version,
            bitsFile: bitsFile,
            lists: activeLists,
            allowed: settings.allowed,
            blocked: settings.blocked,
            customLists: custom.map(\.url),
            waiting: prepared.waiting,
            hasPathKeys: prepared.hasPathKeys,
            automaticUpdate: automaticUpdate
        )
        prefilter.probe = ListLookup.pickProbe(in: prepared.listPaths, allowed: prepared.effectiveAllowed, preferred: LiveTest.adServers)
        if automaticUpdate, let delivered = Prefilter.delivered,
           let site = Prefilter.load()?.probe(for: delivered) {
            prefilter.previousProbe = .init(tag: delivered, site: site)
        }
        try prefilter.save()
        FilterFeed.pruneCaches(in: cachesRoot, keeping: manifest.version)
        return Result(prefilter: prefilter, summary: summary, manifest: manifest)
    }

    /// Sends added domains and lists to `/submit` for the nightly database build.
    static func submit(domains: [String], lists: [URL], session: URLSession = FilterFeed.session) async {
        let jws = await Plan.shared.entitlementJWS
        if let err = await FilterFeed.submit(to: Server.submit, token: Server.accessToken,
                                             domains: domains.map(ListLookup.key), lists: lists, jws: jws, session: session) {
            log.error("\(err, privacy: .public)")
        }
    }

    static func fetchManifest(session: URLSession = FilterFeed.session) async throws -> Manifest {
        guard let base = Server.downloads else { throw WDNSError(message: String(localized: "No download server is set.")) }
        do { return try await FilterFeed.fetchManifest(base: base, session: session).1 } catch { throw unreachable(error) }
    }

    private static func unreachable(_ reason: Any) -> WDNSError {
        log.error("download: \(String(describing: reason), privacy: .public)")
        if reason is Gzip.InvalidError {
            return WDNSError(message: String(localized: "Couldn’t read a downloaded list. Try again in a few minutes."))
        }
        if let err = reason as? CocoaError, err.code == .fileWriteOutOfSpace {
            return WDNSError(message: String(localized: "Not enough free storage to save your block lists."))
        }
        return WDNSError(message: String(localized: "Can’t reach the wDNS server. Make sure you’re online and try again in a few minutes."))
    }

    /// Where this filter blocks a site (LiveTest.onList), or nil when it doesn't.
    static func blocker(of site: String, in prefilter: Prefilter) async -> String? {
        let key = ListLookup.key(site)
        if ListLookup.matches(key, in: Set(prefilter.allowed.map(ListLookup.key))) { return nil }
        let waiting = Set(prefilter.waiting.map(ListLookup.key))
        if ListLookup.matches(key, in: Set(prefilter.blocked.map(ListLookup.key)).subtracting(waiting)) {
            return LiveTest.inYourRules
        }
        let directory = cachesRoot.appendingPathComponent("db-\(prefilter.databaseVersion)/lists", isDirectory: true)
        let allowlists = Set(Catalog.lists.filter(\.isAllowlist).map(\.id))
        return await Task.detached(priority: .userInitiated) {
            guard ListLookup.firstList(with: site, in: prefilter.lists.filter(allowlists.contains), directory: directory) == nil,
                  let id = ListLookup.firstList(with: site, in: prefilter.lists.filter { !allowlists.contains($0) }, directory: directory)
            else { return nil }
            return LiveTest.onList(Catalog.iosLists.first { $0.id == id }?.displayName)
        }.value
    }

    private static var cachesRoot: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
    }
}

extension Prefilter {
    /// Whether these choices match what the filter was built from (ignoring pending custom lists).
    func matches(_ settings: Settings, publishedCounts: [String: Int] = Manifest.cachedCounts, planAllowed: Bool = true) -> Bool {
        let pendingCustomIDs = Set(settings.customLists.map(\.id).filter { (publishedCounts[$0] ?? 0) == 0 })
        let active: (String) -> Bool = { !pendingCustomIDs.contains($0) }
        return Set(settings.effectiveLists(planAllowed: planAllowed).filter(active)) == Set(lists.filter(active))
            && Set(settings.allowed) == Set(allowed)
            && Set(settings.blocked) == Set(blocked)
    }

    /// Applies the filter's built choices on top of `settings`, keeping pending custom lists.
    func applied(to settings: Settings) -> Settings {
        var s = settings
        let existingCustom = Set(customLists)
        let pendingCustom = settings.customLists.filter {
            settings.selectedLists.contains($0.id) && !existingCustom.contains($0.url)
        }
        s.everywhere = false
        s.selectedLists = lists + pendingCustom.map(\.id).filter { !lists.contains($0) }
        s.allowed = allowed
        s.blocked = blocked
        s.customLists = customLists.map(CustomList.init(url:)) + pendingCustom
        return s
    }
}

/// Runs one operation at a time, in order.
private actor Gate {
    private var tail: Task<Void, Never>?

    func serialized<T: Sendable>(_ operation: @escaping @Sendable () async throws -> T) async throws -> T {
        let previous = tail
        let task = Task { () async throws -> T in
            await previous?.value
            return try await operation()
        }
        tail = Task { _ = try? await task.value }
        return try await task.value
    }
}
