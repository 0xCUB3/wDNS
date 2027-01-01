//
//  MacURLFilter.swift
//  wDNS (macOS)
//
//  Apple's native NEURLFilterManager on macOS 26+ (zero MITM, no root cert):
//  - `.pathsOnly`: opt-in companion to the local Mac DNS proxy; loads ONLY the
//    compiled `url-paths` list (~10k keys, ~48 KB Bloom filter).
//  - `.full`: URL Filter Only mode; blocks all selected lists, custom rules,
//    and optional URL paths without running the DNS system extension at all.
//

import Foundation
import NetworkExtension
import os

private let log = Logger(subsystem: Bundles.app, category: "urlfilter")

@available(macOS 26.0, *)
@MainActor
enum MacURLFilter {
    enum Mode: Equatable, Sendable {
        case pathsOnly
        case full
    }

    struct SyncResult: Sendable {
        var itemCount: Int
        var delivered: Bool
        var running: Bool
    }

    private static let urlPathsID = "url-paths"

    enum SyncError: Error, LocalizedError {
        case permissionDenied(String)
        case disabledInSettings(String)
        case other(String)
        var errorDescription: String? {
            switch self {
            case .permissionDenied(let m), .disabledInSettings(let m), .other(let m): return m
            }
        }
    }

    private static var cachesRoot: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("wDNS-urlpaths", isDirectory: true)
    }

    /// Reconciles macOS's native URL filter without any root certificate or HTTPS
    /// decryption. Re-checks `stillActive` after async downloads so an in-flight
    /// build can never overwrite a later Pause, Off, or mode switch.
    static func sync(
        mode: Mode,
        enabled: Bool,
        settings: Settings,
        allowed: [String],
        recreate: Bool = false,
        stillActive: @MainActor () -> Bool = { true }
    ) async throws -> SyncResult? {
        let manager = NEURLFilterManager.shared
        try await manager.loadFromPreferences()

        try Task.checkCancellation()
        if !enabled {
            if manager.isEnabled {
                manager.isEnabled = false
                try await manager.saveToPreferences()
            }
            return nil
        }

        let current = Prefilter.load()
        // Resume the approved filter before checking for updates, even offline.
        if !manager.isEnabled, manager.controlProviderBundleIdentifier == Bundles.urlFilter,
           let current, current.tag.hasPrefix(mode == .full ? "mac-full-" : "mac-paths-"),
           current.hasCompleteBits(), stillActive() {
            manager.isEnabled = true
            try await manager.saveToPreferences()
        }
        let built: (count: Int, tag: String, hasPathKeys: Bool) = switch mode {
        case .pathsOnly: try await buildPathsOnly(allowed: allowed, current: current)
        case .full: try await buildFull(settings: settings, allowed: allowed, current: current)
        }

        try Task.checkCancellation()
        guard stillActive() else { return nil }

        guard let pir = Server.pir, let issuer = Server.issuer else {
            throw SyncError.other(String(localized: "No URL filter server is configured."))
        }
        let needsLoad = !manager.isEnabled || recreate
        do {
            if recreate, manager.controlProviderBundleIdentifier != nil {
                try await manager.removeFromPreferences()
                Prefilter.clearDelivered()
                try? await Task.sleep(for: .milliseconds(500))
                try await manager.loadFromPreferences()
            }
            try manager.setConfiguration(
                pirServerURL: pir,
                pirPrivacyPassIssuerURL: issuer,
                pirAuthenticationToken: Server.accessToken,
                controlProviderBundleIdentifier: Bundles.urlFilter
            )
            manager.prefilterFetchInterval = 2700
            manager.shouldFailClosed = false
            if #available(macOS 27.0, *) {
                manager.urlParsingConfiguration = .init(
                    excludeScheme: true,
                    domain: .init(excluded: false, stripWWW: true, levels: 0, enumerateHierarchy: true),
                    path: .init(excluded: !built.hasPathKeys, segments: built.hasPathKeys ? 4 : 0, enumerateHierarchy: built.hasPathKeys),
                    query: .init(excluded: true),
                    excludeFragment: true,
                    excludeIntermediates: false,
                    caseSensitive: false
                )
            }
            manager.localizedDescription = mode == .full ? "wDNS" : "wDNS URL Paths"
            manager.isEnabled = true
            do {
                try await manager.saveToPreferences()
            } catch NEURLFilterManager.Error.configurationUnchanged {
                // Already saved; the extension delivers any rebuilt prefilter on next fetch.
            }
        } catch let error as NEURLFilterManager.Error {
            log.error("mac url filter: \(String(describing: error), privacy: .public)")
            throw classify(error)
        }

        // Wait briefly for the control provider to deliver and macOS to reach `.running`.
        var running = await manager.status == .running
        if needsLoad {
            for _ in 0..<30 {
                running = await manager.status == .running
                if running && Prefilter.delivered == built.tag { break }
                try await Task.sleep(for: .milliseconds(500))
            }
        }
        return SyncResult(itemCount: built.count, delivered: running && Prefilter.delivered == built.tag, running: running)
    }

    static func remove() async throws {
        let manager = NEURLFilterManager.shared
        try await manager.loadFromPreferences()
        if !Task.isCancelled, manager.controlProviderBundleIdentifier != nil {
            try await manager.removeFromPreferences()
            Prefilter.clearDelivered()
        }
    }

    /// Where the URL filter blocks a site (LiveTest.onList), or nil.
    static func blocker(of site: String, settings: Settings, allowed: [String]) async -> String? {
        let key = ListLookup.key(site)
        if ListLookup.matches(key, in: Set(allowed.map(ListLookup.key))) { return nil }
        guard let filter = Prefilter.load(), !filter.databaseVersion.isEmpty else { return nil }
        let waiting = Set(filter.waiting.map(ListLookup.key))
        let yours = Set((settings.blocked + settings.activeModes().flatMap(\.domains)).map(ListLookup.key))
        if ListLookup.matches(key, in: yours.subtracting(waiting)) { return LiveTest.inYourRules }
        let directory = cachesRoot.appendingPathComponent("db-\(filter.databaseVersion)/lists", isDirectory: true)
        let allowlists = Set(Catalog.lists.filter(\.isAllowlist).map(\.id))
        let selected = settings.effectiveLists(planAllowed: true)
        return await Task.detached(priority: .userInitiated) {
            guard ListLookup.firstList(with: site, in: selected.filter(allowlists.contains), directory: directory) == nil,
                  let id = ListLookup.firstList(with: site, in: selected.filter { !allowlists.contains($0) }, directory: directory)
            else { return nil }
            return LiveTest.onList(Catalog.iosLists.first { $0.id == id }?.displayName)
        }.value
    }

    static func checkLocal(domain text: String, settings: Settings, allowed: [String]) -> String {
        guard let normalized = text.contains("/") ? DomainText.sanitizeURLKey(text) : Core.normalize(domain: text) else {
            return String(localized: "\(text) isn't a valid domain.")
        }
        let lookupKey = ListLookup.key(normalized)
        let pf = Prefilter.load()
        let waiting = Set((pf?.waiting ?? []).map(ListLookup.key))
        if ListLookup.matches(lookupKey, in: Set(allowed.map(ListLookup.key))) {
            return String(localized: "\(normalized) is allowed by your rules.")
        }
        if ListLookup.matches(lookupKey, in: Set(settings.blocked.map(ListLookup.key))) {
            if ListLookup.matches(lookupKey, in: waiting) {
                return String(localized: "\(normalized) is waiting for tomorrow’s update.")
            }
            return String(localized: "\(normalized) is blocked by your rules.")
        }
        if ListLookup.matches(lookupKey, in: Set(settings.activeModes().flatMap(\.domains).map(ListLookup.key))) {
            if ListLookup.matches(lookupKey, in: waiting) {
                return String(localized: "\(normalized) is waiting for tomorrow’s update.")
            }
            return String(localized: "\(normalized) is blocked by an active mode.")
        }
        guard let pf, !pf.databaseVersion.isEmpty else {
            return String(localized: "Filter isn't built yet.")
        }
        let dbDir = cachesRoot.appendingPathComponent("db-\(pf.databaseVersion)/lists", isDirectory: true)
        let catalogAllowIDs = Set(Catalog.lists.filter(\.isAllowlist).map(\.id))
        let ancestors = ListLookup.ancestors(of: lookupKey)
        let activeLists = settings.effectiveLists(planAllowed: true)
        for id in activeLists where catalogAllowIDs.contains(id) {
            if !ListLookup.intersect(dbDir.appendingPathComponent("\(id).txt"), with: ancestors).isEmpty {
                let name = Catalog.lists.first { $0.id == id }?.displayName ?? id
                return String(localized: "\(normalized) is allowed by \(name).")
            }
        }
        let blockers = activeLists
            .filter { !catalogAllowIDs.contains($0) && !ListLookup.intersect(dbDir.appendingPathComponent("\($0).txt"), with: ancestors).isEmpty }
            .map { id in Catalog.iosLists.first { $0.id == id }?.displayName ?? id }
        return blockers.isEmpty
            ? String(localized: "\(normalized) isn't blocked by any of your lists.")
            : String(localized: "\(normalized) is blocked by \(blockers.joined(separator: ", ")).")
    }

    // MARK: - Builds

    private static func buildPathsOnly(
        allowed: [String],
        current: Prefilter?
    ) async throws -> (count: Int, tag: String, hasPathKeys: Bool) {
        let (base, manifest) = try await FilterFeed.fetchManifest()
        guard manifest.lists.contains(where: { $0.id == urlPathsID }) else {
            throw SyncError.other(String(localized: "The URL paths list isn't available yet. Try again tomorrow."))
        }
        if let current, current.probe != nil,
           current.reusable(prefix: "mac-paths-", version: manifest.version,
                            lists: [urlPathsID], allowed: allowed) {
            return (0, current.tag, true)
        }
        let paths = try await FilterFeed.cached("lists/\(urlPathsID).txt", manifest: manifest, base: base, root: cachesRoot)
        let fixed = manifest.verifiedBloom(for: [urlPathsID])
        let superset = fixed == nil ? try await FilterFeed.cached("superset.txt", manifest: manifest, base: base, root: cachesRoot) : nil
        return try await finishBuild(
            prefix: "mac-paths-", base: base, manifest: manifest,
            prepared: .init(listPaths: [paths.path], superset: superset, effectiveAllowed: allowed,
                            waiting: [], hasPathKeys: true, fixedBloom: fixed, allowListIDs: []),
            lists: [urlPathsID], allowed: allowed, blocked: [], customLists: []
        )
    }

    private static func buildFull(
        settings: Settings,
        allowed: [String],
        current: Prefilter?
    ) async throws -> (count: Int, tag: String, hasPathKeys: Bool) {
        let (base, manifest) = try await FilterFeed.fetchManifest()
        let activeLists = settings.effectiveLists(planAllowed: true)
        let custom = settings.customLists.filter { activeLists.contains($0.id) }
        let allBlocked = Array(Set(settings.blocked + settings.activeModes().flatMap(\.domains))).sorted()
        if let current, current.probe != nil,
           current.reusable(prefix: "mac-full-", version: manifest.version,
                            lists: activeLists, allowed: allowed,
                            blocked: allBlocked, custom: custom.map(\.url)) {
            return (0, current.tag, current.hasPathKeys)
        }
        let jws = await Plan.shared.entitlementJWS
        async let submitTask: String? = FilterFeed.submit(
            to: Server.submit, token: Server.accessToken, domains: allBlocked, lists: custom.map(\.url), jws: jws
        )
        let prepared = try await FilterFeed.prepare(
            manifest: manifest, base: base, cachesRoot: cachesRoot,
            selectedLists: activeLists, allowed: allowed, blocked: allBlocked,
            customListIDs: custom.map { ($0.id, $0.url) },
            catalogAllowIDs: Set(Catalog.lists.filter(\.isAllowlist).map(\.id)),
            urlListIDs: Set(Catalog.urlLists.map(\.id)),
            normalize: ListLookup.key,
            intersect: { ListLookup.intersect($0, with: $1) }
        )
        _ = await submitTask
        guard !prepared.listPaths.isEmpty else {
            throw SyncError.other(String(localized: "Turn on at least one block list in Filters first."))
        }
        return try await finishBuild(
            prefix: "mac-full-", base: base, manifest: manifest, prepared: prepared,
            lists: activeLists, allowed: allowed, blocked: allBlocked, customLists: custom.map(\.url)
        )
    }

    private static func finishBuild(
        prefix: String,
        base: URL,
        manifest: Manifest,
        prepared: FilterFeed.PreparedBuild,
        lists: [String],
        allowed: [String],
        blocked: [String],
        customLists: [URL]
    ) async throws -> (count: Int, tag: String, hasPathKeys: Bool) {
        let bitsFile = Prefilter.newBitsFile()
        let makeRequest: (URL?, Manifest.FixedBloom?) throws -> BloomRequest = { superset, fixed in
            try FilterFeed.buildBloomRequest(
                listPaths: prepared.listPaths, superset: superset,
                allowed: prepared.effectiveAllowed, fixedBloom: fixed, bitsFile: bitsFile
            ) { paths, sup, allow, tol, tries, seed, fixedParams, out in
                BloomRequest(
                    selected_paths: paths, superset_path: sup, allow: allow, tolerance: tol,
                    max_tries: tries, base_seed: seed,
                    fixed: fixedParams.map { FixedBloomParams(bit_count: $0.bit_count, hash_count: $0.hash_count, seed: $0.seed) },
                    output_bits: out
                )
            }
        }
        let summary: BloomSummary
        do {
            let request = try makeRequest(prepared.superset, prepared.fixedBloom)
            summary = try await Task.detached { try Core.bloomVerify(request) }.value
        } catch where prepared.fixedBloom != nil {
            // Rare collision of an allowed key under the fixed seed: fall back to full superset verification.
            let superset = try await FilterFeed.cached("superset.txt", manifest: manifest, base: base, root: cachesRoot)
            let fallback = try makeRequest(superset, nil)
            summary = try await Task.detached { try Core.bloomVerify(fallback) }.value
        }
        let tag = "\(prefix)\(manifest.version)-\(summary.seed)-\(summary.item_count)-\(summary.bit_count)-\(bitsFile)"
        var prefilter = Prefilter(
            tag: tag, bitCount: Int(summary.bit_count), neededBitCount: summary.raw_bit_count.map(Int.init),
            hashCount: Int(summary.hash_count),
            murmurSeed: summary.seed, databaseVersion: manifest.version, bitsFile: bitsFile,
            lists: lists, allowed: allowed, blocked: blocked, customLists: customLists,
            waiting: prepared.waiting, hasPathKeys: prepared.hasPathKeys
        )
        prefilter.probe = ListLookup.pickProbe(in: prepared.listPaths, allowed: prepared.effectiveAllowed, preferred: LiveTest.adServers)
        try Task.checkCancellation()
        try prefilter.save()
        FilterFeed.pruneCaches(in: cachesRoot, keeping: manifest.version)
        return (summary.item_count, tag, prepared.hasPathKeys)
    }

    private static func classify(_ error: NEURLFilterManager.Error) -> SyncError {
        switch error {
        case .configurationPermissionDenied:
            return .permissionDenied(String(localized: "macOS didn't allow the URL filter. Click Fix, then Allow."))
        case .configurationDisabled:
            return .disabledInSettings(String(localized: "The URL filter is turned off in System Settings > Network > Filters."))
        case .serverSetupIncomplete:
            return .other(String(localized: "The URL filter server isn't set up yet."))
        case .extensionNotFound, .extensionFailedToLoad, .extensionCancelled:
            return .other(String(localized: "The URL filter extension couldn't start."))
        default:
            return .other(String(localized: "macOS couldn't update the URL filter."))
        }
    }
}
