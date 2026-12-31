//
//  LocalDNS.swift
//  wDNS (iOS)
//
//  Opt-in 100% local-only DNS mode on iOS via NEPacketTunnelProvider.
//  Downloads selected DNS lists directly from their maintainers, compiles
//  the mmap snapshot on-device with wdns-core, and manages the local VPN
//  tunnel. Never contacts wDNS servers or Apple's privacy relay, and is
//  never touched unless Settings.localOnly is turned on.
//

import Foundation
import NetworkExtension
import UIKit
import os

private let log = Logger(subsystem: Bundles.app, category: "localdns")

struct SiteVerdict: Equatable, Sendable {
    enum Kind: Equatable, Sendable { case blocked, allowed, unknown }
    var kind: Kind
    var text: String
}

struct LocalBuildRecord: Codable, Equatable, Sendable {
    var date: Date
    var checkedAt: Date? = nil
    var generation: UInt64
    var domains: Int
    var counts: [String: Int]?
    var lists: [String]
    var customLists: [URL]
    var blocked: [String]
    var allowed: [String]
    var exceptions: [String]? = nil
    var error: String?

    private static let url = GroupIdentifier.container.appendingPathComponent("local-snapshot.json")

    static func load() -> LocalBuildRecord? {
        (try? Data(contentsOf: url)).flatMap { try? JSONDecoder().decode(LocalBuildRecord.self, from: $0) }
    }

    func save() {
        guard let data = try? JSONEncoder().encode(self) else { return }
        try? data.write(to: Self.url, options: .atomic)
    }

    func matches(_ settings: Settings) -> Bool {
        let dnsSelected = LocalDNS.dnsListIDs(from: settings)
        let customSelected = settings.customLists.filter { settings.selectedLists.contains($0.id) }.map(\.url)
        let domainBlocked = settings.blocked.filter { !$0.contains("/") }
        let domainAllowed = settings.allowed.filter { !$0.contains("/") }
        return Set(dnsSelected) == Set(lists)
            && Set(customSelected) == Set(customLists)
            && Set(domainBlocked) == Set(blocked)
            && Set(domainAllowed) == Set(allowed)
    }

    /// The choices it was built from, on top of `settings` for the rest.
    func applied(to settings: Settings) -> Settings {
        var s = settings
        s.selectedLists = lists
        s.customLists = customLists.map(CustomList.init(url:))
        s.blocked = blocked
        s.allowed = allowed
        return s
    }
}

enum LocalDNS {
    /// Turned on in wDNS and not turned off or paused there since. When the
    /// tunnel is gone anyway, something else ended it.
    private static let wanted = LocalDNSAlert.wanted
    static var isWanted: Bool { wanted.load() == true }

    static let snapshotURL = GroupIdentifier.container.appendingPathComponent("local-snapshot.wdns")

    private static let maxListBytes = 20 * 1024 * 1024
    private static let maxCatalogListBytes = 50 * 1024 * 1024

    private static let session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.waitsForConnectivity = false
        cfg.timeoutIntervalForRequest = 30
        return URLSession(configuration: cfg)
    }()

    private static var cacheDir: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("local-lists", isDirectory: true)
    }

    /// Selected list IDs that work in domain-only local DNS mode (excludes URL-path lists).
    static func dnsListIDs(from settings: Settings) -> [String] {
        settings.dnsListIDs()
    }

    private static let gate = Gate()

    /// Downloads selected DNS catalog + custom HTTPS lists directly from their
    /// upstream URLs and compiles the local mmap snapshot with wdns-core.
    static func build(
        _ settings: Settings,
        forceDownload: Bool = false,
        progress: @escaping @Sendable (String) async -> Void
    ) async throws -> LocalBuildRecord {
        try await gate.serialized {
            try await performBuild(settings, forceDownload: forceDownload, progress: progress)
        }
    }

    private struct CachedHeaders: Codable {
        var url: URL
        var etag: String?
        var lastModified: String?
    }

    private static func performBuild(
        _ settings: Settings,
        forceDownload: Bool,
        progress: @Sendable (String) async -> Void
    ) async throws -> LocalBuildRecord {
        let catalogByID = Dictionary(Catalog.lists.map { ($0.id, $0.downloadURLs) }, uniquingKeysWith: { a, _ in a })
        let customByID = Dictionary(settings.customLists.map { ($0.id, [$0.url]) }, uniquingKeysWith: { a, _ in a })
        let selected = dnsListIDs(from: settings)
        var targets: [(id: String, urls: [URL], isCatalog: Bool)] = []
        for id in selected {
            if let urls = catalogByID[id] {
                targets.append((id, urls, true))
            } else if let urls = customByID[id] {
                targets.append((id, urls, false))
            }
        }
        guard !targets.isEmpty || !settings.blocked.filter({ !$0.contains("/") }).isEmpty else {
            throw WDNSError(message: String(localized: "Turn on at least one block list first."))
        }

        try FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
        await progress(String(localized: "Downloading lists…"))

        var downloaded: [String: URL] = [:]
        var anyChanged = false
        try await withThrowingTaskGroup(of: (String, URL, Bool).self) { group in
            var next = 0
            let limit = min(4, targets.count)
            for _ in 0..<limit {
                let t = targets[next]; next += 1
                group.addTask {
                    let (url, changed) = try await fetchList(id: t.id, urls: t.urls, isCatalog: t.isCatalog, force: forceDownload)
                    return (t.id, url, changed)
                }
            }
            while let (id, path, changed) = try await group.next() {
                downloaded[id] = path
                if changed { anyChanged = true }
                if next < targets.count {
                    let more = targets[next]; next += 1
                    group.addTask {
                        let (url, changed) = try await fetchList(id: more.id, urls: more.urls, isCatalog: more.isCatalog, force: forceDownload)
                        return (more.id, url, changed)
                    }
                }
            }
        }

        let blocked = settings.blocked.filter { !$0.contains("/") }
        let allowed = settings.allowed.filter { !$0.contains("/") }
        let exceptions = settings.exceptionsEnabled
            ? Catalog.exceptions.map(\.domain).filter { !settings.disabledExceptions.contains($0) }
            : []
        let existingRecord = LocalBuildRecord.load()
        let snapshotExists = FileManager.default.fileExists(atPath: snapshotURL.path)
        let exceptionsMatch = existingRecord?.exceptions.map { Set($0) == Set(exceptions) } ?? false
        if !anyChanged, snapshotExists, let existingRecord, existingRecord.matches(settings), exceptionsMatch {
            var refreshed = existingRecord
            refreshed.checkedAt = .now
            refreshed.save()
            log.info("local snapshot unchanged; skipped rebuild")
            return refreshed
        }

        await progress(String(localized: "Building local filter…"))
        let listInputs = targets.compactMap { t in downloaded[t.id].map { BuildRequest.List(id: t.id, path: $0.path) } }
        let nextGen = max((existingRecord?.generation ?? 0) + 1, UInt64(Date().timeIntervalSince1970))
        let request = BuildRequest(
            generation: nextGen,
            lists: listInputs,
            user_block: blocked,
            user_allow: allowed,
            exceptions: exceptions,
            apps: [],
            output: snapshotURL.path
        )
        let report = try await Task.detached(priority: .userInitiated) { try Core.build(request) }.value
        let record = LocalBuildRecord(
            date: .now,
            checkedAt: .now,
            generation: report.generation,
            domains: report.block + report.block_subdomains,
            counts: Dictionary(report.lists.map { ($0.id, Int($0.domains)) }, uniquingKeysWith: max),
            lists: selected,
            customLists: settings.customLists.filter { selected.contains($0.id) }.map(\.url),
            blocked: blocked,
            allowed: allowed,
            exceptions: exceptions,
            error: nil
        )
        record.save()
        log.info("local snapshot built: \(record.domains) domains (gen \(record.generation))")
        return record
    }

    private static func headersFile(for id: String) -> URL {
        cacheDir.appendingPathComponent("\(id).meta")
    }

    private static func fetchList(id: String, urls: [URL], isCatalog: Bool, force: Bool) async throws -> (URL, Bool) {
        let dest = cacheDir.appendingPathComponent("\(id).txt")
        let metaURL = headersFile(for: id)
        let cachedMeta = (try? Data(contentsOf: metaURL)).flatMap { try? JSONDecoder().decode(CachedHeaders.self, from: $0) }
        let hasCache = FileManager.default.fileExists(atPath: dest.path) && (cachedMeta == nil || urls.contains(cachedMeta!.url))
        if !force, hasCache, let attrs = try? FileManager.default.attributesOfItem(atPath: dest.path),
           let mod = attrs[.modificationDate] as? Date,
           Date().timeIntervalSince(mod) < 24 * 3600 {
            return (dest, false)
        }
        let byteLimit = Int64(isCatalog ? maxCatalogListBytes : maxListBytes)
        var lastError: Error?
        for url in urls {
            var req = URLRequest(url: url)
            req.setValue("wDNS", forHTTPHeaderField: "User-Agent")
            req.cachePolicy = .reloadIgnoringLocalCacheData
            if hasCache, let cachedMeta, cachedMeta.url == url {
                if let etag = cachedMeta.etag, !etag.isEmpty {
                    req.setValue(etag, forHTTPHeaderField: "If-None-Match")
                }
                if let lastMod = cachedMeta.lastModified, !lastMod.isEmpty {
                    req.setValue(lastMod, forHTTPHeaderField: "If-Modified-Since")
                }
            }
            do {
                let (temporary, response) = try await session.download(for: req)
                defer { try? FileManager.default.removeItem(at: temporary) }
                let http = response as? HTTPURLResponse
                let code = http?.statusCode ?? 0
                if code == 304, hasCache {
                    try? FileManager.default.setAttributes([.modificationDate: Date()], ofItemAtPath: dest.path)
                    return (dest, false)
                }
                guard code == 200 else {
                    throw WDNSError(message: String(localized: "Couldn't download \(url.host() ?? id) (HTTP \(code))."))
                }
                let size = (try? FileManager.default.attributesOfItem(atPath: temporary.path)[.size] as? NSNumber)?.int64Value ?? 0
                guard size > 0 else {
                    throw WDNSError(message: String(localized: "Couldn't download \(url.host() ?? id) (HTTP \(code))."))
                }
                guard size <= byteLimit else {
                    throw WDNSError(message: String(localized: "\(url.lastPathComponent) exceeds the 20 MB limit. Choose a smaller list."))
                }
                // An error page or empty response must never be saved as a block list.
                let hasRules = try Core.listReport(path: temporary.path).acceptedTotal > 0
                guard hasRules else {
                    throw WDNSError(message: String(localized: "\(url.host() ?? id) returned no valid domains."))
                }
                let staging = dest.appendingPathExtension("new")
                defer { try? FileManager.default.removeItem(at: staging) }
                try? FileManager.default.removeItem(at: staging)
                try FileManager.default.moveItem(at: temporary, to: staging)
                if FileManager.default.fileExists(atPath: dest.path) {
                    _ = try FileManager.default.replaceItemAt(dest, withItemAt: staging)
                } else {
                    try FileManager.default.moveItem(at: staging, to: dest)
                }
                let meta = CachedHeaders(
                    url: url,
                    etag: http?.value(forHTTPHeaderField: "ETag"),
                    lastModified: http?.value(forHTTPHeaderField: "Last-Modified")
                )
                if let encoded = try? JSONEncoder().encode(meta) {
                    try? encoded.write(to: metaURL, options: .atomic)
                }
                return (dest, true)
            } catch {
                lastError = error
                if urls.count > 1 {
                    log.warning("local list \(id, privacy: .public) mirror \(url.host() ?? "", privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
                }
            }
        }
        if FileManager.default.fileExists(atPath: dest.path) {
            log.warning("using cached local list \(id, privacy: .public): \(lastError?.localizedDescription ?? "", privacy: .public)")
            return (dest, false)
        }
        let code = 0
        throw lastError ?? WDNSError(message: String(localized: "Couldn't download \(id) (HTTP \(code))."))
    }

    // MARK: Tunnel management (only touched when localOnly is active or tearing down)

    @MainActor
    static func currentState() async -> (enabled: Bool, status: NEVPNStatus) {
        guard let manager = try? await loadExistingManager() else {
            return (false, .invalid)
        }
        return (manager.isEnabled, manager.connection.status)
    }

    /// Why iOS last ended the tunnel, in its own words.
    @MainActor
    static func lastDisconnectError() async -> String? {
        guard let manager = try? await loadExistingManager() else { return nil }
        do { try await manager.connection.fetchLastDisconnectError() } catch {
            let e = error as NSError
            return "\(e.domain) \(e.code): \(e.localizedDescription)"
        }
        return nil
    }

    struct TunnelReply: Sendable {
        var generation: UInt64
        var domains: UInt64
    }

    @MainActor
    static func start() async throws -> (status: NEVPNStatus, reply: TunnelReply?) {
        #if targetEnvironment(simulator)
        throw WDNSError(message: "The free version doesn’t run in the Simulator. Use an iPhone or iPad.")
        #else
        let previous = wanted.load()
        do {
            let manager = try await loadOrCreateManager()
            manager.localizedDescription = "wDNS Local DNS"
            manager.isEnabled = true
            // iOS ends the tunnel for its own reasons (memory, an app update, a
            // restart). This has it start again the next time anything uses the network.
            manager.onDemandRules = [NEOnDemandRuleConnect()]
            manager.isOnDemandEnabled = true
            wanted.save(true)
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            var reply: TunnelReply?
            if manager.connection.status == .connected || manager.connection.status == .connecting {
                reply = await sendReload(to: manager.connection as? NETunnelProviderSession)
            } else {
                try manager.connection.startVPNTunnel()
            }
            return (manager.connection.status, reply)
        } catch {
            wanted.save(previous)
            throw WDNSError(message: describe(error))
        }
        #endif
    }

    @MainActor
    static func tunnelStatus() async -> TunnelReply? {
        guard let manager = try? await loadExistingManager(),
              let session = manager.connection as? NETunnelProviderSession,
              manager.connection.status == .connected else { return nil }
        return await sendMessage("status", to: session)
    }

    @MainActor
    @discardableResult
    static func reloadTunnel() async -> TunnelReply? {
        guard let manager = try? await loadExistingManager(),
              let session = manager.connection as? NETunnelProviderSession,
              manager.connection.status == .connected else { return nil }
        return await sendMessage("reload", to: session)
    }

    @MainActor
    private static func sendReload(to session: NETunnelProviderSession?) async -> TunnelReply? {
        await sendMessage("reload", to: session)
    }

    @MainActor
    private static func sendMessage(_ command: String, to session: NETunnelProviderSession?) async -> TunnelReply? {
        guard let session else { return nil }
        return await withCheckedContinuation { continuation in
            var resumed = false
            let finish: @MainActor (TunnelReply?) -> Void = { value in
                guard !resumed else { return }
                resumed = true
                continuation.resume(returning: value)
            }
            let timer = Task { @MainActor in
                try? await Task.sleep(for: .seconds(5))
                finish(nil)
            }
            do {
                try session.sendProviderMessage(Data(command.utf8)) { data in
                    Task { @MainActor in
                        timer.cancel()
                        guard let data,
                              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                              let gen = (obj["generation"] as? NSNumber)?.uint64Value,
                              let domains = (obj["domains"] as? NSNumber)?.uint64Value else {
                            finish(nil)
                            return
                        }
                        finish(TunnelReply(generation: gen, domains: domains))
                    }
                }
            } catch {
                timer.cancel()
                finish(nil)
            }
        }
    }

    @MainActor
    @discardableResult
    static func stop(remove: Bool = false) async -> Bool {
        let manager: NETunnelProviderManager?
        do {
            manager = try await loadExistingManager()
        } catch {
            log.error("local stop load failed: \(error.localizedDescription, privacy: .public)")
            return false
        }
        // Saving the disabled profile can itself call stopTunnel. Record
        // intent before that first await so Pause never looks like a takeover.
        let previous = wanted.load()
        wanted.save(nil)
        LocalDNSAlert.clear()
        guard let manager else { return true }
        var saved = true
        // Before stopping it, or On Demand starts it right back.
        if manager.isEnabled || manager.isOnDemandEnabled {
            manager.isEnabled = false
            manager.isOnDemandEnabled = false
            do {
                try await manager.saveToPreferences()
            } catch {
                log.error("local stop save failed, retrying once: \(error.localizedDescription, privacy: .public)")
                try? await manager.loadFromPreferences()
                manager.isEnabled = false
                manager.isOnDemandEnabled = false
                do {
                    try await manager.saveToPreferences()
                } catch {
                    log.error("local stop save retry failed: \(error.localizedDescription, privacy: .public)")
                    saved = false
                }
            }
        }
        guard saved else { wanted.save(previous); return false }
        manager.connection.stopVPNTunnel()
        if remove {
            do { try await manager.removeFromPreferences() } catch { saved = false }
        }
        return saved
    }

    /// Streams VPN status changes for wDNS's local DNS tunnel. Only start this
    /// when `Settings.localOnly` is true so default URL Filter users never
    /// initialize or query VPN preferences.
    static func statusUpdates() -> AsyncStream<(enabled: Bool, status: NEVPNStatus)> {
        AsyncStream { continuation in
            let task = Task { @MainActor in
                continuation.yield(await currentState())
                for await _ in NotificationCenter.default.notifications(named: .NEVPNStatusDidChange) {
                    guard !Task.isCancelled else { break }
                    continuation.yield(await currentState())
                }
                continuation.finish()
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    /// Resumes local-only filtering once a pause expires.
    @MainActor
    @discardableResult
    static func resumeIfDue() async -> Bool {
        let now = UInt64(Date().timeIntervalSince1970)
        guard let claimed = try? Settings.mutate({ s -> UInt64? in
            guard s.localOnly, s.pausedUntil > 0, !Core.isPaused(now: now, until: s.pausedUntil) else { return nil }
            let paused = s.pausedUntil
            s.pausedUntil = 0
            return paused
        }).value else { return false }
        do {
            _ = try await start()
            // Re-check in case a newer pause was started while the tunnel was coming up.
            let latest = Settings.load()
            if Core.isPaused(now: UInt64(Date().timeIntervalSince1970), until: latest.pausedUntil) || !latest.localOnly {
                _ = await stop()
                return false
            }
            log.info("local pause over; tunnel restarted")
            return true
        } catch {
            // Restore the expired pause marker only if no newer pause replaced it.
            _ = try? Settings.mutate { s in
                if s.pausedUntil == 0 { s.pausedUntil = claimed }
            }
            log.error("local resume: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    /// Refreshes local block lists in the background (or applies a pending share-sheet
    /// rule) without touching wDNS servers or NEURLFilterManager.
    static func backgroundUpdateIfNeeded() async -> Bool {
        let settings = Settings.load()
        guard settings.localOnly else { return true }
        let state = await currentState()
        guard state.enabled, state.status == .connected else { return true }
        do {
            if let requested = Settings.applyRequestDate {
                let current = Settings.load()
                guard current.localOnly else { return true }
                let record = try await build(current) { _ in }
                let reply = await reloadTunnel()
                if reply?.generation == record.generation && record.matches(current) {
                    Settings.clearApplyRequest(madeAt: requested)
                }
            } else {
                let record = LocalBuildRecord.load()
                let lastChecked = record?.checkedAt ?? record?.date
                if let lastChecked, Date().timeIntervalSince(lastChecked) < 24 * 3600 { return true }
                // Fresh lists for the choices already applied; edits wait for Apply.
                _ = try await build(record?.applied(to: settings) ?? settings, forceDownload: true) { _ in }
                _ = await reloadTunnel()
            }
            return true
        } catch {
            log.error("local background update: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    @MainActor
    static func diagnostics(
        settings: Settings,
        phase: String,
        enabled: Bool,
        status: NEVPNStatus,
        record: LocalBuildRecord?,
        lastDisconnect: String?
    ) -> String {
        let info = Bundle.main.infoDictionary ?? [:]
        let dnsLists = dnsListIDs(from: settings)
        let domainAllowed = settings.allowed.filter { !$0.contains("/") }.count
        let domainBlocked = settings.blocked.filter { !$0.contains("/") }.count
        var lines = [
            "wDNS \(info["CFBundleShortVersionString"] ?? "?") (\(info["CFBundleVersion"] ?? "?"))",
            "\(UIDevice.current.systemName) \(UIDevice.current.systemVersion)",
            "Mode: local-only DNS (iOS packet tunnel)",
            "Phase: \(phase), enabled: \(enabled), tunnel: \(statusName(status)) (\(status.rawValue))",
            "Resolver: \(settings.resolver.diagnosticName)",
            "Lists: \(dnsLists.joined(separator: ", ")), allowed: \(domainAllowed), blocked: \(domainBlocked)",
        ]
        if let record {
            lines.append("Local snapshot: gen \(record.generation), \(record.domains) domains, built \(record.date.formatted(.iso8601))\(record.error.map { ", error: \($0)" } ?? "")")
        }
        if let lastDisconnect { lines.append("Last disconnect: \(lastDisconnect)") }
        return lines.joined(separator: "\n")
    }

    static func statusName(_ status: NEVPNStatus) -> String {
        switch status {
        case .connected: String(localized: "Connected")
        case .connecting: String(localized: "Connecting")
        case .reasserting: String(localized: "Reconnecting")
        case .disconnecting: String(localized: "Disconnecting")
        case .disconnected: String(localized: "Disconnected")
        case .invalid: String(localized: "Not configured")
        @unknown default: String(localized: "Unknown")
        }
    }

    private static func describe(_ error: Error) -> String {
        log.error("tunnel: \(error.localizedDescription, privacy: .public)")
        if let vpn = error as? NEVPNError {
            switch vpn.code {
            case .configurationReadWriteFailed:
                return String(localized: "iOS didn't allow wDNS. Turn it on again and tap Allow.")
            case .configurationDisabled:
                return String(localized: "wDNS is turned off in iOS Settings, under VPN.")
            case .configurationInvalid, .configurationStale:
                return String(localized: "iOS couldn't set up wDNS. Try again.")
            default:
                break
            }
        }
        return error.localizedDescription
    }

    @MainActor
    static func hasProfile() async -> Bool {
        (try? await loadExistingManager()) != nil
    }

    @MainActor
    private static func loadExistingManager() async throws -> NETunnelProviderManager? {
        let all = try await NETunnelProviderManager.loadAllFromPreferences()
        return all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Bundles.localDNS }
    }

    @MainActor
    private static func loadOrCreateManager() async throws -> NETunnelProviderManager {
        if let existing = try await loadExistingManager() {
            return existing
        }
        let manager = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Bundles.localDNS
        proto.serverAddress = "10.111.222.2"
        manager.protocolConfiguration = proto
        manager.localizedDescription = "wDNS Local DNS"
        manager.isEnabled = true
        return manager
    }

    /// Checks a domain directly against the on-device mmap snapshot and cached lists.
    static func verdict(for text: String, settings: Settings) -> SiteVerdict {
        guard let domain = DomainText.sanitize(text) else {
            return SiteVerdict(kind: .unknown, text: String(localized: "Not a domain"))
        }
        guard FileManager.default.fileExists(atPath: snapshotURL.path) else {
            return SiteVerdict(kind: .unknown, text: String(localized: "Not built yet"))
        }
        let matcher = Matcher()
        var effective = settings
        effective.enabled = true
        effective.pausedUntil = 0
        matcher.use(effective)
        _ = matcher.swap(to: snapshotURL)
        let decision = matcher.check(domain, app: nil)
        guard decision.verdict.blocks else {
            return SiteVerdict(kind: .allowed, text: String(localized: "Allowed"))
        }
        if decision.verdict == .blockUser {
            return SiteVerdict(kind: .blocked, text: String(localized: "Blocked (Your Rules)"))
        }
        if let name = listBlockerID(for: domain, settings: settings).flatMap({ id in Catalog.lists.first { $0.id == id }?.displayName }) {
            return SiteVerdict(kind: .blocked, text: String(localized: "Blocked (\(name))"))
        }
        return SiteVerdict(kind: .blocked, text: String(localized: "Blocked"))
    }

    /// Where Local DNS blocks a site (`LiveTest.inYourRules` / `LiveTest.onList`),
    /// or nil when it isn't blocked.
    static func blocker(of site: String, settings: Settings) -> String? {
        guard let domain = DomainText.sanitize(site) else { return nil }
        let matcher = Matcher()
        var effective = settings
        effective.enabled = true
        effective.pausedUntil = 0
        matcher.use(effective)
        if FileManager.default.fileExists(atPath: snapshotURL.path) {
            _ = matcher.swap(to: snapshotURL)
            let decision = matcher.check(domain, app: nil)
            guard decision.verdict.blocks else { return nil }
            if decision.verdict == .blockUser { return LiveTest.inYourRules }
            let id = listBlockerID(for: domain, settings: settings)
            return LiveTest.onList(id.flatMap { id in Catalog.lists.first { $0.id == id }?.displayName })
        }
        let userVerdict = matcher.check(domain, app: nil).verdict
        if userVerdict == .passUserAllow || userVerdict == .passException { return nil }
        if userVerdict == .blockUser { return LiveTest.inYourRules }
        guard let id = listBlockerID(for: domain, settings: settings) else { return nil }
        return LiveTest.onList(Catalog.lists.first { $0.id == id }?.displayName)
    }

    private static func listBlockerID(for domain: String, settings: Settings) -> String? {
        let ids = LocalBuildRecord.load()?.lists ?? dnsListIDs(from: settings)
        let files = ids.compactMap { id -> (id: String, path: String)? in
            let path = cacheDir.appendingPathComponent("\(id).txt").path
            return FileManager.default.fileExists(atPath: path) ? (id, path) : nil
        }
        guard !files.isEmpty, let explanations = try? Core.explain(domain, lists: files) else { return nil }
        let allowlists = Set(Catalog.lists.filter(\.isAllowlist).map(\.id))
        if explanations.contains(where: { allowlists.contains($0.id) && $0.allow != nil }) { return nil }
        return explanations.first(where: { !allowlists.contains($0.id) && $0.block != nil })?.id
    }
}

/// Runs one Local DNS build at a time, in order.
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
