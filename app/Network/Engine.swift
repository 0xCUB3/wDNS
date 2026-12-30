//
//  Engine.swift
//  wDNS Network
//
//  State both providers share: settings, the matcher, resolver health and
//  the lookup log.
//

import Foundation
import os

let log = Logger(subsystem: Bundles.network, category: "engine")

/// Apple's captive network check: a sign-in page answers it with anything
/// but "Success".
enum CaptivePortal {
    /// The host macOS asks about before it trusts the network.
    static let host = "captive.apple.com"
    private static let session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.timeoutIntervalForRequest = 5
        return URLSession(configuration: cfg)
    }()

    static func isPresent() async -> Bool {
        var request = URLRequest(url: URL(string: "http://\(host)/hotspot-detect.html")!, timeoutInterval: 5)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        guard let (data, _) = try? await session.data(for: request) else { return false }
        return !String(decoding: data, as: UTF8.self).contains("Success")
    }
}

final class Engine: @unchecked Sendable {
    static let shared = Engine()

    let matcher = Matcher()
    let health = Health(threshold: 3)
    let lookups = LookupLog()
    let connections = ConnectionLog(now: Date().timeIntervalSince1970)
    let lists = ListBuilder()
    private let doh = DoHResolver()
    private let dot = DoTResolver()
    private let cache = TunnelDNSCache(capacity: 512)
    private let state = OSAllocatedUnfairLock(initialState: Applied())
    private let applyGate = ApplyGate()

    private actor ApplyGate {
        private var tail: Task<Void, Never>?
        func run<T: Sendable>(_ op: @escaping @Sendable () async -> T) async -> T {
            let prev = tail
            let task = Task {
                await prev?.value
                return await op()
            }
            tail = Task { _ = await task.value }
            return await task.value
        }
    }

    struct ContentFilterSnapshot: Sendable {
        var enabled = false
        var needsContentFilter = false
        var hostnameBlocking = false
        var blockedApps: Set<String> = []
        var alwaysAllowedApps: Set<String> = []
        var appsWithBlockedDomains: Set<String> = []

        init(_ s: Settings = Settings()) {
            enabled = s.enabled
            needsContentFilter = s.needsContentFilter
            hostnameBlocking = s.hostnameBlocking
            blockedApps = s.blockedApps
            alwaysAllowedApps = s.alwaysAllowedApps
            appsWithBlockedDomains = s.appsWithBlockedDomains
        }
    }

    private struct Applied {
        var settings = Settings()
        var filterSnapshot = ContentFilterSnapshot()
        var resolver: Resolver?
        var fallback: FallbackPolicy?
        var lastError: String?
        var probing = false
        /// A sign-in page blocks the internet (CaptivePortal).
        var captive = false
        var checkingPortal = false
    }

    private init() {
        _ = reload()
        // Scheduled list updates, whether or not the app is open.
        Task.detached { [weak self] in
            while let self {
                _ = await self.rebuild(force: false)
                try? await Task.sleep(for: .seconds(30 * 60))
            }
        }
        // Refresh mode schedules for ContentFilterSnapshot every minute and
        // flush dirty logs every 5 minutes (cuts idle SSD writes by 5x).
        Task.detached { [weak self] in
            var tick = 0
            while let self {
                try? await Task.sleep(for: .seconds(60))
                tick += 1
                self.state.withLock { $0.filterSnapshot = ContentFilterSnapshot($0.settings) }
                if tick % 5 == 0 {
                    self.lookups.save()
                    self.connections.save()
                }
            }
        }
    }

    var settings: Settings { state.withLock { $0.settings } }
    var contentFilterSnapshot: ContentFilterSnapshot { state.withLock { $0.filterSnapshot } }

    func resetConnections() {
        cache.clear()
        doh.reset()
        dot.reset()
    }

    /// Stores the settings the app sent, applies them, and rebuilds the
    /// snapshot if they change what it is built from. The decode, revision check,
    /// persistence, and reload are serialized so concurrent XPC updates cannot
    /// reorder; list downloads run outside the gate so Pause/Allow stay instant.
    func apply(settings: Data) async -> (ok: Bool, message: String) {
        let applied: (ok: Bool, message: String, shouldRebuild: Bool) = await applyGate.run { [self] in
            guard let incoming = try? JSONDecoder().decode(Settings.self, from: settings) else {
                log.error("store: rejected malformed settings payload")
                return (false, "invalid settings payload", false)
            }
            let currentRevision = state.withLock { $0.settings.revision }
            if currentRevision > 0 && incoming.revision > 0 && incoming.revision < currentRevision {
                log.info("ignoring stale settings revision \(incoming.revision) < \(currentRevision)")
                return (true, "stale revision ignored", false)
            }
            do {
                try FileManager.default.createDirectory(at: GroupIdentifier.container, withIntermediateDirectories: true)
                try settings.write(to: Settings.url, options: .atomic)
                try? settings.write(to: Settings.backupURL, options: .atomic)
            } catch {
                log.error("store: \(error.localizedDescription, privacy: .public)")
                return (false, error.localizedDescription, false)
            }
            let reloaded = reload()
            return (reloaded.ok, reloaded.message, true)
        }
        guard applied.shouldRebuild else { return (applied.ok, applied.message) }
        return await rebuild(force: false)
    }

    /// Downloads lists that are due (all of them when `force`), rebuilds
    /// the snapshot if needed and swaps it in. Nothing runs while off.
    func rebuild(force: Bool) async -> (ok: Bool, message: String) {
        let settings = self.settings
        guard settings.enabled else { return (true, "off") }
        if await lists.sync(settings, force: force) {
            return await applyGate.run { [self] in reload() }
        }
        if let error = lists.report.error { return (false, error) }
        return (true, "snapshot \(matcher.generation) is current")
    }

    /// Re-reads stored settings and swaps in the snapshot when it is newer.
    func reload() -> (ok: Bool, message: String) {
        let settings = Settings.load()
        matcher.use(settings)
        let changes = state.withLock { applied -> (resolver: Bool, fallback: Bool) in
            defer {
                applied.settings = settings
                applied.filterSnapshot = ContentFilterSnapshot(settings)
                applied.resolver = settings.resolver
                applied.fallback = settings.fallback
            }
            return (applied.resolver != settings.resolver, applied.fallback != settings.fallback)
        }
        if changes.resolver {
            doh.endpoint = settings.resolver.dohURL
            if case .tls(let server) = settings.resolver {
                dot.server = ServerAddress(server, defaultPort: 853)
            } else {
                dot.server = nil
            }
            health.send(.setUpstream, settings.resolver.isPlaintext ? 1 : 0)
        }
        if changes.fallback {
            health.send(.setFallback, settings.fallback == .system ? 1 : 0)
        }
        if changes.resolver || changes.fallback {
            cache.clear()
        }

        let result: (Bool, String)
        switch matcher.swap(to: Settings.snapshotURL) {
        case .swapped:
            health.send(.filterLoaded)
            result = (true, "snapshot \(matcher.generation)")
        case .notNewer:
            result = (true, "snapshot \(matcher.generation) is current")
        case .rejected(let message):
            // Keep filtering with the snapshot already loaded, if any.
            if matcher.generation == 0 { health.send(.filterFailed) }
            result = (matcher.generation > 0, message)
        }
        state.withLock { $0.lastError = result.0 ? nil : result.1 }
        log.info("reload: \(result.1, privacy: .public)")
        startProbingIfDegraded()
        return result
    }

    func status() -> ProviderStatus {
        let h = health.state
        let report = lists.report
        let (captive, lastError) = state.withLock { ($0.captive, $0.lastError) }
        return ProviderStatus(
            generation: matcher.generation,
            blockedDomains: matcher.blockCount,
            blocked: lookups.counted,
            lists: report.lists,
            activity: report.activity,
            downloading: report.downloading,
            invalidRules: report.invalidRules,
            filterAvailable: h.filterAvailable,
            resolverDegraded: h.degraded,
            consecutiveFailures: h.failures,
            route: h.plaintext || (captive && settings.fallback == .system) ? .plaintext : .doh,
            lastError: lastError ?? report.error,
            captivePortal: captive
        )
    }

    /// The answer for one DNS message from `app`. Nil drops the query.
    /// `destination` is the resolver the query was addressed to.
    func answer(_ query: Data, app: String?, resolvers: SystemResolvers, destination: String?) async -> Data? {
        let (response, blocked, name) = await resolve(query, app: app, resolvers: resolvers, destination: destination)
        if let app, let name, settings.rememberConnections, name != SelfTest.name, name.contains(".") {
            connections.add(app: app, host: name, blocked: blocked)
        }
        return response
    }

    /// The answer, whether wDNS blocked it, and the name asked about. The
    /// filter decides (core filter.rs); this only does the networking.
    private func resolve(_ query: Data, app: String?, resolvers: SystemResolvers, destination: String?) async -> (Data?, Bool, String?) {
        guard let question = DNSMessage.question(query) else {
            return (await forward(query, name: nil, defaults: resolvers.defaults), false, nil)
        }
        let name = question.name
        let forwarded: Matcher.Decision
        switch matcher.plan(query, name: name, app: app) {
        case .answer(let response, let decision):
            if decision.log { record(name, app: app, decision) }
            return (response, decision.verdict.blocks, name)
        case .forward(let decision):
            forwarded = decision
        }
        let split = resolvers.resolver(for: name, destination: destination)
        let upstream: Data?
        if let split {
            // Split DNS: only the resolver the system chose knows this name
            // (a VPN, Tailscale, the router's local names).
            upstream = await PlainResolver.resolve(query, servers: [split]) ?? DNSMessage.servfail(query)
        } else {
            upstream = await forward(query, name: name, defaults: resolvers.defaults)
        }
        guard let upstream else { return (nil, false, name) }
        let (response, decision) = matcher.review(query, name: name, app: app, verdict: forwarded.verdict, log: forwarded.log, response: upstream, split: split != nil)
        if decision.log { record(name, app: app, decision) }
        return (response, decision.verdict.blocks, name)
    }

    /// The verdict for a connection's server name from `app`. Blocks are
    /// logged.
    func check(_ name: String, app: String?) -> Verdict {
        let decision = matcher.check(name, app: app)
        if decision.verdict.blocks { record(name, app: app, decision) }
        return decision.verdict
    }

    /// The verdict for `name` and what each selected list says, without
    /// logging. Parses the selected lists' files, so it takes a moment.
    func explain(_ text: String) -> DomainCheck? {
        guard let name = Core.normalize(domain: text) else { return nil }
        let settings = self.settings
        let verdict = matcher.check(name, app: nil).verdict
        let lists = settings.dnsListIDs().map { (id: $0, path: ListStore.file($0).path) }
        let explanations = (try? Core.explain(name, lists: lists)) ?? []
        return DomainCheck(name: name, verdict: verdict.rawValue, lists: explanations)
    }

    /// `counts`: false for a dropped connection, which isn't a lookup.
    func record(_ name: String, app: String?, verdict: Verdict, reason: String? = nil, counts: Bool = true) {
        lookups.add(LookupEvent(time: Date().timeIntervalSince1970, name: name, app: app ?? "", verdict: verdict.rawValue, reason: reason), counts: counts)
    }

    private func record(_ name: String, app: String?, _ decision: Matcher.Decision) {
        record(name, app: app, verdict: decision.verdict, reason: decision.reason)
    }

    /// Paused by hand, or off on this Wi-Fi network.
    var isPaused: Bool { matcher.paused }

    /// Encrypted DNS unless plaintext is allowed. Plaintext is allowed for a
    /// resolver the user chose, for the system fallback the user opted into
    /// (while the health rule routes there), and, on a sign-in page, for
    /// Apple's check host alone. An encrypted failure answers SERVFAIL; it
    /// never falls through to plaintext on its own.
    private func forward(_ query: Data, name: String?, defaults: [String]) async -> Data? {
        let settings = self.settings
        let captive = self.captive
        let systemFallback = settings.fallback == .system && (health.state.plaintext || captive)
        let portalCheck = captive && name.flatMap { Core.normalize(domain: $0) } == CaptivePortal.host
        if settings.resolver.isPlaintext || systemFallback || portalCheck {
            if case .plain(let text) = settings.resolver, let server = ServerAddress(text, defaultPort: 53) {
                return await PlainResolver.resolve(query, servers: [server.host], port: server.port) ?? DNSMessage.servfail(query)
            }
            return await PlainResolver.resolve(query, servers: defaults) ?? DNSMessage.servfail(query)
        }
        let cacheKey = Self.cacheKey(for: settings.resolver)
        if let cacheKey, let cached = cache.get(for: query, upstream: cacheKey) {
            return cached
        }
        let epoch = cache.epoch
        do {
            let response = try await encrypted(query)
            if let cacheKey { cache.put(response, for: query, upstream: cacheKey, expectedEpoch: epoch) }
            health.send(.dohOK)
            return response
        } catch {
            let state = health.send(.dohFail)
            log.error("encrypted DNS failed: \(error.localizedDescription, privacy: .public)")
            if state.degraded { startProbingIfDegraded() }
            checkForPortal()
            return DNSMessage.servfail(query)
        }
    }

    private static func cacheKey(for resolver: Resolver) -> URL? {
        guard case .tls(let server) = resolver else { return resolver.dohURL }
        guard let addr = ServerAddress(server, defaultPort: 853) else { return URL(string: "dot://\(server)") }
        let host = addr.host.contains(":") ? "[\(addr.host)]" : addr.host
        return URL(string: addr.port == 853 ? "dot://\(host)" : "dot://\(host):\(addr.port)")
    }

    /// DNS over TLS for that choice, DNS over HTTPS otherwise.
    private func encrypted(_ query: Data) async throws -> Data {
        if case .tls = settings.resolver { return try await dot.resolve(query) }
        return try await doh.resolve(query)
    }

    var captive: Bool { state.withLock { $0.captive } }

    /// Encrypted DNS failing on a hotel or plane network usually means a
    /// sign-in page is holding everything back, and that page needs the
    /// network's own DNS to appear. While Apple's check page is answered by
    /// something else, lookups (still filtered) use the network's DNS;
    /// encrypted DNS comes back once the check passes.
    private func checkForPortal() {
        // Apple's captive.apple.com probe is an OS Wi-Fi check (never a wDNS
        // server), so hotel/airport sign-in keeps working in Local mode too.
        let start = state.withLock { s -> Bool in
            defer { s.checkingPortal = true }
            return !s.checkingPortal
        }
        guard start else { return }
        Task { [weak self] in
            while let self {
                let captive = await CaptivePortal.isPresent()
                let changed = self.state.withLock { s -> Bool in
                    defer { s.captive = captive }
                    return s.captive != captive
                }
                if changed { log.info("captive portal: \(captive, privacy: .public)") }
                guard captive else { break }
                try? await Task.sleep(for: .seconds(10))
            }
            self?.state.withLock { $0.checkingPortal = false }
        }
    }

    /// While degraded under the system fallback, queries go plaintext, so
    /// nothing else would notice encrypted DNS coming back. Probe it every
    /// 30 seconds.
    private func startProbingIfDegraded() {
        guard health.state.degraded, !settings.resolver.isPlaintext else { return }
        let start = state.withLock { applied -> Bool in
            defer { applied.probing = true }
            return !applied.probing
        }
        guard start else { return }
        Task { [weak self] in
            let query = Data([0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                              0x05, 0x61, 0x70, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01])
            while let self, self.health.state.degraded, !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                if (try? await self.encrypted(query)) != nil {
                    self.health.send(.dohOK)
                }
            }
            self?.state.withLock { $0.probing = false }
        }
    }
}
