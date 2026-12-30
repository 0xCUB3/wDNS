//
//  Settings.swift
//  wDNS
//
//  What the user chose, as JSON in the app group. The app writes it; the
//  extension reads it when told to reload.
//

import CryptoKit
import Foundation
import Network

enum Resolver: Codable, Hashable, Sendable {
    case cloudflare
    case quad9
    /// DNS over HTTPS.
    case custom(URL)
    /// DNS over TLS to "host" or "host:port" (853 by default).
    case tls(String)
    /// Plain DNS to "host" or "host:port" (53 by default), such as your own
    /// resolver on your network. Unencrypted.
    case plain(String)
    /// The system's resolver, chosen on purpose. Plaintext.
    case system

    static let google = Resolver.custom(URL(string: "https://8.8.8.8/dns-query")!)
    static let controlD = Resolver.custom(URL(string: "https://freedns.controld.com/p0")!)

    /// DoH endpoints by address, so reaching them needs no DNS lookup.
    var dohURL: URL? {
        switch self {
        case .cloudflare: URL(string: "https://1.1.1.1/dns-query")
        case .quad9: URL(string: "https://9.9.9.9/dns-query")
        case .custom(let url): url
        case .tls, .plain, .system: nil
        }
    }

    /// Lookups go out unencrypted, so the encrypted-DNS health rules and
    /// the fallback choice don't apply.
    var isPlaintext: Bool {
        switch self {
        case .plain, .system: true
        default: false
        }
    }

    /// True when the resolver sends DNS queries to wDNS Everywhere (`d.wdns.app`).
    var isEverywhere: Bool {
        switch self {
        case .custom(let url):
            guard let host = url.host()?.lowercased() else { return false }
            return host == "d.wdns.app" || host.hasSuffix(".d.wdns.app")
        case .tls(let server):
            guard let host = ServerAddress(server, defaultPort: 0)?.host.lowercased() else { return false }
            return host == "d.wdns.app" || host.hasSuffix(".d.wdns.app")
        default:
            return false
        }
    }

    /// Custom hosts may contain an account identifier or a private address.
    var diagnosticName: String {
        switch self {
        case .custom, .tls, .plain: return String(localized: "Custom")
        default: return name
        }
    }

    var name: String {
        if isEverywhere { return "wDNS Everywhere" }
        return switch self {
        case .cloudflare: String(localized: "Cloudflare")
        case .quad9: String(localized: "Quad9")
        case .custom(let url) where url == Self.google.dohURL: String(localized: "Google")
        case .custom(let url) where url == Self.controlD.dohURL: String(localized: "Control D")
        case .custom(let url): url.host() ?? String(localized: "Custom")
        case .tls(let server), .plain(let server): ServerAddress(server, defaultPort: 0)?.host ?? server
        case .system: String(localized: "System")
        }
    }
}

/// "host", "host:port", "1.2.3.4:53" or "[::1]:53".
struct ServerAddress: Hashable, Sendable {
    var host: String
    var port: UInt16

    init?(_ text: String, defaultPort: UInt16) {
        let text = text.trimmingCharacters(in: .whitespaces)
        var host = text, port = defaultPort
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else { return nil }
            host = String(text[text.index(after: text.startIndex)..<close])
            let rest = text[text.index(after: close)...]
            if rest.hasPrefix(":") {
                guard let p = UInt16(rest.dropFirst()) else { return nil }
                port = p
            } else if !rest.isEmpty { return nil }
        } else if text.filter({ $0 == ":" }).count == 1, let colon = text.firstIndex(of: ":") {
            host = String(text[..<colon])
            guard let p = UInt16(text[text.index(after: colon)...]) else { return nil }
            port = p
        }
        guard !host.isEmpty, port > 0 || defaultPort == 0, !host.contains(" "), !host.contains("/") else { return nil }
        self.host = host
        self.port = port
    }
}

/// What to do once the encrypted resolver can't be reached (build plan §10.5).
enum FallbackPolicy: String, Codable, Hashable, Sendable {
    /// Keep trying the encrypted resolver; queries fail meanwhile.
    case refuse
    /// Use the system's plaintext DNS until the encrypted resolver is back.
    case system
}

enum AppMode: String, Codable, Hashable, Sendable, CaseIterable {
    case standard
    case alwaysAllow
    case blockInternet
}

struct AppRule: Codable, Hashable, Sendable, Identifiable {
    /// The code signing identifier the system reports, usually the bundle ID.
    var app: String
    var name: String
    var mode: AppMode = .standard
    var allow: [String] = []
    var block: [String] = []
    var id: String { app }

    /// Whether connections from `identifier` count as `app`'s: its helpers
    /// (`com.example.App.helper`) and a Team ID prefix
    /// (`TEAMID.com.example.App`) do.
    static func covers(_ app: String, identifier: String) -> Bool {
        identifier == app || identifier.hasPrefix(app + ".") || identifier.hasSuffix("." + app)
    }
}

/// A name answered with an address of your choosing, as in a hosts file:
/// a NAS or a service on your network. Exact name only.
struct Rewrite: Codable, Hashable, Sendable, Identifiable {
    var name: String
    var address: String
    var id: String { name + " " + address }
    var ipv4: IPv4Address? { IPv4Address(address) }
    var ipv6: IPv6Address? { IPv6Address(address) }
    var isValid: Bool { ipv4 != nil || ipv6 != nil }
}

struct CustomList: Codable, Hashable, Sendable, Identifiable {
    var id: String
    var url: URL

    /// A list for `url`, with the id the server's database gives it
    /// (server/pir/submissions.py list_id): the iPhone finds the list's keys
    /// in the manifest under this id.
    init(url: URL) {
        self.url = url
        let digest = SHA256.hash(data: Data(url.absoluteString.utf8))
        id = "url-" + digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    /// An https address, or nil.
    static func url(from text: String) -> URL? {
        guard let url = URL(string: text.trimmingCharacters(in: .whitespaces)), url.scheme == "https", url.host() != nil
        else { return nil }
        return url
    }
}

struct Settings: Codable, Equatable, Sendable {
    static var currentPlatform: String {
        #if os(iOS)
        "ios"
        #else
        "mac"
        #endif
    }

    var platform: String? = Settings.currentPlatform
    /// Monotonic revision bumped on coordinated mutations so out-of-order writers don't overwrite newer edits.
    var revision: UInt64 = 0
    var enabled = false
    /// Unix seconds; filtering resumes then. 0 when not paused.
    var pausedUntil: UInt64 = 0
    var resolver: Resolver = .cloudflare
    var fallback: FallbackPolicy = .refuse
    #if os(iOS)
    var selectedLists: [String] = ["hagezi-pro", "url-paths"]
    #else
    var selectedLists: [String] = ["hagezi-pro"]
    #endif
    var customLists: [CustomList] = []
    var blocked: [String] = []
    var allowed: [String] = []
    var apps: [AppRule] = []

    /// The latest explicit choice wins, including imports and the share sheet.
    @discardableResult
    mutating func addRules(_ entries: [String], to target: WritableKeyPath<Settings, [String]>) -> Int {
        let other: WritableKeyPath<Settings, [String]> = target == \.allowed ? \.blocked : \.allowed
        let incoming = Set(entries)
        self[keyPath: other].removeAll { incoming.contains($0) }
        var seen = Set(self[keyPath: target])
        let added = entries.filter { seen.insert($0).inserted }
        self[keyPath: target] += added
        return added.count
    }

    mutating func removeRules(_ entries: some Collection<String>, from target: WritableKeyPath<Settings, [String]>) {
        let removed = Set(entries)
        self[keyPath: target].removeAll { removed.contains($0) }
    }

    mutating func selectList(_ list: CustomList) {
        if !customLists.contains(where: { $0.id == list.id }) { customLists.append(list) }
        if !selectedLists.contains(list.id) { selectedLists.append(list.id) }
    }

    mutating func removeLists(_ ids: some Collection<String>) {
        let removed = Set(ids)
        customLists.removeAll { removed.contains($0.id) }
        selectedLists.removeAll { removed.contains($0) }
    }

    mutating func addApp(_ id: String, name: @autoclosure () -> String) {
        if !apps.contains(where: { $0.app == id }) { apps.append(AppRule(app: id, name: name())) }
    }

    /// Moves `domain` to an app's allow or block list (or removes it when `block` is nil).
    mutating func setAppDomain(_ domain: String, app: String, name: @autoclosure () -> String = "", block: Bool?) {
        if block != nil { addApp(app, name: name()) }
        guard let i = apps.firstIndex(where: { $0.app == app }) else { return }
        apps[i].allow.removeAll { $0 == domain }
        apps[i].block.removeAll { $0 == domain }
        if let block {
            if block { apps[i].block.append(domain) } else { apps[i].allow.append(domain) }
        }
    }

    /// These settings with a backup's in their place. What belongs to this
    /// device stays: on or off, a pause, sites
    /// allowed for an hour, the filtering method, and the network.
    /// Cross-platform imports also keep platform-specific settings intact.
    func restoring(_ backup: Settings, forPlatform targetPlatform: String = Settings.currentPlatform) -> Settings {
        var s = backup
        s.enabled = enabled
        s.pausedUntil = pausedUntil
        s.offOnNetwork = offOnNetwork
        s.allowedUntil = allowedUntil
        s.localOnly = localOnly
        s.localDNSAlerts = localDNSAlerts
        s.urlPathFiltering = urlPathFiltering
        s.urlFilterOnly = urlFilterOnly
        s.everywhere = everywhere
        if targetPlatform == "ios" {
            // A Mac's backup can name a kind of DNS server the iPhone can't use.
            switch backup.resolver {
            case .cloudflare, .quad9, .custom: break
            case .tls, .plain, .system: s.resolver = resolver
            }
            // Mac defaults omit url-paths; keep it on iPhone when importing from Mac or a legacy backup.
            if backup.platform != "ios", !localOnly, selectedLists.contains("url-paths"), !s.selectedLists.contains("url-paths") {
                s.selectedLists.append("url-paths")
            }
        } else if backup.platform != targetPlatform {
            // An iPhone backup has no Mac app rules, local names, or Wi-Fi exceptions.
            if backup.apps.isEmpty { s.apps = apps }
            if backup.rewrites.isEmpty { s.rewrites = rewrites }
            if backup.offNetworks.isEmpty { s.offNetworks = offNetworks }
            if backup.platform == "ios" {
                s.hostnameBlocking = hostnameBlocking
                s.logLookups = logLookups
                s.rememberConnections = rememberConnections
                s.trackerAlerts = trackerAlerts
            }
            let localModeApps = Dictionary(modes.map { ($0.id, $0.apps) }, uniquingKeysWith: { a, _ in a })
            for i in s.modes.indices where s.modes[i].apps.isEmpty {
                if let preserved = localModeApps[s.modes[i].id], !preserved.isEmpty {
                    s.modes[i].apps = preserved
                }
            }
        }
        s.platform = targetPlatform
        s.revision = max(revision, backup.revision)
        s.deduplicateCollections()
        // A mode from a file starts off, whatever it was when exported.
        for i in s.modes.indices {
            s.modes[i].onUntil = 0
            s.modes[i].offUntil = 0
            s.modes[i].focus = false
        }
        return s
    }

    mutating func deduplicateCollections() {
        var seenLists = Set<String>()
        customLists = customLists.filter { !$0.id.isEmpty && seenLists.insert($0.id).inserted }
        var seenSelected = Set<String>()
        selectedLists = selectedLists.filter { !$0.isEmpty && seenSelected.insert($0).inserted }
        var seenModes = Set<String>()
        modes = modes.filter { !$0.id.isEmpty && seenModes.insert($0.id).inserted }
        var seenApps = Set<String>()
        apps = apps.filter { !$0.app.isEmpty && seenApps.insert($0.app).inserted }
    }

    var exceptionsEnabled = true
    var disabledExceptions: [String] = []
    var updateIntervalHours = 24
    /// Also block by the hostname apps send when opening HTTPS connections,
    /// for apps that look names up themselves (content filter, SNI).
    var hostnameBlocking = false
    /// Keep allowed lookups in the log too, not just blocks. Off by default:
    /// the log stays on this Mac, but it is a browsing history.
    var logLookups = false
    /// Local names (Rewrite), applied whenever wDNS is on, paused or not.
    var rewrites: [Rewrite] = []
    /// iOS: block sites the filter can't check because the server is
    /// unreachable, instead of letting them through.
    var failClosed = false
    /// Domains allowed until a time (Unix seconds): "Allow for an hour".
    var allowedUntil: [String: UInt64] = [:]
    var modes: [Mode] = []
    /// Answer the names apps check before going around wDNS (a browser's
    /// own encrypted DNS, iCloud Private Relay) so they keep using it.
    var stopBypasses = true
    /// Block public names that answer with an address on your network.
    var blockRebinding = true
    /// Block a name whose answer points (CNAME) at a blocked tracker.
    var uncloakCNAMEs = true
    /// Mac: Wi-Fi networks wDNS turns itself off on (one with its own
    /// blocker, say), and the one it's on now if it matched.
    var offNetworks: [String] = []
    var offOnNetwork: String?
    /// Seconds a pause waits before it starts, to make it harder to pause
    /// on impulse. 0 pauses right away.
    var pauseDelay = 0
    /// Mac: remember which domains each app looks up (on this Mac, a week).
    var rememberConnections = true
    /// Mac: a notification when an app starts talking to a tracker.
    var trackerAlerts = true
    /// Mac (macOS 26+): opt-in zero-MITM URL-path filtering via Apple's
    /// NEURLFilter using only the compiled `url-paths` list (~10k keys).
    var urlPathFiltering = false
    /// Mac (macOS 26+): run ONLY Apple's native NEURLFilter (all selected lists
    /// + optional URL paths) without the local DNS proxy system extension.
    var urlFilterOnly = false
    /// Master kill switch: disable all non-local features (wDNS server lookups,
    /// URL-path PIR filter, remote checks) while keeping 100% local filtering active.
    var localOnly = false
    /// Only for this device. Notification permission belongs to the device too.
    var localDNSAlerts = false
    /// Unlocks power-user list controls (such as custom filter list URLs) independently
    /// of the active filtering mode.
    var advancedMode = false
    /// Per-device opt-in for stacking with wDNS Everywhere in URL-filter-only mode.
    /// Never synced over iCloud; catalog whole-site lists stay untouched for other devices.
    var everywhere = false

    init() {}

    /// A missing key keeps its default, so adding a setting never resets
    /// the others (a failed decode would turn protection off).
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func value<T: Decodable>(_ key: CodingKeys, _ fallback: T) throws -> T {
            try c.decodeIfPresent(T.self, forKey: key) ?? fallback
        }
        let d = Settings()
        platform = try c.decodeIfPresent(String.self, forKey: .platform)
        revision = try value(.revision, d.revision)
        enabled = try value(.enabled, d.enabled)
        pausedUntil = try value(.pausedUntil, d.pausedUntil)
        resolver = try value(.resolver, d.resolver)
        fallback = try value(.fallback, d.fallback)
        selectedLists = try value(.selectedLists, d.selectedLists)
        customLists = try value(.customLists, d.customLists)
        blocked = try value(.blocked, d.blocked)
        allowed = try value(.allowed, d.allowed)
        apps = try value(.apps, d.apps)
        exceptionsEnabled = try value(.exceptionsEnabled, d.exceptionsEnabled)
        disabledExceptions = try value(.disabledExceptions, d.disabledExceptions)
        updateIntervalHours = try value(.updateIntervalHours, d.updateIntervalHours)
        hostnameBlocking = try value(.hostnameBlocking, d.hostnameBlocking)
        logLookups = try value(.logLookups, d.logLookups)
        rewrites = try value(.rewrites, d.rewrites)
        failClosed = try value(.failClosed, d.failClosed)
        allowedUntil = try value(.allowedUntil, d.allowedUntil)
        modes = try value(.modes, d.modes)
        stopBypasses = try value(.stopBypasses, d.stopBypasses)
        blockRebinding = try value(.blockRebinding, d.blockRebinding)
        uncloakCNAMEs = try value(.uncloakCNAMEs, d.uncloakCNAMEs)
        offNetworks = try value(.offNetworks, d.offNetworks)
        offOnNetwork = try value(.offOnNetwork, d.offOnNetwork)
        pauseDelay = try value(.pauseDelay, d.pauseDelay)
        rememberConnections = try value(.rememberConnections, d.rememberConnections)
        trackerAlerts = try value(.trackerAlerts, d.trackerAlerts)
        urlPathFiltering = try value(.urlPathFiltering, d.urlPathFiltering)
        urlFilterOnly = try value(.urlFilterOnly, d.urlFilterOnly)
        localOnly = try value(.localOnly, d.localOnly)
        localDNSAlerts = try value(.localDNSAlerts, d.localDNSAlerts)
        advancedMode = try c.decodeIfPresent(Bool.self, forKey: .advancedMode) ?? !customLists.isEmpty
        everywhere = try value(.everywhere, d.everywhere)
        deduplicateCollections()
    }

    /// The addresses `name` is rewritten to, the first IPv4 and IPv6 given;
    /// nil when it has none.
    func rewrite(for name: String) -> (v4: IPv4Address?, v6: IPv6Address?)? {
        let matches = rewrites.filter { $0.name == name }
        let v4 = matches.lazy.compactMap(\.ipv4).first, v6 = matches.lazy.compactMap(\.ipv6).first
        return v4 == nil && v6 == nil ? nil : (v4, v6)
    }

    /// Apps with their own blocked domains. mDNSResponder's cache is shared
    /// by every app, so another app's lookup can hand such an app a cached
    /// answer the DNS proxy never saw; the content filter enforces these
    /// rules on the app's connections too, by server name.
    var appsWithBlockedDomains: Set<String> { Set(apps.filter { !$0.block.isEmpty }.map(\.app)) }

    /// The content filter runs for Block internet, per-app blocked domains
    /// and hostname blocking.
    var needsContentFilter: Bool {
        hostnameBlocking || !blockedApps.isEmpty || !appsWithBlockedDomains.isEmpty || modes.contains { !$0.apps.isEmpty }
    }

    static var url: URL { GroupIdentifier.container.appendingPathComponent("settings.json") }
    static var backupURL: URL { GroupIdentifier.container.appendingPathComponent("settings.backup.json") }
    /// iOS: present when the share extension allowed a domain. Unapplied
    /// changes otherwise wait for Apply; this asks for them to be applied
    /// at the next chance (opening the app or the background update).
    static var applyRequestURL: URL { GroupIdentifier.container.appendingPathComponent("apply-requested") }
    static var snapshotURL: URL { GroupIdentifier.container.appendingPathComponent("snapshot.bin") }
    static var listsDirectory: URL { GroupIdentifier.container.appendingPathComponent("lists", isDirectory: true) }

    /// Loads settings and reports whether an existing file failed to read/decode
    /// (distinct from first launch, where no file exists yet).
    static func loadChecked(from fileURL: URL = Self.url, backupURL: URL = Self.backupURL) -> (settings: Settings, failed: Bool) {
        var result: Settings?
        var fileExisted = false
        var coordError: NSError?
        NSFileCoordinator().coordinate(readingItemAt: fileURL, options: [], error: &coordError) { readURL in
            fileExisted = FileManager.default.fileExists(atPath: readURL.path)
            if let data = try? Data(contentsOf: readURL),
               let decoded = try? JSONDecoder().decode(Settings.self, from: data) {
                result = decoded
            }
        }
        if let result { return (result, false) }
        // Recover from last-known-good backup if the primary file was unreadable or corrupt.
        if fileExisted || coordError != nil {
            if let data = try? Data(contentsOf: backupURL),
               let decoded = try? JSONDecoder().decode(Settings.self, from: data) {
                return (decoded, false)
            }
            return (Settings(), true)
        }
        return (Settings(), false)
    }

    static func load() -> Settings {
        loadChecked().settings
    }

    func save() throws {
        try FileManager.default.createDirectory(at: GroupIdentifier.container, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(self)
        var coordError: NSError?
        var writeError: Error?
        NSFileCoordinator().coordinate(writingItemAt: Self.url, options: .forReplacing, error: &coordError) { writeURL in
            do {
                try data.write(to: writeURL, options: .atomic)
                try? data.write(to: Self.backupURL, options: .atomic)
            } catch { writeError = error }
        }
        if let err = writeError ?? coordError { throw err }
    }

    /// Coordinated read-modify-write so extensions, widgets, and the app don't clobber unrelated edits.
    /// Uses wall-clock-seeded monotonic revisions so a reset container or second user never lags behind.
    @discardableResult
    static func mutate<T>(
        at targetURL: URL = Self.url,
        backupURL: URL = Self.backupURL,
        _ transform: (inout Settings) -> T
    ) throws -> (settings: Settings, value: T) {
        try FileManager.default.createDirectory(at: targetURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        var coordError: NSError?
        var writeError: Error?
        var updated = Settings()
        var output: T?
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        NSFileCoordinator().coordinate(writingItemAt: targetURL, options: .forReplacing, error: &coordError) { fileURL in
            var current: Settings
            let existed = FileManager.default.fileExists(atPath: fileURL.path)
            if let data = try? Data(contentsOf: fileURL),
               let decoded = try? JSONDecoder().decode(Settings.self, from: data) {
                current = decoded
            } else if existed,
                      let data = try? Data(contentsOf: backupURL),
                      let decoded = try? JSONDecoder().decode(Settings.self, from: data) {
                current = decoded
            } else if existed {
                writeError = CocoaError(.fileReadCorruptFile)
                return
            } else {
                current = Settings()
            }
            let before = current
            let result = transform(&current)
            current.deduplicateCollections()
            if current == before && existed {
                updated = current
                output = result
                return
            }
            let nowMS = UInt64(max(1, Date().timeIntervalSince1970 * 1000))
            current.revision = max(current.revision &+ 1, nowMS)
            do {
                let data = try encoder.encode(current)
                try data.write(to: fileURL, options: .atomic)
                try? data.write(to: backupURL, options: .atomic)
                updated = current
                output = result
            } catch {
                writeError = error
            }
        }
        if let err = writeError ?? coordError { throw err }
        return (updated, output!)
    }

    /// When the iPhone's background update should run next: in six hours,
    /// or when an active pause ends if that's sooner, so the pause can end.
    func nextUpdate(after date: Date) -> Date {
        let update = date.addingTimeInterval(6 * 3600)
        let pauseEnd = Date(timeIntervalSince1970: TimeInterval(pausedUntil))
        return pauseEnd > date ? min(update, pauseEnd) : update
    }

    /// Paused for `seconds` from `date`; the core caps a pause at a day.
    mutating func pause(for seconds: UInt64, at date: Date = .now) {
        pausedUntil = Core.pauseUntil(now: UInt64(max(0, date.timeIntervalSince1970)), seconds: seconds)
    }

    /// Seconds until local midnight tomorrow (at least 60 s, DST-safe).
    static func secondsUntilTomorrow(from now: Date = .now, calendar: Calendar = .current) -> UInt64 {
        let tomorrow = calendar.date(byAdding: .day, value: 1, to: calendar.startOfDay(for: now)) ?? now.addingTimeInterval(86_400)
        return UInt64(max(60, tomorrow.timeIntervalSince(now)))
    }

    /// Apps cut off the internet now: by their rule or by a mode that's on.
    var blockedApps: Set<String> {
        Set(apps.filter { $0.mode == .blockInternet }.map(\.app) + activeModes().flatMap(\.apps))
    }
    /// Hostname blocking leaves these apps' connections alone, QUIC included.
    var alwaysAllowedApps: Set<String> { Set(apps.filter { $0.mode == .alwaysAllow }.map(\.app)) }
}

/// How wDNS filters. What it tells the wDNS server follows from this alone
/// (HowItWorks says it in the app), so nothing passes that along separately.
enum FilterMethod: CaseIterable, Hashable {
    /// Whole sites, on the device. The server is never contacted.
    case local
    /// The Mac's local DNS, plus Apple's URL filter for addresses inside sites.
    case localAndURLPaths
    /// Apple's URL filter alone: the iPhone's default.
    case urlFilterOnly

    /// Confirms matches privately with the server.
    var asksServer: Bool { self != .local }
    /// The server can only confirm what's in its database, so it gets the
    /// sites and lists the user adds.
    var sendsAdditions: Bool { self == .urlFilterOnly }
}

extension Settings {
    /// Switches the method. Both ways of using the URL filter bring the list
    /// of addresses inside sites, which is what they add.
    mutating func use(_ method: FilterMethod) {
        localOnly = method == .local
        urlPathFiltering = method != .local
        urlFilterOnly = method == .urlFilterOnly
        if method != .local, !selectedLists.contains("url-paths") { selectedLists.append("url-paths") }
    }

    var filterMethod: FilterMethod {
        if localOnly { return .local }
        #if os(iOS)
        return .urlFilterOnly
        #else
        if urlFilterOnly { return .urlFilterOnly }
        return urlPathFiltering ? .localAndURLPaths : .local
        #endif
    }

    /// Off in published 1.0 builds (WDNS_EVERYWHERE=NO in project.yml), on in
    /// Debug and alpha TestFlight builds (testflight.sh).
    static let isEverywhereAvailable: Bool = {
        #if WDNS_EVERYWHERE_ENABLED
        true
        #else
        false
        #endif
    }()

    enum EverywhereStage: Int, Equatable, Sendable {
        /// Disabled build, free/expired plan, Local DNS, or Mac combined mode: stacking UI hidden.
        case hidden = 0
        /// Paid URL-filter-only, standalone: opt-in available in Settings only.
        case available = 1
        /// Paid URL-filter-only + opted in: stacked UI active and whole-site catalog lists skipped.
        case active = 2
    }

    func everywhereStage(planAllowed: Bool, featureEnabled: Bool = Settings.isEverywhereAvailable) -> EverywhereStage {
        let raw = EverywhereStackingKernel().stage(
            featureEnabled: featureEnabled,
            planAllowed: planAllowed,
            isURLFilterOnly: filterMethod == .urlFilterOnly,
            everywhereEnabled: everywhere
        )
        return EverywhereStage(rawValue: raw) ?? .hidden
    }

    func isEverywhereActive(planAllowed: Bool, featureEnabled: Bool = Settings.isEverywhereAvailable) -> Bool {
        everywhereStage(planAllowed: planAllowed, featureEnabled: featureEnabled) == .active
    }

    func effectiveLists(planAllowed: Bool, catalogDNSIDs: Set<String>, featureEnabled: Bool = Settings.isEverywhereAvailable) -> [String] {
        let active = isEverywhereActive(planAllowed: planAllowed, featureEnabled: featureEnabled)
        let kernel = EverywhereStackingKernel()
        return selectedLists.filter { id in
            kernel.includesList(
                isCatalogDNS: catalogDNSIDs.contains(id),
                stackingActive: active,
                selected: true
            )
        }
    }

    mutating func setEverywhere(_ on: Bool) {
        everywhere = on
        if on, !selectedLists.contains("url-paths") {
            selectedLists.append("url-paths")
        }
    }
}
