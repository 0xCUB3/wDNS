//
//  AppModel+Data.swift
//  wDNS
//
//  Sync and transfer settings, read activity and collect diagnostics.
//

import AppKit
import Foundation
import ServiceManagement
import os

extension AppModel {
    func startCloudSync() {
        CloudSync.shared.start { [weak self] choices, baseRevision, localBase, syncedAt in
            guard let self else { return }
            var diverged = false
            self.updateAndApply { s in
                if s.revision != baseRevision { diverged = true }
                s = choices.applying(to: s, baseRevision: baseRevision, localBase: localBase, at: syncedAt)
            }
            if diverged { CloudSync.shared.changed() }
        }
    }

    /// Lookups since `since` (defaults to the last 24 h), for incremental Activity polling.
    func activity(since: Date = Date().addingTimeInterval(-24 * 3600)) async -> [LookupEvent] {
        await provider.lookups(since: since)
    }

    func providerConnections() async -> [AppDomain] { await provider.connections() }

    func clearLog() async {
        await provider.clearLog()
        await refresh()
    }

    func setLogLookups(_ on: Bool) { updateAndApply { $0.logLookups = on } }

    /// What `lastApp` had blocked in the last two minutes (build plan §1,
    /// cameren: "Something broke?").
    var lastAppBlocks: [LookupEvent] {
        guard let lastApp else { return [] }
        let since = Date().timeIntervalSince1970 - 120
        return recent.filter { $0.time >= since && AppRule.covers(lastApp, identifier: $0.app) }
    }

    // MARK: Settings screen

    func setResolver(_ resolver: Resolver) { updateAndApply { $0.resolver = resolver } }
    func setFallback(_ fallback: FallbackPolicy) { updateAndApply { $0.fallback = fallback } }
    func setUpdateInterval(hours: Int) { updateAndApply { $0.updateIntervalHours = hours } }
    func setExceptions(enabled: Bool) { updateAndApply { $0.exceptionsEnabled = enabled } }

    func setException(_ domain: String, enabled: Bool) {
        updateAndApply { s in
            s.disabledExceptions.removeAll { $0 == domain }
            if !enabled { s.disabledExceptions.append(domain) }
        }
    }

    // MARK: Advanced

    var opensAtLogin: Bool { SMAppService.mainApp.status == .enabled }

    func setOpensAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            message = error.localizedDescription
        }
    }

    /// Settings as a file, for a backup or another Mac.
    func exportSettings() -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try? encoder.encode(settings)
    }

    /// Replaces every setting with the file's, keeping whether wDNS is on
    /// and any pause.
    func importSettings(_ data: Data) {
        guard let imported = try? JSONDecoder().decode(Settings.self, from: data) else {
            message = String(localized: "That file isn't a wDNS settings file.")
            return
        }
        updateAndApply { $0 = $0.restoring(imported) }
        if urlFilterActive { refreshURLPaths() }
    }

    /// A plain-text report for support: versions, state and settings, no
    /// lookups.
    func diagnostics() -> String {
        let info = Bundle.main.infoDictionary ?? [:]
        let version = "\(info["CFBundleShortVersionString"] ?? "?") (\(info["CFBundleVersion"] ?? "?"))"
        let s = settings
        var lines = [
            "wDNS \(version)",
            "macOS \(ProcessInfo.processInfo.operatingSystemVersionString)",
            "Extension: \(extensionState)",
            "On: \(s.enabled), paused: \(isPaused)",
            "Resolver: \(s.resolver.diagnosticName), fallback: \(s.fallback.rawValue)",
            "Lists: \(activeLists.joined(separator: ", "))\(isEverywhereActive ? " (wDNS Everywhere)" : "")",
            "Custom lists: \(s.customLists.count), blocked: \(s.blocked.count), allowed: \(s.allowed.count), apps: \(s.apps.count)",
            "Hostname blocking: \(s.hostnameBlocking), local-only: \(s.localOnly), URL paths: \(s.urlPathFiltering), URL filter only: \(s.urlFilterOnly), log every lookup: \(s.logLookups), update every \(s.updateIntervalHours) h",
        ]
        if usesURLFilter {
            let pf = Prefilter.load()
            let deliveredTag = Prefilter.delivered
            let enabledStr = urlFilterManagerEnabled.map(String.init) ?? "unknown"
            lines.append("URL filter: mode=\(isURLFilterOnly ? "only" : "paths"), status=\(urlPathError ?? state.title), neStatus=\(urlFilterManagerState), neEnabled=\(enabledStr), items=\(urlFilterCount), bits=\(pf?.bitCount ?? 0), db=\(pf?.databaseVersion ?? "none"), delivered=\(pf.map { deliveredTag == $0.tag } ?? false)")
            lines.append("URL filter tags: current=\(pf?.tag ?? "none"), delivered=\(deliveredTag ?? "none")")
        }
        if let st = status {
            lines += [
                "Snapshot: \(st.generation), \(st.blockedDomains) domains, filter available: \(st.filterAvailable)",
                "Resolver degraded: \(st.resolverDegraded), route: \(st.route.rawValue), failures: \(st.consecutiveFailures)",
                "Last error: \(st.lastError ?? "none")",
            ]
            for id in s.selectedLists {
                if let l = st.lists[id] {
                    lines.append("  \(id): \(l.domains) domains, \(l.rejected) rejected, updated \(l.updated.formatted(.iso8601))")
                }
            }
        } else if !isURLFilterOnly {
            lines.append("DNS helper: no status, settings delivered: \(provider.isDelivered), service: \(GroupIdentifier.machService)")
        }
        return lines.joined(separator: "\n")
    }

    func uninstall() async {
        do {
            update { $0.enabled = false; $0.urlPathFiltering = false; $0.urlFilterOnly = false }
            if #available(macOS 26.0, *) { try await MacURLFilter.remove() }
            try await controller.uninstall()
            confirm(String(localized: "The network extension is removed."))
        } catch {
            message = error.localizedDescription
        }
    }

    // MARK: Development

    #if DEBUG
    /// Launch arguments for testing without the screen (Debug builds only):
    ///   -wdns-merge '<json>'      change only these settings keys
    ///   -wdns-render              draw the menu bar window and Home's Blocked
    ///                             section, light and dark, to PNGs in /tmp/wdns-dev
    ///   -wdns-screen settings     skip setup and open this tab
    ///   -wdns-pause 70            pause for this many seconds
    ///   -wdns-check a.com,b.com   explain these domains
    ///   -wdns-report              log diagnostics, the last 10 minutes of
    ///                             activity and the checks (subsystem
    ///                             skula.wDNS, category dev) after 8 seconds
    func runDevelopmentHooks() async {
        let args = ProcessInfo.processInfo.arguments
        func value(_ flag: String) -> String? {
            args.firstIndex(of: flag).flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil }
        }
        let dev = Logger(subsystem: Bundles.app, category: "dev")
        // Changes only the keys given; the rest of the user's settings stay.
        if let json = value("-wdns-merge"),
           let overlay = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
           let current = try? JSONSerialization.jsonObject(with: JSONEncoder().encode(settings)) as? [String: Any],
           let merged = try? JSONSerialization.data(withJSONObject: current.merging(overlay) { $1 }),
           let next = try? JSONDecoder().decode(Settings.self, from: merged) {
            updateAndApply { $0 = next }
            dev.info("dev: merged \(overlay.keys.sorted().joined(separator: ","), privacy: .public)")
        }
        if let tab = value("-wdns-screen").flatMap(Screen.init) {
            Setup.shared.dismiss(isOff: true)
            screen = tab
        }
        if let seconds = value("-wdns-pause").flatMap(UInt64.init) {
            pause(seconds: seconds)
            dev.info("dev: paused until \(self.settings.pausedUntil, privacy: .public)")
        }
        if args.contains("-wdns-render") {
            try? await Task.sleep(for: .seconds(3))
            await refresh()
            for path in render() { dev.info("dev: rendered \(path, privacy: .public)") }
        }
        guard args.contains("-wdns-report") else { return }
        try? await Task.sleep(for: .seconds(8))
        await refresh()
        for line in diagnostics().split(separator: "\n") {
            dev.info("dev: diag \(line, privacy: .public)")
        }
        for name in (value("-wdns-check") ?? "").split(separator: ",") {
            let result = await check(domain: String(name))
            dev.info("dev: check \(name, privacy: .public): \(result, privacy: .public)")
        }
        let since = Date().addingTimeInterval(-600)
        for event in await provider.lookups(since: since) {
            dev.info("dev: lookup \(event.time, privacy: .public) \(event.app, privacy: .public) \(event.name, privacy: .public) \(event.verdict, privacy: .public) \(event.reason ?? "-", privacy: .public)")
        }
        dev.info("dev: lastApp \(self.lastApp ?? "-", privacy: .public), paused \(self.isPaused, privacy: .public), pausedUntil \(self.settings.pausedUntil, privacy: .public)")
        let conns = await connections()
        for (app, rows) in Dictionary(grouping: conns, by: \.app).sorted(by: { $0.value.count > $1.value.count }).prefix(5) {
            let trackers = Set(rows.compactMap { Companies.of($0.host).flatMap { $0.tracks ? $0.name : nil } }).sorted()
            dev.info("dev: app \(app, privacy: .public) domains \(rows.count, privacy: .public) trackers \(trackers.joined(separator: ","), privacy: .public)")
        }
        await checkProtection()
        dev.info("dev: protection \(String(describing: self.protection), privacy: .public), modes on: \(self.settings.activeModes().map(\.name).joined(separator: ","), privacy: .public)")
        dev.info("dev: report done")
    }
    #endif
}
