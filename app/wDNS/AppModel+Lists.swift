//
//  AppModel+Lists.swift
//  wDNS
//
//  List selection, site checks, rules and per-app blocking.
//

import AppKit
import Foundation
import NetworkExtension
import os

extension AppModel {
    var everywhereStage: Settings.EverywhereStage {
        if #available(macOS 26.0, *) {
            return settings.everywhereStage(planAllowed: Plan.shared.isAllowed)
        }
        return .hidden
    }

    var isEverywhereActive: Bool { everywhereStage == .active }

    var activeLists: [String] {
        if !usesURLFilter { return settings.dnsListIDs() }
        if #available(macOS 26.0, *) {
            return settings.effectiveLists(planAllowed: Plan.shared.isAllowed)
        }
        return settings.selectedLists
    }

    func setEverywhere(_ on: Bool) {
        if !on {
            update { $0.setEverywhere(false) }
            return
        }
        Task {
            let active = await LiveTest.resolvesToSelfTest()
            guard active else {
                message = String(localized: "wDNS Everywhere isn’t active on this device yet. Set it up at wdns.app/everywhere first.")
                return
            }
            update { $0.setEverywhere(true) }
        }
    }

    func ruleCount(_ id: String) -> Int? {
        if isURLFilterOnly || (usesURLFilter && Catalog.urlLists.contains { $0.id == id }) {
            return publishedCounts[id]
        }
        return listInfo[id].map { Int($0.domains) }
    }

    var prefilterCapacity: PrefilterCapacity.Snapshot? {
        guard isURLFilterOnly else { return nil }
        let allowlistIDs = Set(Catalog.lists.filter(\.isAllowlist).map(\.id))
        let blocked = Set(settings.blocked + settings.activeModes().flatMap(\.domains))
        let pendingCustomIDs = Set(settings.customLists.map(\.id).filter { (publishedCounts[$0] ?? 0) == 0 })
        let active: (String) -> Bool = { !pendingCustomIDs.contains($0) }
        let matches: Bool = {
            guard let prefilter, prefilter.tag.hasPrefix("mac-full-") else { return false }
            return Set(activeLists.filter(active)) == Set(prefilter.lists.filter(active))
                && blocked == Set(prefilter.blocked)
        }()
        return PrefilterCapacity.snapshot(
            selectedLists: activeLists,
            allowlistIDs: allowlistIDs,
            blockedCount: blocked.count,
            ruleCount: ruleCount,
            prefilter: prefilter,
            builtMatchesSelection: matches,
            builtRuleCount: urlFilterCount,
            overLimitFailure: overLimitFailure
        )
    }

    var listInfo: [String: ListInfo] { status?.lists ?? [:] }
    var downloading: String? { status?.downloading }

    /// The live test's view of this Mac (LiveTestView).
    var liveTest: LiveTestSource {
        LiveTestSource(
            asksServer: usesURLFilter,
            ready: {
                for _ in 0..<120 {
                    await self.checkProtection()
                    if self.protection == .protected { return true }
                    do { try await Task.sleep(for: .seconds(1)) } catch { return false }
                }
                return false
            },
            list: { await self.blockingList(for: $0) },
            verdict: { await self.liveVerdict($0) },
            knownBlocked: usesURLFilter ? Prefilter.load()?.probe : nil
        )
    }

    private func blockingList(for site: String) async -> String? {
        if usesURLFilter, #available(macOS 26.0, *),
           let urlList = await MacURLFilter.blocker(of: site, settings: settings, allowed: effectiveURLAllows) {
            return urlList
        }
        guard !isURLFilterOnly else { return nil }
        guard let result = await provider.check(site), let verdict = Verdict(rawValue: result.verdict), verdict.blocks else { return nil }
        if verdict == .blockUser { return LiveTest.inYourRules }
        let id = result.lists.first { $0.block != nil }?.id
        return LiveTest.onList(Catalog.lists.first { $0.id == id }?.displayName)
    }

    private func liveVerdict(_ site: String) async -> LiveTest.Verdict {
        if usesURLFilter, #available(macOS 26.0, *), isURLFilterOnly || site.contains("/") {
            guard let url = URL(string: "https://\(site)\(site.contains("/") ? "" : "/")") else { return .unknown }
            return switch await NEURLFilter.verdict(for: url) {
            case .deny: .blocked
            case .allow: .allowed
            default: .unknown
            }
        }
        return await LiveTest.resolve(site)
    }

    /// What wDNS does with a domain and why, in words.
    func check(domain text: String) async -> String {
        let text = DomainText.unwrapped(text, paths: isURLFilterOnly)
        if isURLFilterOnly, #available(macOS 26.0, *) {
            return MacURLFilter.checkLocal(domain: text, settings: settings, allowed: effectiveURLAllows)
        }
        guard Core.normalize(domain: text) != nil else { return String(localized: "\(text) isn't a domain.") }
        guard let result = await provider.check(text) else {
            return String(localized: "The network extension didn't answer.")
        }
        let verdict = Verdict(rawValue: result.verdict) ?? .passDefault
        let name = { (id: String) in Catalog.lists.first { $0.id == id }?.displayName ?? id }
        let blockers = result.lists.compactMap { e in e.block.map { String(localized: "\(name(e.id)) (\($0))") } }
        switch verdict {
        case .blockUser:
            return String(localized: "\(result.name) is blocked by your rules.")
        case .blockList:
            return blockers.isEmpty
                ? String(localized: "\(result.name) is blocked by one of your lists.")
                : String(localized: "\(result.name) is blocked by \(blockers.joined(separator: ", ")).")
        case .passUserAllow:
            return String(localized: "\(result.name) is allowed by your rules\(blockers.isEmpty ? "" : String(localized: ", though \(blockers.joined(separator: ", ")) would block it")).")
        case .passException:
            return String(localized: "\(result.name) is let through as an Apple compatibility exception.")
        case .passListAllow:
            return String(localized: "\(result.name) is allowed by an exception in one of your lists.")
        case .passPaused:
            if !blockers.isEmpty {
                return String(localized: "wDNS is paused. Otherwise \(blockers.joined(separator: ", ")) would block \(result.name).")
            }
            return hasInternetBlocks
                ? String(localized: "DNS filtering is paused. Apps set to Block internet stay blocked.")
                : String(localized: "wDNS is paused, so nothing is blocked.")
        case .passDisabled:
            return String(localized: "wDNS is off.")
        default:
            return String(localized: "\(result.name) isn't blocked by any of your lists.")
        }
    }

    // MARK: Lists

    func isSelected(_ id: String) -> Bool { settings.selectedLists.contains(id) }

    func setSelected(_ id: String, _ on: Bool) { updateAndApply { $0.setListSelected(id, on: on) } }

    func selectTier(_ id: String?, in group: Catalog.TierGroup) { updateAndApply { $0.selectTier(id, in: group) } }

    func addList(url text: String) {
        guard let url = CustomList.url(from: text) else {
            message = String(localized: "Enter an https:// address.")
            return
        }
        updateAndApply { $0.selectList(CustomList(url: url)) }
    }

    func removeList(_ id: String) { updateAndApply { $0.removeLists([id]) } }

    var canUpdateLists: Bool {
        settings.enabled && working == nil && !urlPathBusy && (!isURLFilterOnly || urlFilterActive)
    }

    func updateLists() async {
        if urlFilterActive { refreshURLPaths() }
        if isURLFilterOnly { return }
        let result = await tracking(String(localized: "Updating lists…")) { await $0.updateLists() }
        if !result.ok { message = result.message }
    }

    // MARK: Rules

    /// Adds a rule after normalizing it (accepts host/path allows when URL path filtering is on).
    @discardableResult
    func add(domain text: String, to keyPath: WritableKeyPath<Settings, [String]>) -> Bool {
        let acceptsPaths = (keyPath == \Settings.allowed && usesURLFilter) || isURLFilterOnly
        let text = DomainText.unwrapped(text, paths: acceptsPaths)
        let normalized: String? = (acceptsPaths && text.contains("/"))
            ? DomainText.sanitizeURLKey(text)
            : Core.normalize(domain: text)
        guard let domain = normalized else {
            message = String(localized: "\(text) isn't a valid domain.")
            return false
        }
        updateAndApply { $0.addRules([domain], to: keyPath) }
        return true
    }

    /// Adds every domain in pasted text or a hosts file (DomainText).
    /// Returns how many were added and skipped.
    @discardableResult
    func add(domainsIn text: String, to keyPath: WritableKeyPath<Settings, [String]>) -> (added: Int, skipped: Int) {
        let paths = isURLFilterOnly || (usesURLFilter && keyPath == \Settings.allowed)
        let (domains, allowed, skipped) = DomainText.parse(text, paths: paths)
        var added = 0
        updateAndApply {
            added = $0.addRules(domains, to: keyPath)
            added += $0.addRules(allowed, to: \.allowed)
        }
        return (added, skipped)
    }

    func remove(domain: String, from keyPath: WritableKeyPath<Settings, [String]>) {
        updateAndApply { $0.removeRules([domain], from: keyPath) }
    }

    func allow(_ domain: String, forApp app: String? = nil) {
        guard let app, !app.isEmpty else {
            if add(domain: domain, to: \.allowed) { recent.removeAll { $0.name == domain } }
            return
        }
        setAppDomain(domain, app: app, block: false)
        recent.removeAll { $0.name == domain && app == $0.app }
    }

    /// Blocks a domain everywhere, or only for one app.
    func block(_ domain: String, forApp app: String? = nil) {
        guard let app, !app.isEmpty else {
            add(domain: domain, to: \.blocked)
            return
        }
        setAppDomain(domain, app: app, block: true)
    }

    /// Puts a domain on one of an app's lists and off the other, adding the
    /// app if it has no rules yet.
    private func setAppDomain(_ domain: String, app: String, block: Bool) {
        updateAndApply { $0.setAppDomain(domain, app: app, name: Self.appName(app), block: block) }
    }

    /// Adds an app bundle or a command-line tool by the identifier it is
    /// signed with, which is what the system reports for its connections.
    func addApp(at url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let id = SigningIdentifier.of(url: url) else {
            message = String(localized: "\(url.lastPathComponent) isn't signed, so wDNS can't tell its connections apart.")
            return
        }
        let name = FileManager.default.displayName(atPath: url.path).replacingOccurrences(of: ".app", with: "")
        update { $0.addApp(id, name: name) }
    }

    /// Points a name at an address, as a hosts file line would.
    func addRewrite(name text: String, address: String) -> Bool {
        guard let name = Core.normalize(domain: text) else {
            message = String(localized: "\(text) isn't a domain.")
            return false
        }
        let rewrite = Rewrite(name: name, address: address.trimmingCharacters(in: .whitespaces))
        guard rewrite.isValid else {
            message = String(localized: "\(address) isn't an IPv4 or IPv6 address.")
            return false
        }
        updateAndApply { s in if !s.rewrites.contains(rewrite) { s.rewrites.append(rewrite) } }
        return true
    }

    func removeRewrite(_ rewrite: Rewrite) {
        updateAndApply { $0.rewrites.removeAll { $0 == rewrite } }
    }

    /// Apps seen in the last day's log that have no rules yet, by name.
    func recentApps() async -> [(id: String, name: String)] {
        let ruled = Set(settings.apps.map(\.app))
        // Only real apps, not the background helpers and tools that look things up.
        let ids = Set(await activity().map(\.app)).filter {
            !$0.isEmpty && !ruled.contains($0) && $0 != Bundles.network
                && NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) != nil
        }
        return ids.map { ($0, Self.appName($0)) }.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func addApp(identifier: String) { update { $0.addApp(identifier, name: Self.appName(identifier)) } }

    func removeApp(_ app: String) {
        updateAndApply { $0.apps.removeAll { $0.app == app } }
    }

    func setMode(_ mode: AppMode, for app: String) {
        updateAndApply { s in
            if let i = s.apps.firstIndex(where: { $0.app == app }) { s.apps[i].mode = mode }
        }
    }

    func setHostnameBlocking(_ on: Bool) {
        updateAndApply { $0.hostnameBlocking = on }
    }

    func addAppDomain(_ text: String, app: String, block: Bool) {
        guard let domain = Core.normalize(domain: text) else {
            message = String(localized: "\(text) isn't a domain.")
            return
        }
        setAppDomain(domain, app: app, block: block)
    }

    func removeAppDomain(_ domain: String, app: String) { updateAndApply { $0.setAppDomain(domain, app: app, block: nil) } }

    private static let appNameCache = OSAllocatedUnfairLock<[String: String]>(initialState: [:])

    static func appName(_ identifier: String) -> String {
        if let cached = appNameCache.withLock({ $0[identifier] }) { return cached }
        let resolved: String
        if identifier == "com.apple.mDNSResponder" {
            resolved = String(localized: "macOS (for apps)")
        } else if let url = appURL(identifier) {
            resolved = FileManager.default.displayName(atPath: url.path).replacingOccurrences(of: ".app", with: "")
        } else if identifier.hasPrefix("com.apple."), let last = identifier.split(separator: ".").last {
            resolved = String(localized: "macOS service (\(String(last)))")
        } else if let dash = identifier.firstIndex(of: "-"), identifier[identifier.index(after: dash)...].allSatisfy(\.isHexDigit) {
            resolved = String(identifier[..<dash])
        } else {
            resolved = identifier
        }
        appNameCache.withLock { $0[identifier] = resolved }
        return resolved
    }

    /// The installed app for an identifier, or for the app a helper belongs
    /// to (com.microsoft.teams2.agent is Microsoft Teams).
    static func appURL(_ identifier: String) -> URL? {
        var parts = identifier.split(separator: ".")
        while parts.count >= 2 {
            if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: parts.joined(separator: ".")) { return url }
            parts.removeLast()
            if parts.count < 3 { break }
        }
        return nil
    }
}
