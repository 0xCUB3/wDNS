//
//  IOSModel+Lists.swift
//  wDNS (iOS)
//
//  List choices, site rules, settings import and checks against the active filter.
//

import Foundation
import NetworkExtension
import os

extension IOSModel {
    var activeListCount: Int {
        settings.listCount(in: activeLists, count: ruleCount)
    }

    func ruleCount(_ id: String) -> Int? {
        blocksPaths ? publishedCounts[id] : localRecord?.counts?[id]
    }

    var prefilterCapacity: PrefilterCapacity.Snapshot? {
        guard !isLocalOnly else { return nil }
        let allowlistIDs = Set(Catalog.lists.filter(\.isAllowlist).map(\.id))
        let matches = prefilter?.matches(settings, publishedCounts: publishedCounts, planAllowed: Plan.shared.isAllowed) ?? false
        return PrefilterCapacity.snapshot(
            selectedLists: activeLists,
            allowlistIDs: allowlistIDs,
            blockedCount: settings.blocked.count,
            ruleCount: ruleCount,
            prefilter: prefilter,
            builtMatchesSelection: matches,
            builtRuleCount: lastBuild?.domains ?? 0,
            overLimitFailure: overLimitFailure
        )
    }

    /// Whether a blocked domain/list is waiting for tomorrow's shared database.
    func isWaiting(_ item: String) -> Bool {
        !settings.localOnly && prefilter?.waiting.contains(item) == true
    }

    // MARK: Lists and rules

    var everywhereStage: Settings.EverywhereStage {
        settings.everywhereStage(planAllowed: Plan.shared.isAllowed)
    }

    var isEverywhereActive: Bool {
        everywhereStage == .active
    }

    var activeLists: [String] {
        isLocalOnly ? LocalDNS.dnsListIDs(from: settings) : settings.effectiveLists(planAllowed: Plan.shared.isAllowed)
    }

    func setEverywhere(_ on: Bool) {
        if !on {
            update { $0.setEverywhere(false) }
            if !isLocalOnly, !isPaused, phase == .changesPending {
                Task { await apply() }
            }
            return
        }
        Task {
            let active = await LiveTest.resolvesToSelfTest()
            guard active else {
                messageOpensSettings = false
                message = String(localized: "wDNS Everywhere isn’t active on this device yet. Set it up at wdns.app/everywhere first.")
                return
            }
            update { $0.setEverywhere(true) }
            if !isLocalOnly, !isPaused, phase == .changesPending {
                await apply()
            }
        }
    }

    func isSelected(_ id: String) -> Bool { settings.selectedLists.contains(id) }

    func setSelected(_ id: String, _ on: Bool) { update { $0.setListSelected(id, on: on) } }

    func selectTier(_ id: String?, in group: Catalog.TierGroup) { update { $0.selectTier(id, in: group) } }

    @discardableResult
    func allow(_ text: String) -> Bool { add(text, to: \.allowed) }

    /// Your own blocked domains. The server has to have a domain before the
    /// filter can block it, so it's sent there and blocks after the next
    /// nightly database (FilterBuild.submit).
    @discardableResult
    func block(_ text: String) -> Bool { add(text, to: \.blocked) }

    /// Adds to one list and takes the same entries off the other, so the
    /// latest choice wins (an allow would otherwise silently beat a block).
    private func add(_ text: String, to keyPath: WritableKeyPath<Settings, [String]>) -> Bool {
        let local = settings.localOnly
        let entries: [String], allowed: [String], skipped: Int
        if DomainText.isSeveral(text) {
            (entries, allowed, skipped) = DomainText.parse(text, paths: !local)
        } else if let entry = local ? DomainText.sanitize(text) : DomainText.sanitizeURLKey(text) {
            (entries, allowed, skipped) = ([entry], [], 0)
        } else {
            message = local ? String(localized: "\(text) isn't a valid domain name.")
                : String(localized: "\(text) isn't a valid domain or host/path (must include a dot and up to 4 path segments).")
            return false
        }
        update {
            $0.addRules(entries, to: keyPath)
            $0.addRules(allowed, to: \.allowed)
        }
        let added = entries.count + allowed.count
        if skipped > 0 {
            messageOpensSettings = false
            message = String((local
                ? AttributedString(localized: "Added ^[\(added) domain](inflect: true). Left out ^[\(skipped) invalid entry](inflect: true).")
                : AttributedString(localized: "Added ^[\(added) rule](inflect: true). Left out ^[\(skipped) invalid entry](inflect: true).")).characters)
        }
        return added > 0
    }

    func removeBlocked(_ domains: [String]) { update { $0.removeRules(domains, from: \.blocked) } }

    /// A list by address, on: its domains reach the database at the next
    /// nightly build, the same way your own domains do.
    @discardableResult
    func addList(_ text: String) -> Bool {
        guard let url = CustomList.url(from: text) else {
            message = String(localized: "Enter an https:// address.")
            return false
        }
        update { $0.selectList(CustomList(url: url)) }
        if !settings.localOnly {
            let blocked = settings.blocked
            let urls = settings.customLists.filter { settings.selectedLists.contains($0.id) }.map(\.url)
            Task { await FilterBuild.submit(domains: blocked, lists: urls) }
        }
        return true
    }

    func removeLists(_ ids: [String]) { update { $0.removeLists(ids) } }

    #if DEBUG
    /// For development runs: replaces the chosen lists.
    func setLists(_ ids: [String]) {
        update { $0.selectedLists = ids }
    }

    /// For development runs: replaces the allowlist.
    func setAllowed(_ domains: [String]) {
        update { $0.allowed = domains.compactMap(Core.normalize(urlKey:)) }
    }
    #endif

    func removeAllowed(_ domains: [String]) { update { $0.removeRules(domains, from: \.allowed) } }

    /// Restores a backup (Settings.restoring) and applies it if wDNS is on.
    /// Off or paused, it waits for Turn On or Resume.
    func importSettings(_ data: Data) async {
        guard let backup = try? JSONDecoder().decode(Settings.self, from: data) else {
            message = String(localized: "That file isn't a wDNS settings file.")
            return
        }
        update { $0 = $0.restoring(backup) }
        modes.apply(settings)
        // The warning said it applies, so there's nothing left to tap.
        if state == .changesPending { await applyChanges() }
        // Same lists, but "Block If wDNS Is Down" or the DNS provider may differ.
        else if phase == .on {
            if settings.localOnly { await apply() } else { await setFailClosed(settings.failClosed) }
        }
    }

    // MARK: Checking

    /// What the system decides for a URL right now.
    func verdict(for text: String) async -> SiteVerdict {
        if settings.localOnly {
            let settings = self.settings
            let raw = await Task.detached(priority: .userInitiated) {
                LocalDNS.verdict(for: text, settings: settings)
            }.value
            if raw.kind == .blocked {
                if phase == .paused { return SiteVerdict(kind: .blocked, text: String(localized: "Would be blocked after you resume")) }
                if phase == .off { return SiteVerdict(kind: .blocked, text: String(localized: "Would be blocked when on")) }
            }
            return raw
        }
        var text = DomainText.unwrapped(text, paths: true)
        if !text.contains("://") { text = "https://" + text }
        guard let url = URL(string: text) else { return SiteVerdict(kind: .unknown, text: String(localized: "Not a URL")) }
        switch await NEURLFilter.verdict(for: url) {
        case .allow: return SiteVerdict(kind: .allowed, text: String(localized: "Allowed"))
        case .deny: return SiteVerdict(kind: .blocked, text: String(localized: "Blocked"))
        default: return SiteVerdict(kind: .unknown, text: String(localized: "Unknown"))
        }
    }

    // MARK: Self-test

    #if DEBUG
    /// For development runs launched with `-wdns-selftest host,host,...`:
    /// applies the filter (or with `build: false` only checks), then records
    /// the system's verdict for each host in Documents/selftest.json, which
    /// `devicectl device copy from` can fetch.
    func selfTest(_ hosts: [String], build: Bool = true) async {
        var deliveredAfter: Double = -1
        if build {
            let started = Date()
            await apply(allowInstall: true)
            // How long until the system fetches the new filter (up to 90 s).
            for _ in 0..<90 where Prefilter.delivered != prefilter?.tag {
                try? await Task.sleep(for: .seconds(1))
            }
            if Prefilter.delivered == prefilter?.tag { deliveredAfter = Date().timeIntervalSince(started) }
        }
        await refresh()
        var verdicts: [String: String] = [:]
        for host in hosts {
            verdicts[host] = await verdict(for: host).text
        }
        let report: [String: Any] = [
            "status": status.rawValue,
            "enabled": enabled,
            "phase": "\(phase)",
            "prefilter": prefilter?.tag ?? "",
            "delivered": Prefilter.delivered ?? "",
            "deliveredAfter": deliveredAfter,
            "build": summary.map { ["items": $0.item_count, "bits": $0.bit_count, "seed": $0.seed, "tries": $0.tries, "excluded": $0.excluded_checked] } ?? [:],
            "lastBuild": lastBuild.map { ["date": $0.date.formatted(.iso8601), "background": $0.background, "domains": $0.domains, "error": $0.error ?? ""] } ?? [:],
            "verdicts": verdicts,
            "message": message ?? "",
            "allowed": settings.allowed,
            "blocked": prefilter?.blocked ?? [],
            "filterLists": prefilter?.lists ?? [],
            "waiting": prefilter?.waiting ?? [],
            "conflicts": summary?.conflicts ?? [],
            "provider": ProviderLog.tail(),
            "availableMemoryMB": os_proc_available_memory() / 1_000_000,
        ]
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        if let data = try? JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys]) {
            try? data.write(to: documents.appendingPathComponent("selftest.json"), options: .atomic)
        }
        Self.log.info("self-test: \(verdicts, privacy: .public)")
    }
    #endif
}
