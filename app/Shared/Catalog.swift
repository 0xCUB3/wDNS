//
//  Catalog.swift
//  wDNS
//
//  catalog/dns-lists.json and catalog/compat-exceptions.json, bundled in
//  both the app and the extension.
//

import Foundation

struct CatalogList: Decodable, Identifiable, Hashable, Sendable {
    var id: String
    var name: String
    var flavor: String
    var url: URL
    var mirrors: [URL]? = nil
    var maintainer: String
    var license: String
    var homepage: URL
    var cadence: String
    /// Primary URL followed by any fallback mirrors in priority order.
    var downloadURLs: [URL] { [url] + (mirrors ?? []) }
    var cadenceLabel: String {
        switch cadence.lowercased() {
        case "daily": String(localized: "Daily")
        case "weekly": String(localized: "Weekly")
        case "hourly": String(localized: "Hourly")
        default: cadence.prefix(1).uppercased() + cadence.dropFirst()
        }
    }
    var localizedFlavor: String {
        switch flavor {
        case "Light": String(localized: "Light")
        case "Normal": String(localized: "Normal")
        case "Ultimate": String(localized: "Ultimate")
        case "Mini": String(localized: "Mini")
        case "Medium": String(localized: "Medium")
        case "Full": String(localized: "Full")
        case "Small": String(localized: "Small")
        case "Big": String(localized: "Big")
        default: flavor
        }
    }
    var recommended: Bool
    var allowlist: Bool? = nil
    var isAllowlist: Bool { allowlist ?? false }

    /// Plain-English title shown in Filters and All Lists.
    var displayName: String {
        switch id {
        case "hagezi-light": String(localized: "Ads & Trackers (Light)")
        case "hagezi-normal": String(localized: "Ads & Trackers (Normal)")
        case "hagezi-pro": String(localized: "Ads & Trackers (Pro)")
        case "hagezi-pro-plus": String(localized: "Ads & Trackers (Pro++)")
        case "hagezi-ultimate": String(localized: "Ads & Trackers (Ultimate)")
        case "url-paths": String(localized: "Ad & Tracker URLs")
        case "hagezi-tif": String(localized: "Malware & Phishing")
        case "hagezi-nsfw": String(localized: "Adult Content")
        case "hagezi-gambling-mini": String(localized: "Gambling (Mini)")
        case "hagezi-gambling-medium": String(localized: "Gambling (Medium)")
        case "hagezi-gambling": String(localized: "Gambling (Full)")
        case "hagezi-anti-piracy": String(localized: "Piracy")
        case "hagezi-whitelist-referral": String(localized: "Allow Shopping Links")
        case "hagezi-fake": String(localized: "Fake Shops & Scams")
        case "hagezi-popupads": String(localized: "Pop-Up Ads")
        case "hagezi-native-apple": String(localized: "Apple Trackers")
        case "hagezi-hoster": String(localized: "Malware Hosting")
        case "hagezi-dyndns": String(localized: "Dynamic DNS")
        case "hagezi-doh-bypass": String(localized: "VPNs, Proxies & Encrypted DNS")
        case "hagezi-urlshortener": String(localized: "Shortened Links")
        case "oisd-small": String(localized: "oisd (Small)")
        case "oisd-big": String(localized: "oisd (Big)")
        case "dandelionsprout-antimalware": String(localized: "Dandelion Sprout")
        case "hagezi-native-windows": String(localized: "Windows & Office Trackers")
        case "hagezi-native-amazon": String(localized: "Amazon Trackers")
        case "hagezi-native-samsung": String(localized: "Samsung Trackers")
        case "hagezi-native-lg": String(localized: "LG TV Trackers")
        case "hagezi-native-roku": String(localized: "Roku Trackers")
        case "hagezi-native-tiktok": String(localized: "Social Media Trackers")
        default: name
        }
    }

    /// One-line plain-English subtitle shown on list rows.
    var shortDescription: String {
        switch id {
        case "hagezi-light", "hagezi-normal", "hagezi-pro", "hagezi-pro-plus", "hagezi-ultimate":
            String(localized: "Blocks ads and tracking across sites and apps.")
        case "url-paths": String(localized: "Blocks ads and trackers without blocking the whole site.")
        case "hagezi-tif": String(localized: "Blocks dangerous sites and downloads.")
        case "hagezi-nsfw": String(localized: "Blocks sites with explicit content.")
        case "hagezi-gambling-mini", "hagezi-gambling-medium", "hagezi-gambling":
            String(localized: "Blocks casinos and betting sites.")
        case "hagezi-anti-piracy": String(localized: "Blocks unauthorized streams and downloads.")
        case "hagezi-whitelist-referral": String(localized: "Restores referral links but allows tracking.")
        case "hagezi-fake": String(localized: "Blocks fraudulent stores and scam sites.")
        case "hagezi-popupads": String(localized: "Blocks pop-up ads and unwanted redirects.")
        case "hagezi-native-apple": String(localized: "Blocks tracking from Apple devices and services.")
        case "hagezi-hoster": String(localized: "May also block legitimate sites on shared servers.")
        case "hagezi-dyndns": String(localized: "May prevent access to home servers.")
        case "hagezi-doh-bypass": String(localized: "Blocks services that can bypass filtering.")
        case "hagezi-urlshortener": String(localized: "Blocks shortened links, even to trusted sites.")
        case "oisd-small", "oisd-big": String(localized: "Blocks ads and other unwanted content.")
        case "dandelionsprout-antimalware": String(localized: "Blocks malware, scams and deceptive downloads.")
        case "hagezi-native-windows": String(localized: "Blocks tracking from Microsoft software.")
        case "hagezi-native-amazon": String(localized: "Blocks tracking from Amazon devices and services.")
        case "hagezi-native-samsung": String(localized: "Blocks tracking from Samsung devices.")
        case "hagezi-native-lg": String(localized: "Blocks tracking from LG smart TVs.")
        case "hagezi-native-roku": String(localized: "Blocks tracking from Roku devices.")
        case "hagezi-native-tiktok": String(localized: "Blocks tracking from one social media service.")
        default: flavor
        }
    }

    /// Replaces the normal subtitle when one of the two highest-risk tiers is active.
    var overrideWarning: String? {
        switch id {
        case "hagezi-pro-plus": String(localized: "Some sites and apps may stop working.")
        case "hagezi-ultimate": String(localized: "Expect to add exceptions for some sites and apps.")
        default: nil
        }
    }

    var details: String {
        if id.hasPrefix("hagezi-native-") {
            let vendor = name.replacingOccurrences(of: " Trackers", with: "")
            return String(localized: "Tracking by \(vendor) devices and software.")
        }
        return switch id {
        case "hagezi-light": String(localized: "The basics. Least likely to break sites.")
        case "hagezi-normal": String(localized: "More than Light, with little risk of broken sites.")
        case "hagezi-pro": String(localized: "Our pick. Blocks more than Normal and rarely breaks sites.")
        case "hagezi-pro-plus": String(localized: "Stricter than Pro. Some apps and sites may break.")
        case "hagezi-ultimate": String(localized: "The strictest. Expect to allow some sites yourself.")
        case "hagezi-tif": String(localized: "Phishing, malware, and infected servers.")
        case "hagezi-nsfw": String(localized: "Adult sites. Can’t hide single posts or images.")
        case "hagezi-gambling-mini": String(localized: "The big casinos and betting sites.")
        case "hagezi-gambling-medium": String(localized: "Most casinos and betting sites.")
        case "hagezi-gambling": String(localized: "All known casinos and betting sites.")
        case "hagezi-dyndns": String(localized: "Addresses attackers move around. Can block home servers.")
        case "hagezi-anti-piracy": String(localized: "Unauthorized streams and downloads.")
        case "hagezi-fake": String(localized: "Fake shops and scams.")
        case "hagezi-popupads": String(localized: "Pop-up ads and unwanted redirects.")
        case "hagezi-hoster": String(localized: "Hosts that often spread malware. Can block good sites too.")
        case "hagezi-doh-bypass": String(localized: "VPNs, proxies, and DNS that get around blocking. Can break apps that need them.")
        case "hagezi-urlshortener": String(localized: "Shortened links, even to sites you trust.")
        case "hagezi-whitelist-referral": String(localized: "Lets shopping and cashback links work. Allows referral tracking.")
        case "oisd-small": String(localized: "Mostly ads. The lighter oisd list.")
        case "oisd-big": String(localized: "Ads, trackers, phishing, and malware. You only need one oisd list.")
        case "dandelionsprout-antimalware": String(localized: "Malware and scams. Use it with an ads list.")
        case "url-paths": String(localized: "Ads inside sites, without blocking the whole site.")
        default: flavor
        }
    }
}

struct Exception: Decodable, Hashable, Identifiable, Sendable {
    var domain: String
    var reason: String
    var id: String { domain }

    var localizedReason: String {
        switch reason {
        case "Software Update catalog": String(localized: "Software Update catalog")
        case "Software Update downloads": String(localized: "Software Update downloads")
        case "Software Update metadata": String(localized: "Software Update metadata")
        case "Push notifications": String(localized: "Push notifications")
        case "Device activation": String(localized: "Device activation")
        case "Update signing": String(localized: "Update signing")
        case "Certificate revocation checks": String(localized: "Certificate revocation checks")
        case "Certificate revocation lists": String(localized: "Certificate revocation lists")
        case "Captive Wi-Fi detection": String(localized: "Captive Wi-Fi detection")
        default: reason
        }
    }
}

extension Settings {
    /// A saved custom URL may still be waiting for publication or have no usable rules.
    func listCount(in ids: [String], count: (String) -> Int?) -> Int {
        let custom = Set(customLists.map(\.id))
        return ids.filter { !custom.contains($0) || (count($0) ?? 0) > 0 }.count
    }

    /// Keep URL selections for a later switch back, but never feed them to DNS.
    func dnsListIDs(excluding paths: Set<String> = Set(Catalog.urlLists.map(\.id))) -> [String] {
        var seen = paths.union(Catalog.retiredListIDs)
        return selectedLists.filter { seen.insert($0).inserted }
    }

    mutating func setListSelected(_ id: String, on: Bool) {
        selectedLists = Catalog.toggling(id, on: on, selected: selectedLists)
    }

    mutating func selectTier(_ id: String?, in group: Catalog.TierGroup) {
        selectedLists = Catalog.selectTier(id, in: group, selected: selectedLists)
    }

    func effectiveLists(planAllowed: Bool, featureEnabled: Bool = Settings.isEverywhereAvailable) -> [String] {
        effectiveLists(planAllowed: planAllowed, catalogDNSIDs: Catalog.dnsListIDs, featureEnabled: featureEnabled)
            .filter { !Catalog.retiredListIDs.contains($0) }
    }
}

enum Catalog {
    static let lists: [CatalogList] = load("dns-lists", key: "lists")
    static let dnsListIDs: Set<String> = Set(lists.map(\.id))
    /// Lists wDNS used to offer. A saved choice, a backup or iCloud can still
    /// name one, and no row is left to turn it off, so builds skip it (and
    /// the Mac deletes its downloaded copy). stevenblack-unified includes
    /// sources whose licenses don't allow commercial use.
    static let retiredListIDs: Set<String> = ["stevenblack-unified"]
    static let urlLists: [CatalogList] = load("url-lists", key: "lists")
    static let iosLists: [CatalogList] = lists + urlLists
    static let exceptions: [Exception] = load("compat-exceptions", key: "exceptions")

    private struct Wrapper<T: Decodable>: Decodable {
        var lists: [T]?
        var exceptions: [T]?
    }

    private static func load<T: Decodable>(_ name: String, key: String) -> [T] {
        guard let url = Bundle.main.url(forResource: name, withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let wrapped = try? JSONDecoder().decode(Wrapper<T>.self, from: data)
        else { return [] }
        return (key == "lists" ? wrapped.lists : wrapped.exceptions) ?? []
    }
}

/// A downloaded list, as the extension reports it.
struct ListInfo: Codable, Equatable, Sendable {
    var url: URL
    var domains: UInt64
    var rejected: UInt64
    var updated: Date
}

extension Catalog {
    /// A license's full text, shipped in the app (catalog/licenses):
    /// filters built from a list count as distributing it.
    static func licenseText(_ license: String) -> String? {
        Bundle.main.url(forResource: license, withExtension: "txt").flatMap { try? String(contentsOf: $0, encoding: .utf8) }
    }

    /// All maintainers (including GPL-3.0 URL-path sources) for Credits & licenses.
    static let allMaintainers: [(name: String, lists: [CatalogList])] =
        Dictionary(grouping: iosLists, by: \.maintainer).map { ($0.key, $0.value) }.sorted { $0.name < $1.name }

    /// The URL of a catalog or custom list.
    static func url(for id: String, settings: Settings) -> URL? {
        iosLists.first { $0.id == id }?.url ?? settings.customLists.first { $0.id == id }?.url
    }

    /// Primary URL followed by fallback mirrors for a catalog list, or the single URL of a custom list.
    static func urls(for id: String, settings: Settings) -> [URL] {
        if let list = iosLists.first(where: { $0.id == id }) {
            return list.downloadURLs
        }
        if let custom = settings.customLists.first(where: { $0.id == id }) {
            return [custom.url]
        }
        return []
    }
}

extension Catalog {
    // Keep existing choices reachable until the user turns them off.
    static func visible(_ id: String, selected: [String]) -> Bool {
        !id.hasPrefix("hagezi-native-") || id == "hagezi-native-apple" || selected.contains(id)
    }

    struct TierGroup: Identifiable, Hashable, Sendable {
        let id: String
        let maintainer: String
        let name: String
        let shortDescription: String
        let memberIDs: [String]
    }

    enum ListSectionItem: Identifiable, Hashable, Sendable {
        case tier(TierGroup)
        case list(CatalogList)

        var id: String {
            switch self {
            case .tier(let g): "tier:\(g.id)"
            case .list(let l): "list:\(l.id)"
            }
        }
    }

    struct ListSection: Identifiable, Hashable, Sendable {
        let id: String
        let title: String
        let items: [ListSectionItem]
    }

    /// Overlapping list families where selecting one level replaces the others.
    static let tierGroups: [TierGroup] = [
        TierGroup(id: "hagezi-multi", maintainer: "HaGeZi", name: String(localized: "Ads & Trackers"),
                  shortDescription: String(localized: "Blocks ads and tracking across sites and apps."),
                  memberIDs: ["hagezi-light", "hagezi-normal", "hagezi-pro", "hagezi-pro-plus", "hagezi-ultimate"]),
        TierGroup(id: "hagezi-gambling", maintainer: "HaGeZi", name: String(localized: "Gambling"),
                  shortDescription: String(localized: "Blocks casinos and betting sites."),
                  memberIDs: ["hagezi-gambling-mini", "hagezi-gambling-medium", "hagezi-gambling"]),
        TierGroup(id: "oisd", maintainer: "sjhgvr", name: "oisd",
                  shortDescription: String(localized: "Blocks ads and other unwanted content."),
                  memberIDs: ["oisd-small", "oisd-big"]),
    ]

    static func tierGroups(forMaintainer maintainer: String) -> [TierGroup] {
        tierGroups.filter { $0.maintainer == maintainer }
    }

    static func tierGroup(forID id: String) -> TierGroup? {
        tierGroups.first { $0.id == id }
    }

    static func tierGroup(forListID id: String) -> TierGroup? {
        tierGroups.first { $0.memberIDs.contains(id) }
    }

    /// Lists shown on the main Filters tab: recommended defaults plus any active selections,
    /// without showing a second off Multi Pro row when another Multi tier is selected.
    static func featuredLists(includePaths: Bool, selected: [String],
                              includeDNS: Bool = true,
                              dnsLists: [CatalogList] = lists,
                              pathLists: [CatalogList] = urlLists) -> [CatalogList] {
        let hasOtherMulti = selected.contains { tiers.contains($0) && $0 != "hagezi-pro" }
        let dns = includeDNS ? dnsLists.filter { list in
            if selected.contains(list.id) { return true }
            if list.recommended { return !(list.id == "hagezi-pro" && hasOtherMulti) }
            return false
        } : []
        return includePaths ? dns + pathLists : dns
    }

    /// Purpose-grouped catalog sections shared by iOS and macOS All Lists.
    /// Specialist and alternative sections appear when Advanced Mode is on or a member is already selected.
    static func sections(includePaths: Bool, advancedMode: Bool, selected: [String],
                         includeDNS: Bool = true,
                         dnsIDs: Set<String> = dnsListIDs,
                         allLists: [CatalogList] = iosLists) -> [ListSection] {
        let pool = includeDNS ? allLists : allLists.filter { !dnsIDs.contains($0.id) }
        let byID = Dictionary(uniqueKeysWithValues: pool.map { ($0.id, $0) })
        let selectedSet = Set(selected)

        func listItem(_ id: String) -> ListSectionItem? { byID[id].map(ListSectionItem.list) }
        func tierItem(_ id: String) -> ListSectionItem? {
            guard let group = tierGroup(forID: id), group.memberIDs.contains(where: { byID[$0] != nil }) else { return nil }
            return .tier(group)
        }
        func isActive(_ item: ListSectionItem) -> Bool {
            switch item {
            case .list(let l): selectedSet.contains(l.id)
            case .tier(let g): g.memberIDs.contains { selectedSet.contains($0) }
            }
        }
        func section(_ id: String, _ title: String, items: [ListSectionItem?], advancedOnly: Bool = false) -> ListSection? {
            let resolved = items.compactMap { $0 }.filter { !advancedOnly || advancedMode || isActive($0) }
            return resolved.isEmpty ? nil : ListSection(id: id, title: title, items: resolved)
        }

        let legacyDeviceIDs = ["hagezi-native-windows", "hagezi-native-amazon", "hagezi-native-samsung",
                               "hagezi-native-lg", "hagezi-native-roku", "hagezi-native-tiktok"]
            .filter { selectedSet.contains($0) }

        return [
            section("ads-privacy", String(localized: "Ads & Privacy"), items: [
                tierItem("hagezi-multi"),
                includePaths ? listItem("url-paths") : nil,
            ]),
            section("security", String(localized: "Security"), items: [
                listItem("hagezi-tif"),
            ]),
            section("content", String(localized: "Content"), items: [
                listItem("hagezi-nsfw"),
                tierItem("hagezi-gambling"),
                listItem("hagezi-anti-piracy"),
            ]),
            section("compatibility", String(localized: "Compatibility"), items: [
                listItem("hagezi-whitelist-referral"),
            ]),
            section("extra-protection", String(localized: "Extra Protection"), items: [
                listItem("hagezi-fake"),
                listItem("hagezi-popupads"),
                listItem("hagezi-native-apple"),
                listItem("hagezi-hoster"),
            ], advancedOnly: true),
            section("network-restrictions", String(localized: "Network Restrictions"), items: [
                listItem("hagezi-dyndns"),
                listItem("hagezi-doh-bypass"),
                listItem("hagezi-urlshortener"),
            ], advancedOnly: true),
            section("alternative-lists", String(localized: "Alternative Lists"), items: [
                tierItem("oisd"),
                listItem("dandelionsprout-antimalware"),
            ], advancedOnly: true),
            legacyDeviceIDs.isEmpty ? nil : section("device-tracking", String(localized: "Device Tracking"), items: legacyDeviceIDs.map(listItem)),
        ].compactMap { $0 }
    }

    static func selectedTier(in group: TierGroup, selected: [String]) -> String? {
        group.memberIDs.last(where: selected.contains)
    }

    static func selectTier(_ id: String?, in group: TierGroup, selected: [String]) -> [String] {
        var next = selected.filter { !group.memberIDs.contains($0) }
        if let id, group.memberIDs.contains(id) { next.append(id) }
        return next
    }

    static func toggling(_ id: String, on: Bool, selected: [String]) -> [String] {
        if on, let group = tierGroup(forListID: id) {
            return selectTier(id, in: group, selected: selected)
        }
        var next = selected.filter { $0 != id }
        if on { next.append(id) }
        return next
    }

    private static let tiers = ["hagezi-light", "hagezi-normal", "hagezi-pro", "hagezi-pro-plus", "hagezi-ultimate"]

    /// Leave custom lists and choices from other modes alone. Only Multi tiers compete.
    static func recommendedSelection(_ selected: [String], from lists: [CatalogList]) -> [String] {
        let recommended = lists.filter(\.recommended).map(\.id)
        guard !recommended.isEmpty else { return selected }
        var seen = Set<String>()
        if recommended.contains(where: tiers.contains) {
            seen = Set(tiers).subtracting(recommended)
        }
        return (selected + recommended).filter { seen.insert($0).inserted }
    }

    /// Specific overlap notice shown when `id` is already covered by another selected list.
    /// Used inline only when `id` is enabled, and in the info sheet for context.
    static func overlapNote(_ id: String, selected: [String]) -> String? {
        let others = selected.filter { $0 != id }
        let tier = tiers.last(where: others.contains)
        let tierName: String? = switch tier {
        case "hagezi-light": String(localized: "Ads & Trackers (Light)")
        case "hagezi-normal": String(localized: "Ads & Trackers (Normal)")
        case "hagezi-pro": String(localized: "Ads & Trackers (Pro)")
        case "hagezi-pro-plus": String(localized: "Ads & Trackers (Pro++)")
        case "hagezi-ultimate": String(localized: "Ads & Trackers (Ultimate)")
        default: nil
        }
        switch id {
        case "hagezi-fake":
            if let tierName, tier != "hagezi-light" {
                return String(localized: "Already included in \(tierName).")
            }
            if others.contains("hagezi-tif") {
                return String(localized: "Already included in Malware & Phishing.")
            }
        case "hagezi-popupads":
            if let tierName, ["hagezi-pro", "hagezi-pro-plus", "hagezi-ultimate"].contains(tier ?? "") {
                return String(localized: "Already included in \(tierName).")
            }
        case "hagezi-native-apple":
            if tier == "hagezi-ultimate" {
                return String(localized: "Already included in Ads & Trackers (Ultimate).")
            }
        case "oisd-small", "oisd-big":
            if let tierName {
                return String(localized: "Overlaps with \(tierName).")
            }
        default: break
        }
        return nil
    }

    // https://github.com/hagezi/dns-blocklists/blob/main/CHEATSHEET.md#inclusionmatrix
    static func guidance(_ id: String, selected: [String]) -> String? {
        let others = selected.filter { $0 != id }
        let tier = tiers.last(where: others.contains)
        var notes: [String] = []
        if let overlap = overlapNote(id, selected: selected) {
            notes.append(overlap)
        } else if id == "hagezi-native-apple", tier != nil {
            notes.append(String(localized: "Some of these rules are already in Ads & Trackers."))
        }
        switch id {
        case "hagezi-tif":
            notes.append(String(localized: "Recommended with Ads & Trackers (Pro) for extra malware and phishing protection."))
        case "hagezi-pro-plus":
            notes.append(String(localized: "May break some sites and apps."))
        case "hagezi-ultimate":
            notes.append(String(localized: "High risk of broken sites and apps. Expect to add exceptions."))
        case "hagezi-dyndns", "hagezi-hoster":
            notes.append(String(localized: "Can block legitimate sites on shared hosts."))
        case "hagezi-doh-bypass":
            notes.append(String(localized: "Can disrupt encrypted DNS and VPN connections."))
        case "hagezi-urlshortener":
            notes.append(String(localized: "Shortened links may stop opening."))
        case "hagezi-whitelist-referral":
            notes.append(String(localized: "Allows referral tracking to keep shopping links working."))
        default: break
        }
        return notes.isEmpty ? nil : notes.joined(separator: " ")
    }
}

extension CustomList {
    func status(count: Int?, published: Bool, sizeLimited: Bool = true) -> String {
        if let count, count > 0 { return String(localized: "\(count.formatted()) rules") }
        // These upstream formats cannot be represented by domain rules.
        let path = url.path.lowercased()
        func fromHaGeZi(_ repo: String) -> Bool {
            (url.host == "cdn.jsdelivr.net" && path.hasPrefix("/gh/hagezi/\(repo)@")) ||
            (url.host == "raw.githubusercontent.com" && path.hasPrefix("/hagezi/\(repo)/"))
        }
        if sizeLimited, fromHaGeZi("nrd"), path.hasSuffix("/adblock/dga30.txt") {
            return String(localized: "DGA30 usually exceeds 20 MB. Try the smaller dga7.txt list.")
        }
        if fromHaGeZi("dns-blocklists") {
            switch url.lastPathComponent {
            case "spam-tlds-ublock.txt": return String(localized: "Browser-only rules. Use a domain list.")
            case "doh-ips.txt": return String(localized: "IP rules unsupported. Try DoH / VPN / Proxy Bypass for domains.")
            default: break
            }
        }
        if count == 0 { return String(localized: "No supported domain rules (path, modifier, or IP-only lists aren’t supported).") }
        return published ? String(localized: "Not ready yet. New lists start working after the nightly update. If this one still doesn’t, check its address and the 20 MB limit.")
            : String(localized: "No local copy. Update lists to retry.")
    }
}
