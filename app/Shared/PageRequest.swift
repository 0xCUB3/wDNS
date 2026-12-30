//
//  PageRequest.swift
//  wDNS
//
//  What a page asked for (HelpViews), and which of it most likely broke it.
//

import Foundation

struct PageRequest: Equatable, Sendable {
    /// Best guess first: without its scripts and answers a page breaks;
    /// without an image it only looks odd.
    enum Kind: Int, Comparable, Sendable {
        case page, fetch, script, style, frame, other, media

        init(tag: String) {
            self = switch tag {
            case "fetch": .fetch
            case "script": .script
            case "style": .style
            case "iframe", "embed": .frame
            case "img", "video", "audio", "source": .media
            default: .other
            }
        }

        static func < (a: Kind, b: Kind) -> Bool { a.rawValue < b.rawValue }
    }

    struct Match: Identifiable, Equatable, Sendable {
        var site: String
        var kind: Kind
        var reason: String
        var id: String { site }
    }

    var url: String
    var kind: Kind

    /// Each address once, as the lists have them, with its most telling use.
    static func sites(in requests: [PageRequest], paths: Bool) -> [(site: String, kind: Kind)] {
        var kinds: [String: Kind] = [:]
        for request in requests {
            guard let site = paths ? DomainText.sanitizeURLKey(request.url) : DomainText.sanitize(request.url) else { continue }
            kinds[site] = min(kinds[site] ?? request.kind, request.kind)
        }
        return kinds.sorted { $0.key < $1.key }.map { (site: $0.key, kind: $0.value) }
    }

    /// The page's own addresses first, then by what they were for. An address
    /// under a blocked site is the same block, so each host shows once.
    static func ranked(_ matches: [Match], page: String) -> [Match] {
        let home = DomainText.prefixChoices(for: page).last ?? page
        func isOwn(_ match: Match) -> Bool {
            let host = match.site.split(separator: "/").first.map(String.init) ?? match.site
            return host == home || host.hasSuffix("." + home)
        }
        var hosts = Set<String>()
        return matches
            .sorted { a, b in
                if isOwn(a) != isOwn(b) { return isOwn(a) }
                if a.kind != b.kind { return a.kind < b.kind }
                return a.site < b.site
            }
            .filter { hosts.insert(($0.site.split(separator: "/").first.map(String.init) ?? $0.site) + $0.reason).inserted }
    }
}
