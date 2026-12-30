//
//  SystemResolvers.swift
//  wDNS
//
//  Which lookups DoH replaces. DoH stands in for the default resolver only.
//  Split DNS stays with the resolver the system chose: a VPN's or
//  Tailscale's resolver, which mDNSResponder addresses directly, and the
//  router's local names under the network's search domains. Only those
//  resolvers know them.
//

import Foundation

struct SystemResolvers: Sendable, Equatable {
    /// The default resolver's addresses.
    var defaults: [String] = []
    /// Lowercase, no trailing dot.
    var searchDomains: [String] = []

    init(defaults: [String], searchDomains: [String]) {
        // Preserve link-local interface scopes (fe80::1%en0) for sending.
        self.defaults = defaults.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }.filter { !$0.isEmpty }
        self.searchDomains = searchDomains.map { $0.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) }
            .filter { !$0.isEmpty }
    }

    /// The resolver a lookup must go to, or nil for DoH. `destination` is
    /// where mDNSResponder (or the app) sent the query.
    func resolver(for name: String, destination: String?) -> String? {
        if let rawDest = destination?.trimmingCharacters(in: .whitespaces).lowercased(), !rawDest.isEmpty {
            let bare = Self.address(rawDest)
            if !defaults.contains(where: { Self.address($0) == bare }), Self.isPrivate(bare) {
                return rawDest
            }
        }
        let name = name.lowercased()
        if let first = defaults.first, searchDomains.contains(where: { name == $0 || name.hasSuffix("." + $0) }) {
            return first
        }
        return nil
    }

    /// Without the interface scope (`fe80::1%en0` is `fe80::1`).
    private static func address(_ s: String) -> String {
        String(s.split(separator: "%", maxSplits: 1).first ?? "").lowercased()
    }

    /// Private, shared (CGNAT, which Tailscale uses), link-local or loopback.
    static func isPrivate(_ address: String) -> Bool {
        let v4 = address.split(separator: ".").compactMap { UInt8($0) }
        if v4.count == 4 {
            switch (v4[0], v4[1]) {
            case (10, _), (127, _): return true
            case (172, 16...31), (192, 168), (169, 254), (100, 64...127): return true
            default: return false
            }
        }
        guard address.contains(":") else { return false }
        let head = address.split(separator: ":", omittingEmptySubsequences: false).first.map(String.init) ?? ""
        if address == "::1" { return true }
        guard let word = UInt16(head.isEmpty ? "0" : head, radix: 16) else { return false }
        return word & 0xfe00 == 0xfc00 || word & 0xffc0 == 0xfe80
    }
}
