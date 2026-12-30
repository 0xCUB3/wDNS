//
//  LiveTest.swift
//  wDNS
//
//  "See it work": asks the system about a known ad server and an ordinary
//  site. iOS never reports what it blocks, so this is the only proof there is.
//

import Foundation
import Observation

enum LiveTest {
    enum Verdict: Equatable, Sendable {
        case blocked, allowed, unknown
        /// Nothing blocked it, but there's no such site.
        case notFound
    }

    struct Result: Equatable, Sendable {
        /// Where the site is blocked ("On your Multi Pro list"); nil when nowhere.
        var list: String?
        var verdict: Verdict

        /// Filtering works only if the system refused a site you block.
        /// A site on no list proves nothing either way.
        var provesBlocking: Bool { list != nil && verdict == .blocked }
    }

    /// Ad servers people may recognize; the first one your lists block is used.
    static let adServers = ["googlesyndication.com", "doubleclick.net", "app-measurement.com", "adnxs.com", "taboola.com"]
    static let ordinarySites = ["wikipedia.org", "apple.com", "example.com"]

    static let inYourRules = String(localized: "In your rules")
    static func onList(_ name: String?) -> String {
        name.map { String(localized: "On your \($0) list") } ?? String(localized: "On one of your lists")
    }

    /// Real lookup: wDNS answers blocked names with an unspecified address.
    static func resolve(_ host: String) async -> Verdict {
        await Task.detached(priority: .userInitiated) {
            switch RelayCheck.resolve(host) {
            case .sinkholed: .blocked
            case .resolved: .allowed
            case .failed: .unknown
            }
        }.value
    }

    /// True when system DNS answers `check.wdns.app` with wDNS's self-test IP (`192.0.2.53`).
    static func resolvesToSelfTest() async -> Bool {
        await Task.detached(priority: .userInitiated) {
            var hints = addrinfo(ai_flags: 0, ai_family: AF_INET, ai_socktype: SOCK_DGRAM, ai_protocol: 0,
                                 ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
            var result: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo("check.wdns.app", nil, &hints, &result) == 0, let head = result else { return false }
            defer { freeaddrinfo(head) }
            let target = Data([192, 0, 2, 53])
            var node: UnsafeMutablePointer<addrinfo>? = head
            while let current = node {
                if current.pointee.ai_family == AF_INET, let sa = current.pointee.ai_addr {
                    let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                    let bytes = withUnsafeBytes(of: sin) { Data($0) }
                    if bytes == target { return true }
                }
                node = current.pointee.ai_next
            }
            return false
        }.value
    }

    /// The system allows whatever no list blocks, even an address that was made
    /// up. So a site no list blocks also has to exist before it counts as allowed.
    static func confirm(_ verdict: Verdict, site: String, listed: Bool) async -> Verdict {
        guard !listed, verdict != .blocked else { return verdict }
        let host = site.split(separator: "/").first.map(String.init) ?? site
        return await Task.detached(priority: .userInitiated) {
            let found = RelayCheck.resolve(host)
            return confirm(verdict, listed: listed, site: found, control: found == .failed ? RelayCheck.resolve("apple.com") : found)
        }.value
    }

    /// Offline nothing resolves, which says nothing about the site.
    static func confirm(_ verdict: Verdict, listed: Bool, site: RelayCheck.Lookup, control: RelayCheck.Lookup) -> Verdict {
        !listed && verdict != .blocked && site == .failed && control == .resolved ? .notFound : verdict
    }
}

/// Whether setup was finished or skipped. It never touches lists or rules, so
/// it can run again at any time while wDNS is off.
@MainActor
@Observable
final class Setup {
    static let shared = Setup()

    /// Setup isn't showing: it was finished or skipped.
    private(set) var dismissed: Bool { didSet { savedDismissed.save(dismissed) } }
    /// It was left with wDNS off. Cleared once wDNS turns on, by any route.
    private(set) var skipped: Bool { didSet { savedSkipped.save(skipped) } }

    @ObservationIgnored private let savedDismissed = Saved<Bool>("onboarded")
    @ObservationIgnored private let savedSkipped = Saved<Bool>("setupSkipped")

    init() {
        // There but not readable yet (iOS can start wDNS before the first unlock): setup was seen.
        dismissed = savedDismissed.load() ?? savedDismissed.exists
        skipped = savedSkipped.load() ?? false
    }

    /// Turn On opens setup for someone who skipped it, unless they've since
    /// picked a filtering method in Settings.
    nonisolated static func opensOnTurnOn(skipped: Bool, choseMethod: Bool) -> Bool { skipped && !choseMethod }

    func open() { dismissed = false }

    func dismiss(isOff: Bool) {
        skipped = isOff
        dismissed = true
    }

    func turnedOn() { if skipped { skipped = false } }

    /// Clears the skipped-setup flag when the user explicitly picks a filtering level in Settings.
    func choseMethod() { if skipped { skipped = false } }

    /// For the Turn On button. True if setup opened instead.
    func openIfSkipped(choseMethod: Bool) -> Bool {
        guard Self.opensOnTurnOn(skipped: skipped, choseMethod: choseMethod) else { return false }
        open()
        return true
    }
}

/// When setup may bring up the system's permission prompt: only once the
/// filter is built and nothing is known to stop it, so a yes always works.
struct SetupGate: Equatable {
    var filterReady = false
    var checkedConflicts = false
    var conflict = false
    var busy = false

    var canAsk: Bool { filterReady && checkedConflicts && !conflict && !busy }
}
