//
//  IPC.swift
//  wDNS
//
//  The XPC interface the system extension serves to the app.
//

import Foundation
import Network

@objc protocol ProviderXPC {
    /// Stores the app's settings JSON and applies it, rebuilding the snapshot
    /// when needed; replies when done. The extension runs as root, so its app
    /// group container is not the app's: settings are sent, not shared.
    func apply(settings: Data, withReply reply: @escaping (_ ok: Bool, _ message: String) -> Void)
    /// Downloads every selected list now and rebuilds.
    func updateLists(withReply reply: @escaping (_ ok: Bool, _ message: String) -> Void)
    /// JSON `ProviderStatus`.
    func status(withReply reply: @escaping (Data) -> Void)
    /// JSON `[LookupEvent]` since a Unix time: every block, and allowed
    /// lookups too when Settings.logLookups is on.
    func lookups(since: Double, withReply reply: @escaping (Data) -> Void)
    /// Empties the lookup log, the blocked count and the connection log.
    func clearLog(withReply reply: @escaping () -> Void)
    /// JSON `[AppDomain]`: which domains each app looked up this week.
    func connections(withReply reply: @escaping (Data) -> Void)
    /// JSON `DomainCheck` for a name, as an app with no rules of its own
    /// would get it. Not logged.
    func check(name: String, withReply reply: @escaping (Data) -> Void)
}

/// "Check a domain": the verdict, and which selected lists block or allow it.
struct DomainCheck: Codable, Sendable, Equatable {
    var name: String
    var verdict: UInt32
    var lists: [Explanation]
}

struct ProviderStatus: Codable, Sendable, Equatable {
    var generation: UInt64 = 0
    var blockedDomains: UInt64 = 0
    /// Lookups blocked, over time (kept across restarts).
    var blocked = BlockCounts()
    var lists: [String: ListInfo] = [:]
    /// What the extension is doing, such as downloading a list.
    var activity: String?
    /// The list being downloaded.
    var downloading: String?
    /// User rules DNS can't match.
    var invalidRules: [String] = []
    var filterAvailable = false
    var resolverDegraded = false
    var consecutiveFailures: UInt32 = 0
    var route: Route = .doh
    var lastError: String?
    /// A Wi-Fi sign-in page (hotel, plane) is in the way of encrypted DNS;
    /// the network's DNS is used until it's gone.
    var captivePortal = false

    enum Route: String, Codable, Sendable { case doh, plaintext }
}

/// One lookup, or one connection the content filter dropped.
struct LookupEvent: Codable, Sendable, Hashable, Identifiable {
    var time: Double
    var name: String
    /// The requesting app's signing identifier, or "" when the system gave none.
    var app: String
    var verdict: UInt32
    /// Why, when it isn't a list or rule: "cname:<target>", "rebinding",
    /// "bypass:firefox|relay|doh" or "mode:<name>".
    var reason: String?
    var id: String { "\(time)-\(name)-\(app)" }
    var blocks: Bool { (Verdict(rawValue: verdict) ?? .passDefault).blocks }

    /// Why it was blocked in plain words, when it wasn't simply a list.
    var reasonText: String? {
        guard let reason else { return nil }
        let (kind, detail) = reason.split(separator: ":", maxSplits: 1).map(String.init).splitPair
        switch kind {
        case "cname": return String(localized: "Hidden tracker: secretly points to \(detail)")
        case "rebinding": return String(localized: "A public site pointing at your own network")
        case "bypass":
            switch detail {
            case "firefox": return String(localized: "Kept Firefox on wDNS instead of its own DNS")
            case "relay": return String(localized: "Kept Safari's Private Relay from going around wDNS")
            default: return String(localized: "Kept this app on wDNS instead of its own encrypted DNS")
            }
        case "mode": return String(localized: "\(detail) mode is on")
        default: return nil
        }
    }

    /// A mode's block can't be allowed, only the mode turned off.
    var modeName: String? {
        guard let reason, reason.hasPrefix("mode:") else { return nil }
        return String(reason.dropFirst(5))
    }
}

private extension Array where Element == String {
    var splitPair: (String, String) { (first ?? "", count > 1 ? self[1] : "") }
}

/// The name only wDNS answers, with `address`, while it filters: the app
/// resolves it to check lookups really reach wDNS ("Am I protected?").
enum SelfTest {
    static let name = "check.wdns.app"
    static let address = IPv4Address("192.0.2.53")!
}

/// Only the wDNS app and its widgets may talk to the extension. The
/// widgets send settings a widget or control changed (SettingsSync).
enum CodeRequirement {
    // Apple re-signs App Store (6.1.9) and TestFlight (6.1.25.1) builds with its
    // own certificates, which only say that Apple signed them. Our team is then
    // in the signed entitlements.
    private static let team = GroupIdentifier.teamID
    private static let signer = #"anchor apple generic and (certificate leaf[subject.OU] = "\#(team)" or \#(resigned))"#
    static let resigned = #"((certificate leaf[field.1.2.840.113635.100.6.1.9] exists or certificate leaf[field.1.2.840.113635.100.6.1.25.1] exists) and entitlement["com.apple.developer.team-identifier"] = "\#(team)")"#
    static let client = #"\#(signer) and (identifier "\#(Bundles.app)" or identifier "\#(Bundles.widgets)")"#
    static let provider = #"\#(signer) and identifier "\#(Bundles.network)""#
}
