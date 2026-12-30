//
//  ConnectionLog.swift
//  wDNS
//
//  Which domains each app looks up, for "who does this app talk to" and
//  new-tracker alerts: per app and domain, when it was first and last
//  seen, how often, and how often wDNS blocked it. Kept on this Mac for a
//  week; never sent anywhere.
//

import Foundation
import os

struct AppDomain: Codable, Sendable, Hashable {
    var app: String
    var host: String
    var first: Double
    var last: Double
    var count: Int
    var blocked: Int
}

final class ConnectionLog: @unchecked Sendable {
    private struct State {
        var entries: [String: AppDomain] = [:]
        var dirty = false
        var revision: UInt64 = 0
    }
    private let state: OSAllocatedUnfairLock<State>
    private let ioLock = OSAllocatedUnfairLock()
    private let url: URL
    private let capacity: Int
    static let keep: Double = 7 * 86_400

    init(url: URL = GroupIdentifier.container.appendingPathComponent("connections.json"), capacity: Int = 30_000, now: Double? = nil) {
        self.url = url
        self.capacity = capacity
        var stored = (try? Data(contentsOf: url)).flatMap { try? JSONDecoder().decode([AppDomain].self, from: $0) } ?? []
        let before = stored.count
        if let now { stored = stored.filter { now - $0.last < Self.keep } }
        let trimmed = stored.count != before
        state = OSAllocatedUnfairLock(initialState: State(
            entries: Dictionary(stored.map { ($0.app + "\u{0}" + $0.host, $0) }, uniquingKeysWith: { a, _ in a }),
            dirty: trimmed,
            revision: trimmed ? 1 : 0
        ))
    }

    func add(app: String, host: String, blocked: Bool, at time: Double = Date().timeIntervalSince1970) {
        guard !app.isEmpty, !host.isEmpty else { return }
        state.withLock { s in
            let key = app + "\u{0}" + host
            var e = s.entries[key] ?? AppDomain(app: app, host: host, first: time, last: time, count: 0, blocked: 0)
            e.last = time
            e.count += 1
            if blocked { e.blocked += 1 }
            s.entries[key] = e
            if s.entries.count > capacity {
                // Drop the least recently seen tenth.
                let cut = s.entries.values.map(\.last).sorted()[capacity / 10]
                s.entries = s.entries.filter { $0.value.last > cut }
            }
            s.dirty = true
            s.revision &+= 1
        }
    }

    func all(now: Double? = nil) -> [AppDomain] {
        state.withLock { s in
            if let now {
                let before = s.entries.count
                s.entries = s.entries.filter { now - $0.value.last < Self.keep }
                if s.entries.count != before {
                    s.dirty = true
                    s.revision &+= 1
                }
            }
            return Array(s.entries.values)
        }
    }

    func clear() {
        state.withLock { s in
            s.entries = [:]
            s.dirty = true
            s.revision &+= 1
        }
        save()
    }

    /// Writes changes, dropping what wasn't seen for a week.
    /// Serialized through `ioLock` so an older save can never overwrite a newer clear.
    func save(now: Double = Date().timeIntervalSince1970) {
        ioLock.withLock {
            let snapshot: (entries: [AppDomain], revision: UInt64)? = state.withLock { s in
                let before = s.entries.count
                s.entries = s.entries.filter { now - $0.value.last < Self.keep }
                if s.entries.count != before {
                    s.dirty = true
                    s.revision &+= 1
                }
                guard s.dirty else { return nil }
                return (Array(s.entries.values), s.revision)
            }
            guard let snapshot else { return }
            do {
                try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                let data = try JSONEncoder().encode(snapshot.entries)
                try data.write(to: url, options: .atomic)
                state.withLock { if $0.revision == snapshot.revision { $0.dirty = false } }
            } catch {}
        }
    }
}

/// Tracker companies from AdGuard's companiesdb (catalog/companies.json).
enum Companies {
    struct Company: Hashable, Sendable {
        var name: String
        var kind: String
        /// Advertising, analytics, social or telemetry: what alerts are for.
        var tracks: Bool { ["Advertising", "Analytics", "App analytics", "Social", "Telemetry", "Adult ads"].contains(kind) }
    }

    private static let domains: [String: [String]] = {
        guard let url = Bundle.main.url(forResource: "companies", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let file = try? JSONDecoder().decode([String: AnyCodable].self, from: data),
              case .domains(let d)? = file["domains"]
        else { return [:] }
        return d
    }()

    /// The company behind `host` or a parent of it.
    static func of(_ host: String) -> Company? {
        var n = Substring(host)
        while true {
            if let v = domains[String(n)], v.count == 2 { return Company(name: v[0], kind: v[1]) }
            guard let dot = n.firstIndex(of: ".") else { return nil }
            n = n[n.index(after: dot)...]
        }
    }

    /// Reads only the "domains" object of companies.json.
    private enum AnyCodable: Decodable {
        case domains([String: [String]])
        case other
        init(from decoder: Decoder) throws {
            let c = try decoder.singleValueContainer()
            self = (try? c.decode([String: [String]].self)).map(AnyCodable.domains) ?? .other
        }
    }
}
