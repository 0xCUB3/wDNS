//
//  LookupLog.swift
//  wDNS
//
//  The extension's log of lookups and blocks, kept on disk for a day.
//

import Foundation
import os

/// Recent lookups for Recently blocked, the menu bar and Activity: the
/// last 24 hours, at most 20,000 events, saved in the extension's container
/// so a restart doesn't empty it, and the blocked count. It never leaves the Mac.
final class LookupLog: @unchecked Sendable {
    private struct Stored: Codable {
        var events: [LookupEvent] = []
        var counted = BlockCounts()
    }
    private struct State {
        var stored = Stored()
        var dirty = false
        var revision: UInt64 = 0
        /// When each app, name and verdict was last logged, for merging repeats.
        var last: [String: Double] = [:]
    }
    /// A repeat of the same app, name and verdict within this many seconds
    /// isn't logged again: an app retrying a blocked connection would
    /// otherwise push every other block out of the log.
    static let repeatWindow: Double = 60
    private let state: OSAllocatedUnfairLock<State>
    private let ioLock = OSAllocatedUnfairLock()
    private let url: URL
    private let capacity: Int
    static let keep: Double = 24 * 3600

    init(url: URL = GroupIdentifier.container.appendingPathComponent("lookups.json"), capacity: Int = 20_000, now: Double? = nil) {
        self.url = url
        self.capacity = capacity
        var stored = (try? Data(contentsOf: url)).flatMap { try? JSONDecoder().decode(Stored.self, from: $0) } ?? Stored()
        var trimmed = false
        if let now {
            let cutoff = now - Self.keep
            let beforeCount = stored.events.count
            stored.events.removeAll { $0.time < cutoff }
            let beforeCounts = stored.counted
            stored.counted.trim(now: now)
            trimmed = stored.events.count != beforeCount || stored.counted != beforeCounts
        }
        state = OSAllocatedUnfairLock(initialState: State(stored: stored, dirty: trimmed, revision: trimmed ? 1 : 0))
    }

    /// `counts`: a blocked lookup adds to the blocked count; a dropped
    /// connection (Block internet) is logged but isn't a lookup.
    func add(_ event: LookupEvent, counts: Bool = true) {
        state.withLock { s in
            if event.blocks, counts {
                s.stored.counted.add(at: event.time)
                s.dirty = true
                s.revision &+= 1
            }
            let key = "\(event.app)\u{0}\(event.name)\u{0}\(event.verdict)"
            if let last = s.last[key], event.time - last < Self.repeatWindow { return }
            s.last[key] = event.time
            if s.last.count > 4 * capacity { s.last = s.last.filter { event.time - $0.value < Self.repeatWindow } }
            s.stored.events.append(event)
            if s.stored.events.count > capacity { s.stored.events.removeFirst(s.stored.events.count - capacity) }
            s.dirty = true
            s.revision &+= 1
        }
    }

    func since(_ time: Double) -> [LookupEvent] {
        state.withLock { s in
            let ev = s.stored.events
            var lo = 0, hi = ev.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if ev[mid].time < time { lo = mid + 1 } else { hi = mid }
            }
            return Array(ev[lo...])
        }
    }

    var counted: BlockCounts { state.withLock { $0.stored.counted } }

    func clear() {
        state.withLock { s in
            s.stored = Stored()
            s.dirty = true
            s.revision &+= 1
        }
        save()
    }

    /// Writes the log if it changed, dropping events older than a day.
    /// Serialized through `ioLock` so an older save can never overwrite a newer clear.
    func save(now: Double = Date().timeIntervalSince1970) {
        ioLock.withLock {
            let snapshot: (data: Data, revision: UInt64)? = state.withLock { s in
                let cutoff = now - Self.keep
                let counted = s.stored.counted
                s.stored.counted.trim(now: now)
                if s.stored.counted != counted { s.dirty = true; s.revision &+= 1 }
                let first = s.stored.events.firstIndex(where: { $0.time >= cutoff }) ?? s.stored.events.count
                if first > 0 {
                    s.stored.events.removeFirst(first)
                    s.dirty = true
                    s.revision &+= 1
                }
                guard s.dirty, let encoded = try? JSONEncoder().encode(s.stored) else { return nil }
                return (encoded, s.revision)
            }
            guard let snapshot else { return }
            do {
                try snapshot.data.write(to: url, options: .atomic)
                state.withLock { if $0.revision == snapshot.revision { $0.dirty = false } }
            } catch {
                Logger(subsystem: Bundles.network, category: "log").error("lookup log: \(error.localizedDescription, privacy: .public)")
            }
        }
    }
}
