//
//  BlockCounts.swift
//  wDNS
//
//  Blocked lookups over time, counted by the extension: Home's charts and
//  the Mac widget's blocked today.
//

import Foundation

/// Every blocked lookup of the last 31 days, in 15-minute buckets: every
/// time zone is a whole number of quarter hours from UTC, so a local hour
/// or day adds up exactly wherever the Mac is.
struct BlockCounts: Codable, Sendable, Equatable {
    static let bucket: Double = 900
    static let keep: Double = 31 * 86_400
    /// Every lookup blocked since `since` (Unix time; 0 before the first).
    private(set) var total: UInt64 = 0
    private(set) var since: Double = 0
    /// Bucket start / `bucket` to blocked lookups in it.
    private(set) var buckets: [Int: UInt64] = [:]

    mutating func add(at time: Double) {
        if total == 0 { since = time }
        total += 1
        buckets[Int((time / Self.bucket).rounded(.down)), default: 0] += 1
    }

    /// Drops buckets older than `keep`.
    mutating func trim(now: Double) {
        let cutoff = Int(((now - Self.keep) / Self.bucket).rounded(.down))
        buckets = buckets.filter { $0.key >= cutoff }
    }

    /// Blocked from `start` up to `end`; both should fall on quarter hours.
    func total(from start: Date, to end: Date) -> UInt64 {
        let from = Int((start.timeIntervalSince1970 / Self.bucket).rounded(.down))
        let to = Int((end.timeIntervalSince1970 / Self.bucket).rounded(.down))
        return buckets.reduce(0) { $1.key >= from && $1.key < to ? $0 + $1.value : $0 }
    }

    func today(at date: Date = .now, calendar: Calendar = .current) -> UInt64 {
        let start = calendar.startOfDay(for: date)
        return total(from: start, to: calendar.date(byAdding: .day, value: 1, to: start) ?? date)
    }

    /// One total per `unit` (hour or day), the last `count` of them up to
    /// and including the one `date` is in, oldest first.
    func series(_ unit: Calendar.Component, count: Int, at date: Date = .now, calendar: Calendar = .current) -> [(start: Date, blocked: UInt64)] {
        guard let current = calendar.dateInterval(of: unit, for: date)?.start else { return [] }
        return (0..<count).reversed().compactMap { back in
            guard let start = calendar.date(byAdding: unit, value: -back, to: current),
                  let end = calendar.date(byAdding: unit, value: 1, to: start) else { return nil }
            return (start, total(from: start, to: end))
        }
    }
}
