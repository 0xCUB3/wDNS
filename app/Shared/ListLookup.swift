//
//  ListLookup.swift
//  wDNS
//
//  Looks a site up in the downloaded list files (sorted, one key a line), on
//  this device: which of your lists has it, if any.
//

import Foundation

enum ListLookup {
    /// A domain or `host/path` as a database key: strips a leading `www.` only
    /// when the host part still has a dot (`www.com/a.js` keeps `www.`).
    static func key(_ entry: String) -> String {
        let lower = entry.lowercased()
        let host = lower.split(separator: "/", maxSplits: 1).first ?? ""
        return host.hasPrefix("www.") && host.dropFirst(4).contains(".") ? String(lower.dropFirst(4)) : lower
    }

    /// The key and everything above it that would also match: parent domains,
    /// and shorter paths on the same host.
    static func ancestors(of key: String) -> Set<String> {
        var out: Set<String> = [key]
        let parts = key.split(separator: "/", maxSplits: 1)
        guard let host = parts.first.map(String.init) else { return out }
        if parts.count == 2 {
            out.insert(host)
            var pathPrefix = host
            for seg in parts[1].split(separator: "/") {
                pathPrefix += "/\(seg)"
                out.insert(pathPrefix)
            }
        }
        let labels = host.split(separator: ".")
        if labels.count > 2 {
            for i in 1..<(labels.count - 1) { out.insert(labels[i...].joined(separator: ".")) }
        }
        return out
    }

    static func matches(_ key: String, in entries: Set<String>) -> Bool {
        !entries.isEmpty && !ancestors(of: key).isDisjoint(with: entries)
    }

    /// A key from the chosen lists that nothing allows: prefers a stable host in
    /// `preferred`, then a normal short bare domain, then any bare domain or path.
    static func pickProbe(in paths: [String], allowed: [String], preferred: [String] = []) -> String? {
        let allowedHosts = allowed.map { String(key($0).split(separator: "/", maxSplits: 1).first ?? "") }
        func safe(_ candidate: String) -> Bool {
            guard !candidate.isEmpty else { return false }
            let host = String(candidate.split(separator: "/", maxSplits: 1).first ?? "")
            return !allowedHosts.contains { host == $0 || host.hasSuffix("." + $0) || $0.hasSuffix("." + host) }
        }
        let safePreferred = preferred.filter(safe)
        if !safePreferred.isEmpty {
            let wanted = Set(safePreferred)
            var found: Set<String> = []
            for path in paths {
                found.formUnion(intersect(URL(fileURLWithPath: path), with: wanted))
                if let match = safePreferred.first(where: found.contains) { return match }
            }
        }
        var domainFallback: String?
        var pathFallback: String?
        for path in paths {
            guard let handle = FileHandle(forReadingAtPath: path) else { continue }
            defer { try? handle.close() }
            let chunk = handle.readData(ofLength: 64 * 1024)
            let text = String(decoding: chunk, as: UTF8.self)
            let lines = chunk.count == 64 * 1024 ? text.split(separator: "\n").dropLast() : text.split(separator: "\n")[...]
            for raw in lines {
                let candidate = String(raw)
                guard safe(candidate) else { continue }
                if !candidate.contains("/") {
                    if candidate.count <= 40 && !candidate.contains("--") { return candidate }
                    if domainFallback == nil { domainFallback = candidate }
                } else if pathFallback == nil {
                    pathFallback = candidate
                }
            }
        }
        return domainFallback ?? pathFallback
    }

    private static let binarySearchThreshold = 64

    /// Returns the keys from `wanted` present in the newline-delimited file.
    /// Uses mmap + newline-aware binary search for small sets on sorted files
    /// (~22 probes instead of decoding millions of Strings), falling back to a
    /// streaming 256 KB linear scan for large or unsorted files.
    static func intersect(_ url: URL, with wanted: Set<String>, sorted: Bool = true) -> Set<String> {
        guard !wanted.isEmpty else { return [] }
        if sorted, wanted.count <= binarySearchThreshold,
           let data = try? Data(contentsOf: url, options: .mappedIfSafe) {
            if data.isEmpty { return [] }
            if let found = binarySearchIntersect(data, with: wanted) {
                return found
            }
        }
        return linearIntersect(url, with: wanted)
    }

    private static func binarySearchIntersect(_ data: Data, with wanted: Set<String>) -> Set<String>? {
        return data.withUnsafeBytes { raw in
            let buf = raw.bindMemory(to: UInt8.self)
            let n = buf.count
            guard n > 0 else { return [] }
            var found = Set<String>()
            for target in wanted {
                guard !target.isEmpty else { continue }
                let hit = target.utf8.withContiguousStorageIfAvailable { tBuf in
                    searchSorted(buf, for: tBuf)
                } ?? Array(target.utf8).withUnsafeBufferPointer { tBuf in
                    searchSorted(buf, for: tBuf)
                }
                guard let matched = hit else { return nil }
                if matched { found.insert(target) }
            }
            return found
        }
    }

    /// Returns `true` if found, `false` if absent, or `nil` if the file appears
    /// unsorted or has an unexpected blank line (caller falls back to linear scan).
    private static func searchSorted(_ buf: UnsafeBufferPointer<UInt8>, for target: UnsafeBufferPointer<UInt8>) -> Bool? {
        let n = buf.count
        var lo = 0
        var hi = n
        while lo < hi {
            let mid = lo + (hi - lo) / 2
            let (ls, le) = lineBounds(in: buf, containing: mid)
            if ls == le { return nil }
            if ls > 0 {
                let (ps, pe) = lineBounds(in: buf, containing: ls - 1)
                if ps < pe && compareSlices(buf, ps, pe, ls, le) > 0 { return nil }
            }
            if le + 1 < n {
                let (ns, ne) = lineBounds(in: buf, containing: le + 1)
                if ns < ne && compareSlices(buf, ls, le, ns, ne) > 0 { return nil }
            }
            let cmp = compare(buf, ls, le, to: target)
            if cmp == 0 { return true }
            if cmp < 0 {
                lo = min(le + 1, n)
            } else {
                hi = ls
            }
        }
        return false
    }

    private static func lineBounds(in buf: UnsafeBufferPointer<UInt8>, containing pos: Int) -> (Int, Int) {
        var s = pos
        while s > 0 && buf[s - 1] != 0x0a { s -= 1 }
        var e = pos
        while e < buf.count && buf[e] != 0x0a { e += 1 }
        return (s, e)
    }

    private static func compare(_ buf: UnsafeBufferPointer<UInt8>, _ s: Int, _ e: Int, to target: UnsafeBufferPointer<UInt8>) -> Int {
        let len = e - s
        let shared = min(len, target.count)
        for i in 0..<shared {
            let a = buf[s + i], b = target[i]
            if a != b { return a < b ? -1 : 1 }
        }
        return len == target.count ? 0 : (len < target.count ? -1 : 1)
    }

    private static func compareSlices(_ buf: UnsafeBufferPointer<UInt8>, _ s1: Int, _ e1: Int, _ s2: Int, _ e2: Int) -> Int {
        let len1 = e1 - s1, len2 = e2 - s2
        let shared = min(len1, len2)
        for i in 0..<shared {
            let a = buf[s1 + i], b = buf[s2 + i]
            if a != b { return a < b ? -1 : 1 }
        }
        return len1 == len2 ? 0 : (len1 < len2 ? -1 : 1)
    }

    /// Streams a newline-delimited file in 256 KB chunks and returns the keys
    /// present in `wanted` without loading a 60 MB file into memory.
    private static func linearIntersect(_ url: URL, with wanted: Set<String>) -> Set<String> {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return [] }
        defer { try? handle.close() }
        var found = Set<String>()
        var carry = Data()
        while true {
            let chunk = (try? handle.read(upToCount: 256 * 1024)) ?? Data()
            if chunk.isEmpty { break }
            carry.append(chunk)
            var start = carry.startIndex
            while let nl = carry[start...].firstIndex(of: 0x0a) {
                if nl > start, let line = String(bytes: carry[start..<nl], encoding: .utf8), wanted.contains(line) {
                    found.insert(line)
                    if found.count == wanted.count { return found }
                }
                start = carry.index(after: nl)
            }
            carry = Data(carry[start...])
        }
        if !carry.isEmpty, let line = String(bytes: carry, encoding: .utf8), wanted.contains(line) { found.insert(line) }
        return found
    }

    /// The first of `lists` (in order) with the site or a parent of it.
    static func firstList(with site: String, in lists: [String], directory: URL) -> String? {
        let wanted = ancestors(of: key(site))
        return lists.first { !intersect(directory.appendingPathComponent("\($0).txt"), with: wanted).isEmpty }
    }
}
