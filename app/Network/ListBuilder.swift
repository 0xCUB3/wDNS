//
//  ListBuilder.swift
//  wDNS Network
//
//  Downloads the selected lists and builds the snapshot. It runs in the
//  extension, so lists stay current while the app is closed.
//

import Foundation
import os

actor ListBuilder {
    /// What the app sees while a build runs and after it.
    struct Report: Sendable {
        var activity: String?
        var downloading: String?
        var lists: [String: ListInfo] = [:]
        var invalidRules: [String] = []
        var error: String?
    }

    /// Everything a snapshot is built from. A change rebuilds it.
    private struct Inputs: Codable, Equatable {
        var lists: [String]
        var urls: [String: URL]
        var blocked: [String]
        var allowed: [String]
        var exceptions: [String]
        var apps: [AppRule]

        init(_ s: Settings) {
            lists = s.dnsListIDs()
            urls = Dictionary(lists.compactMap { id in Catalog.url(for: id, settings: s).map { (id, $0) } }, uniquingKeysWith: { a, _ in a })
            blocked = s.blocked.filter { !$0.contains("/") }
            allowed = s.allowed.filter { !$0.contains("/") }
            exceptions = s.exceptionsEnabled ? Catalog.exceptions.map(\.domain).filter { !s.disabledExceptions.contains($0) } : []
            apps = s.apps
        }
    }

    private let state = OSAllocatedUnfairLock(initialState: Report())
    nonisolated var report: Report { state.withLock { $0 } }

    private var built: Inputs?
    private var lastGeneration: UInt64 = 0
    private var inFlight: Task<Bool, Never>?
    private static var inputsURL: URL { GroupIdentifier.container.appendingPathComponent("inputs.json") }

    init() {
        let lists = Dictionary(ListStore.ids().compactMap { id in ListStore.info(id).map { (id, $0) } }, uniquingKeysWith: { a, _ in a })
        state.withLock { $0.lists = lists }
        if let existing = try? Data(contentsOf: Settings.snapshotURL), existing.count >= 24 {
            lastGeneration = existing.subdata(in: 16..<24).withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }
        }
    }

    /// Downloads lists that are missing or due (all selected ones when
    /// `force`), then rebuilds the snapshot if anything it is built from
    /// changed. Returns whether a new snapshot was written.
    func sync(_ settings: Settings, force: Bool) async -> Bool {
        let previous = inFlight
        let task = Task {
            if let previous { _ = await previous.value }
            return await self.performSync(settings, force: force)
        }
        inFlight = task
        return await task.value
    }

    private func performSync(_ settings: Settings, force: Bool) async -> Bool {
        let inputs = Inputs(settings)
        let interval = TimeInterval(settings.updateIntervalHours) * 3600
        var downloaded = false
        var errors: [String] = []
        defer { state.withLock { $0.activity = nil; $0.downloading = nil } }

        let due: [(id: String, urls: [URL], info: ListInfo?)] = inputs.lists.compactMap { id in
            let urls = Catalog.urls(for: id, settings: settings)
            guard !urls.isEmpty else { return nil }
            let info = ListStore.info(id)
            let isDue = info.map {
                force
                    || !urls.contains($0.url)
                    || Date().timeIntervalSince($0.updated) > interval
                    || ($0.url != urls.first && Date().timeIntervalSince($0.updated) > 3600)
            } ?? true
            return isDue ? (id, urls, info) : nil
        }
        await withTaskGroup(of: (id: String, info: ListInfo?, changed: Bool, error: String?).self) { group in
            var next = due.makeIterator()
            func launchNext() {
                guard let item = next.next() else { return }
                let label = item.urls.first?.host() ?? item.id
                state.withLock {
                    $0.activity = String(localized: "Downloading \(label)…")
                    $0.downloading = item.id
                }
                group.addTask {
                    do {
                        let (info, changed) = try await ListStore.download(id: item.id, urls: item.urls, existing: item.info)
                        return (item.id, info, changed, nil)
                    } catch {
                        log.error("download \(item.id, privacy: .public): \(error.localizedDescription, privacy: .public)")
                        return (item.id, nil, false, error.localizedDescription)
                    }
                }
            }
            for _ in 0..<4 { launchNext() }
            while let result = await group.next() {
                if let info = result.info {
                    state.withLock { $0.lists[result.id] = info }
                    if result.changed { downloaded = true }
                } else if let error = result.error {
                    errors.append(error)
                }
                launchNext()
            }
        }
        for id in ListStore.ids() where !inputs.lists.contains(id) {
            ListStore.remove(id)
            state.withLock { $0.lists[id] = nil }
        }

        if built == nil {
            built = (try? Data(contentsOf: Self.inputsURL)).flatMap { try? JSONDecoder().decode(Inputs.self, from: $0) }
        }
        let snapshotExists = FileManager.default.fileExists(atPath: Settings.snapshotURL.path)
        let availableLists = inputs.lists.filter { ListStore.info($0) != nil }
        var effectiveInputs = inputs
        effectiveInputs.lists = availableLists
        guard downloaded || effectiveInputs != built || !snapshotExists else {
            let error = errors.first
            state.withLock { $0.error = error }
            return false
        }

        let missingLists = Set(inputs.lists).subtracting(availableLists)
        // Refuse an empty build only when lists were actually requested and every one failed to download.
        if !inputs.lists.isEmpty && availableLists.isEmpty {
            let error = errors.first ?? String(localized: "Couldn’t download your block lists.")
            state.withLock { $0.error = error }
            return false
        }
        // Keep an existing snapshot only if a previously built list went missing, so a brand-new
        // failing custom list doesn't freeze all other list and per-app rule changes.
        let previouslyBuiltLists = Set(built?.lists ?? [])
        if snapshotExists && !missingLists.isDisjoint(with: previouslyBuiltLists) {
            let error = errors.first ?? String(localized: "Couldn’t download your block lists.")
            state.withLock { $0.error = error }
            return false
        }

        state.withLock { $0.activity = String(localized: "Building…") }
        do {
            let wallGen = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
            let generation = max(lastGeneration &+ 1, wallGen)
            let report = try Core.build(BuildRequest(
                generation: generation,
                lists: availableLists.map { .init(id: $0, path: ListStore.file($0).path) },
                user_block: inputs.blocked,
                user_allow: inputs.allowed,
                exceptions: inputs.exceptions,
                apps: inputs.apps.map { .init(app: $0.app, always_allow: $0.mode == .alwaysAllow, allow: $0.allow, block: $0.block) },
                output: Settings.snapshotURL.path
            ))
            lastGeneration = generation
            var compiled = inputs
            compiled.lists = availableLists
            built = compiled
            try? JSONEncoder().encode(compiled).write(to: Self.inputsURL, options: .atomic)
            log.info("built \(report.block + report.block_subdomains) domains in \(report.millis) ms")
            let error = errors.first
            state.withLock {
                $0.invalidRules = report.invalid_rules
                $0.error = error
            }
            return true
        } catch {
            log.error("build: \(error.localizedDescription, privacy: .public)")
            state.withLock { $0.error = error.localizedDescription }
            return false
        }
    }
}

/// Downloaded lists in the extension's container.
enum ListStore {
    static func file(_ id: String) -> URL {
        Settings.listsDirectory.appendingPathComponent("\(id).txt")
    }

    private static func infoFile(_ id: String) -> URL {
        Settings.listsDirectory.appendingPathComponent("\(id).json")
    }

    static func ids() -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: Settings.listsDirectory.path)) ?? []
        return names.filter { $0.hasSuffix(".json") }.map { String($0.dropLast(5)) }
    }

    static func info(_ id: String) -> ListInfo? {
        guard let data = try? Data(contentsOf: infoFile(id)) else { return nil }
        return try? JSONDecoder().decode(ListInfo.self, from: data)
    }

    private struct Validators: Codable {
        var etag: String?
        var lastModified: String?
    }

    private static func metaFile(_ id: String) -> URL {
        Settings.listsDirectory.appendingPathComponent("\(id).meta")
    }

    private static func etagFile(_ id: String) -> URL {
        Settings.listsDirectory.appendingPathComponent("\(id).etag")
    }

    private static func loadValidators(_ id: String) -> Validators? {
        if let data = try? Data(contentsOf: metaFile(id)),
           let meta = try? JSONDecoder().decode(Validators.self, from: data) {
            return meta
        }
        if let tag = try? String(contentsOf: etagFile(id), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
           !tag.isEmpty {
            return Validators(etag: tag, lastModified: nil)
        }
        return nil
    }

    /// Downloads the first working address in `urls`, validating the temp file
    /// before replacing the good copy, and skipping unchanged 304 responses.
    /// Returns `(info, changed)`.
    static func download(id: String, urls: [URL], existing: ListInfo?) async throws -> (ListInfo, Bool) {
        try FileManager.default.createDirectory(at: Settings.listsDirectory, withIntermediateDirectories: true)
        var lastError: Error?
        for url in urls {
            do {
                return try await downloadSingle(id: id, url: url, existing: existing)
            } catch {
                lastError = error
                if urls.count > 1 {
                    log.warning("download \(id, privacy: .public) mirror \(url.host() ?? "", privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
                }
            }
        }
        throw lastError ?? WDNSError(message: String(localized: "Couldn’t download your block lists."))
    }

    private static func downloadSingle(id: String, url: URL, existing: ListInfo?) async throws -> (ListInfo, Bool) {
        var req = URLRequest(url: url)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        if existing?.url == url, FileManager.default.fileExists(atPath: file(id).path),
           let meta = loadValidators(id) {
            if let tag = meta.etag, !tag.isEmpty {
                req.setValue(tag, forHTTPHeaderField: "If-None-Match")
            }
            if let modified = meta.lastModified, !modified.isEmpty {
                req.setValue(modified, forHTTPHeaderField: "If-Modified-Since")
            }
        }
        let (temporary, response) = try await URLSession.shared.download(for: req)
        defer { try? FileManager.default.removeItem(at: temporary) }
        let http = response as? HTTPURLResponse
        let status = http?.statusCode ?? 0
        if status == 304, var existing {
            existing.updated = Date()
            try? JSONEncoder().encode(existing).write(to: infoFile(id), options: .atomic)
            return (existing, false)
        }
        guard (200..<300).contains(status) else {
            throw WDNSError(message: String(localized: "\(url.host() ?? url.absoluteString) answered \(status)"))
        }
        // Validate BEFORE replacing the existing good list file.
        let report = try Core.listReport(path: temporary.path)
        guard report.acceptedTotal > 0 else {
            throw WDNSError(message: String(localized: "\(url.host() ?? id) returned no valid domains; kept previous copy."))
        }
        let destination = file(id)
        let staging = destination.appendingPathExtension("new")
        try? FileManager.default.removeItem(at: staging)
        try FileManager.default.moveItem(at: temporary, to: staging)
        _ = try FileManager.default.replaceItemAt(destination, withItemAt: staging)
        let etag = http?.value(forHTTPHeaderField: "ETag")?.trimmingCharacters(in: .whitespacesAndNewlines)
        let lastModified = http?.value(forHTTPHeaderField: "Last-Modified")?.trimmingCharacters(in: .whitespacesAndNewlines)
        if (etag?.isEmpty == false) || (lastModified?.isEmpty == false) {
            let meta = Validators(
                etag: etag?.isEmpty == false ? etag : nil,
                lastModified: lastModified?.isEmpty == false ? lastModified : nil
            )
            try? JSONEncoder().encode(meta).write(to: metaFile(id), options: .atomic)
        } else {
            try? FileManager.default.removeItem(at: metaFile(id))
        }
        try? FileManager.default.removeItem(at: etagFile(id))
        let info = ListInfo(url: url, domains: report.acceptedTotal, rejected: report.rejectedTotal, updated: Date())
        try JSONEncoder().encode(info).write(to: infoFile(id), options: .atomic)
        return (info, true)
    }

    static func remove(_ id: String) {
        try? FileManager.default.removeItem(at: file(id))
        try? FileManager.default.removeItem(at: infoFile(id))
        try? FileManager.default.removeItem(at: metaFile(id))
        try? FileManager.default.removeItem(at: etagFile(id))
    }
}
