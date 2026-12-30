//
//  CloudSync.swift
//  wDNS
//
//  Lists, rules and modes, the same on all of one person's devices, through
//  their own iCloud. Off until turned on. Each device writes only its own
//  copy, where every entry says when it last changed, and the newest change
//  to an entry wins. So devices that were offline can't undo each other.
//  What belongs to a device (on or off, a pause, the free version or the paid version) stays there.
//

import Foundation
import Observation

struct SyncedChoices: Codable, Equatable, Sendable {
    struct Entry: Codable, Equatable, Sendable {
        /// Seconds since 1970. 0 and 1 are for what was there before syncing.
        var at: Double
        /// False once removed; kept so the removal reaches the others.
        var on: Bool
        var mode: Mode?
    }

    /// "list:oisd", "custom:https://…", "block:a.com", "allow:a.com", "mode:<id>".
    var entries: [String: Entry] = [:]

    private static func current(_ s: Settings) -> [String: Mode?] {
        var all: [String: Mode?] = [:]
        let custom = Dictionary(s.customLists.map { ($0.id, $0.url) }, uniquingKeysWith: { a, _ in a })
        for id in s.selectedLists where custom[id] == nil { all["list:" + id] = .some(nil) }
        // A custom list that's off isn't worth sending.
        for (id, url) in custom where s.selectedLists.contains(id) { all["custom:" + url.absoluteString] = .some(nil) }
        for site in s.blocked { all["block:" + site] = .some(nil) }
        for site in s.allowed { all["allow:" + site] = .some(nil) }
        for mode in s.modes {
            var mode = mode
            mode.onUntil = 0; mode.offUntil = 0; mode.focus = false
            all["mode:" + mode.id] = mode
        }
        return all
    }

    /// Records what changed on this device since the last time.
    mutating func note(_ settings: Settings, at now: Double) {
        let current = Self.current(settings)
        guard !entries.isEmpty else {
            // The first time, what's chosen here beats a fresh install's defaults, and nothing else.
            let defaults = Set(Self.current(Settings()).keys)
            for (key, mode) in current { entries[key] = Entry(at: defaults.contains(key) ? 0 : 1, on: true, mode: mode) }
            for key in defaults where current[key] == nil { entries[key] = Entry(at: 1, on: false) }
            return
        }
        for (key, mode) in current where entries[key]?.on != true || entries[key]?.mode != mode {
            entries[key] = Entry(at: now, on: true, mode: mode)
        }
        for (key, entry) in entries where entry.on && current[key] == nil { entries[key] = Entry(at: now, on: false) }
    }

    private static func modeTieBreaker(_ mode: Mode?) -> String {
        guard let mode else { return "" }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return (try? String(data: encoder.encode(mode), encoding: .utf8)) ?? mode.id
    }

    func merged(with other: SyncedChoices) -> SyncedChoices {
        SyncedChoices(entries: entries.merging(other.entries) { a, b in
            if a.at != b.at { return a.at > b.at ? a : b }
            if a.on != b.on { return a.on ? b : a } // the same answer on every device
            return Self.modeTieBreaker(a.mode) >= Self.modeTieBreaker(b.mode) ? a : b
        })
    }

    /// `settings` with these choices, in the order they had here.
    func applied(to settings: Settings, exclusiveTierGroups: [[String]] = Catalog.tierGroups.map(\.memberIDs)) -> Settings {
        var s = settings
        func on(_ kind: String) -> Set<String> {
            Set(entries.filter { $0.value.on && $0.key.hasPrefix(kind) }.map { String($0.key.dropFirst(kind.count)) })
        }
        func keep(_ old: [String], _ wanted: Set<String>) -> [String] {
            old.filter(wanted.contains) + wanted.subtracting(old).sorted()
        }
        var blocked = on("block:"), allowed = on("allow:")
        for site in blocked.intersection(allowed) { // the later one was meant
            if entries["block:" + site]!.at > entries["allow:" + site]!.at { allowed.remove(site) } else { blocked.remove(site) }
        }
        s.blocked = keep(s.blocked, blocked)
        s.allowed = keep(s.allowed, allowed)

        let custom = on("custom:").compactMap(URL.init(string:)).map(CustomList.init(url:)).sorted { $0.id < $1.id }
        let wasCustom = Set(s.customLists.map(\.id)), customIDs = Set(custom.map(\.id))
        let off = s.customLists.filter { !s.selectedLists.contains($0.id) && !customIDs.contains($0.id) }
        s.customLists = s.customLists.filter { customIDs.contains($0.id) } + custom.filter { !wasCustom.contains($0.id) } + off
        var listIDs = on("list:")
        // If two devices concurrently picked different exclusive tiers, keep the newest choice deterministically.
        for group in exclusiveTierGroups {
            let active = group.filter { listIDs.contains($0) }
            if active.count > 1 {
                let winner = active.max { a, b in
                    let ta = entries["list:" + a]?.at ?? 0
                    let tb = entries["list:" + b]?.at ?? 0
                    return ta != tb ? ta < tb : a < b
                }
                for id in active where id != winner { listIDs.remove(id) }
            }
        }
        s.selectedLists = keep(s.selectedLists, listIDs.union(customIDs))

        s.modes = s.modes.compactMap { mode in
            guard let entry = entries["mode:" + mode.id], entry.on, var new = entry.mode else { return nil }
            new.onUntil = mode.onUntil; new.offUntil = mode.offUntil; new.focus = mode.focus
            return new
        }
        let have = Set(s.modes.map(\.id))
        s.modes += entries.values.filter(\.on).compactMap(\.mode).filter { !have.contains($0.id) }.sorted { $0.id < $1.id }
        return s
    }

    /// Compacts expired removal tombstones while preserving active entries and
    /// initial default-off markers (`at <= 1`).
    func compacted(now: Double, forgetAfter: Double) -> SyncedChoices {
        SyncedChoices(entries: entries.filter { $0.value.on || $0.value.at <= 1 || $0.value.at >= now - forgetAfter })
    }

    /// Applies synced choices inside a coordinated mutation. If local settings
    /// changed concurrently after `baseRevision`, computes the local delta against
    /// `localBase` (pre-remote-merge) and merges it with `self` so neither remote
    /// updates nor concurrent local edits are lost.
    func applying(to current: Settings, baseRevision: UInt64, localBase: SyncedChoices, at now: Double) -> Settings {
        if current.revision != baseRevision {
            var local = localBase
            local.note(current, at: now + 0.001)
            return local.merged(with: self).applied(to: current)
        }
        return applied(to: current)
    }
}

@MainActor
@Observable
final class CloudSync {
    static let shared = CloudSync()

    var isOn: Bool = Saved("iCloudSync").load() ?? false {
        didSet {
            Saved("iCloudSync").save(isOn)
            if isOn { listen(); sync() } else { stop() }
        }
    }

    @ObservationIgnored private var read: () -> (settings: Settings, failed: Bool) = { Settings.loadChecked() }
    @ObservationIgnored private var applyChoices: (SyncedChoices, UInt64, SyncedChoices, Double) -> Void = { _, _, _, _ in }
    @ObservationIgnored private var listener: Task<Void, Never>?
    @ObservationIgnored private var waiting: Task<Void, Never>?
    @ObservationIgnored private var store: NSUbiquitousKeyValueStore { .default }

    private struct Copy: Codable { var saved: Double; var choices: SyncedChoices }
    private static let savedChoices = Saved<SyncedChoices>("iCloudChoices")
    private static let prefix = "device-"
    /// A device's copy is dropped after this long; the others already have what it said.
    private static let forgetAfter: Double = 180 * 86_400
    /// iCloud gives an app 1 MB for all devices together.
    private static let maxBytes = 250_000

    private static var deviceKey: String {
        let saved = Saved<String>("iCloudDevice")
        if let id = saved.load() { return prefix + id }
        let id = UUID().uuidString
        saved.save(id)
        return prefix + id
    }

    /// `apply` merges synced choices into coordinated settings when another device changed something.
    func start(
        read: @escaping () -> (settings: Settings, failed: Bool) = { Settings.loadChecked() },
        apply: @escaping (SyncedChoices, UInt64, SyncedChoices, Double) -> Void
    ) {
        self.read = read
        self.applyChoices = apply
        if isOn { listen(); sync() }
    }

    /// After a change here; several in a row go up together.
    func changed() {
        guard isOn else { return }
        waiting?.cancel()
        waiting = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            self?.sync()
        }
    }

    private(set) var lastError: String?

    func sync() {
        guard isOn else { return }
        let loaded = read()
        // Never publish factory defaults to iCloud if local settings failed to load.
        guard !loaded.failed else { return }
        store.synchronize()
        let now = Date().timeIntervalSince1970, here = loaded.settings, mine = Self.deviceKey
        var choices = Self.savedChoices.load() ?? SyncedChoices()
        choices.note(here, at: now)
        let localBase = choices
        for (key, value) in store.dictionaryRepresentation where key.hasPrefix(Self.prefix) && key != mine {
            guard let data = value as? Data, let copy = try? JSONDecoder().decode(Copy.self, from: data) else { continue }
            if copy.saved < now - Self.forgetAfter { store.removeObject(forKey: key); continue }
            choices = choices.merged(with: copy.choices)
        }
        // Compact expired tombstones while preserving initial default-off markers (at <= 1).
        choices = choices.compacted(now: now, forgetAfter: Self.forgetAfter)
        Self.savedChoices.save(choices)
        let old = store.data(forKey: mine).flatMap { try? JSONDecoder().decode(Copy.self, from: $0) }
        // Also now and then with nothing new, so this copy doesn't look forgotten.
        if old?.choices != choices || (old?.saved ?? 0) < now - 30 * 86_400,
           let data = try? JSONEncoder().encode(Copy(saved: now, choices: choices)) {
            if data.count <= Self.maxBytes {
                store.set(data, forKey: mine)
                store.synchronize()
                lastError = nil
            } else {
                lastError = String(localized: "Too many custom rules to sync with iCloud.")
            }
        }
        let merged = choices.applied(to: here)
        if merged != here { applyChoices(choices, here.revision, localBase, now) }
    }

    private func listen() {
        guard listener == nil else { return }
        listener = Task { [weak self] in
            for await _ in NotificationCenter.default.notifications(named: NSUbiquitousKeyValueStore.didChangeExternallyNotification) {
                self?.sync()
            }
        }
    }

    /// This device keeps what it has and takes its copy out of iCloud.
    private func stop() {
        listener?.cancel()
        listener = nil
        waiting?.cancel()
        store.removeObject(forKey: Self.deviceKey)
        store.synchronize()
        Self.savedChoices.save(nil)
    }
}
