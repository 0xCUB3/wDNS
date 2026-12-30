//
//  ModeShields.swift
//  wDNS (iOS)
//
//  Modes on the iPhone: while a mode is on, its apps show Screen Time's
//  shield and its sites are blocked in Safari and in apps' web pages
//  (Screen Time's web filter, which works at once, unlike the URL filter).
//  Shields don't lift by themselves, so a mode on for a while asks
//  DeviceActivity to wake the monitor extension (ModeMonitor) when its time
//  is up, which applies them again. Used by the app and the monitor.
//

import DeviceActivity
import FamilyControls
import Foundation
import ManagedSettings
import os

final class ModeShields {
    private let store = ManagedSettingsStore(named: .init("modes"))
    private let center = DeviceActivityCenter()
    private static let prefix = "mode-"
    private static let log = Logger(subsystem: Bundles.app, category: "modes")

    /// A mode's apps, as Screen Time tokens; they can't be stored in
    /// settings, which the Mac reads too.
    func selection(for id: String) -> FamilyActivitySelection {
        saved(id).load() ?? FamilyActivitySelection()
    }

    private func saved(_ id: String) -> Saved<FamilyActivitySelection> { Saved("mode-apps-\(id)") }

    func setSelection(_ selection: FamilyActivitySelection, for id: String) {
        saved(id).save(selection)
    }

    func forget(_ id: String) { saved(id).save(nil) }

    /// Shields for the modes on at `date`, and a wake-up at the end of each
    /// mode that's on for a while.
    func apply(_ settings: Settings, at date: Date = .now) {
        // Without access nothing can be shielded: lift what's up, so a mode
        // whose access was revoked doesn't still show as on.
        guard AuthorizationCenter.shared.authorizationStatus == .approved else {
            store.shield.applications = nil
            store.shield.applicationCategories = nil
            store.shield.webDomains = nil
            store.webContent.blockedByFilter = nil
            return
        }
        let on = settings.activeModes(at: date)
        let selections = on.map { selection(for: $0.id) }
        let apps = selections.reduce(into: Set<ApplicationToken>()) { $0.formUnion($1.applicationTokens) }
        let categories = selections.reduce(into: Set<ActivityCategoryToken>()) { $0.formUnion($1.categoryTokens) }
        let webDomains = selections.reduce(into: Set<WebDomainToken>()) { $0.formUnion($1.webDomainTokens) }
        let domains = Set(on.flatMap(\.domains).map { WebDomain(domain: $0) })
        store.shield.applications = apps.isEmpty ? nil : apps
        store.shield.applicationCategories = categories.isEmpty ? nil : .specific(categories)
        store.shield.webDomains = webDomains.isEmpty ? nil : webDomains
        store.webContent.blockedByFilter = domains.isEmpty ? nil : .specific(domains)
        scheduleEnds(settings.modes, at: date)
    }

    private func scheduleEnds(_ modes: [Mode], at date: Date) {
        let ends = Dictionary(modes.compactMap { mode in
            mode.endsAt(after: date).map { (DeviceActivityName(Self.prefix + mode.id), Self.wakeUp(after: $0)) }
        }, uniquingKeysWith: { a, _ in a })
        let stale = center.activities.filter { $0.rawValue.hasPrefix(Self.prefix) && ends[$0] == nil }
        if !stale.isEmpty { center.stopMonitoring(stale) }
        let calendar = Calendar.current
        for (name, end) in ends where center.schedule(for: name).flatMap({ calendar.date(from: $0.intervalEnd) }) != end {
            // DeviceActivity wants an interval of at least 15 minutes; one
            // that started earlier still ends on time.
            let start = min(date, end.addingTimeInterval(-15 * 60))
            let parts: Set<Calendar.Component> = [.calendar, .timeZone, .year, .month, .day, .hour, .minute, .second]
            let schedule = DeviceActivitySchedule(intervalStart: calendar.dateComponents(parts, from: start),
                                                  intervalEnd: calendar.dateComponents(parts, from: end), repeats: false)
            center.stopMonitoring([name])
            do {
                try center.startMonitoring(name, during: schedule)
            } catch {
                Self.log.error("monitor \(name.rawValue, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    /// The minute after a mode's end: DeviceActivity works in whole minutes,
    /// and waking before the end would leave the shields up.
    private static func wakeUp(after end: Date) -> Date {
        let minute = (end.timeIntervalSince1970 / 60).rounded(.down) * 60 + 60
        return Date(timeIntervalSince1970: minute)
    }
}
