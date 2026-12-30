//
//  AppModel+Trackers.swift
//  wDNS
//
//  "Notion started talking to Segment": a notification when an app you've
//  had for a while reaches a tracker company it never reached before.
//

import Foundation
import UserNotifications

extension AppModel {
    func connections() async -> [AppDomain] { await providerConnections() }

    func setRememberConnections(_ on: Bool) { updateAndApply { $0.rememberConnections = on } }
    func setTrackerAlerts(_ on: Bool) { update { $0.trackerAlerts = on } }

    /// Looks for new tracker companies per app since the last look. Only
    /// apps first seen over a day earlier count, so a new app (or a new
    /// install of wDNS) doesn't set off a flood.
    func checkForNewTrackers() async {
        guard settings.enabled, settings.rememberConnections, settings.trackerAlerts else { return }
        let checkedAt = Saved<Double>("trackersCheckedAt")
        let now = Date().timeIntervalSince1970
        let last = checkedAt.load()
        checkedAt.save(now)
        guard let since = last else { return }
        let entries = await connections()
        let firstSeen = Dictionary(grouping: entries, by: \.app).mapValues { $0.map(\.first).min() ?? now }
        var known: [String: Set<String>] = [:]  // app: companies reached before `since`
        var fresh: [String: [String: Companies.Company]] = [:]  // app: company: details
        for e in entries {
            guard let company = Companies.of(e.host), company.tracks else { continue }
            if e.first < since {
                known[e.app, default: []].insert(company.name)
            } else if let appFirst = firstSeen[e.app], appFirst < e.first - 86_400 {
                fresh[e.app, default: [:]][company.name] = company
            }
        }
        for (app, companies) in fresh {
            let new = companies.filter { !(known[app]?.contains($0.key) ?? false) }
            guard !new.isEmpty else { continue }
            await notify(app: app, companies: Array(new.values))
        }
    }

    private func notify(app: String, companies: [Companies.Company]) async {
        let center = UNUserNotificationCenter.current()
        guard (try? await center.requestAuthorization(options: [.alert, .sound])) == true else { return }
        let content = UNMutableNotificationContent()
        let name = AppModel.appName(app)
        let list = companies.map { "\($0.name) (\(String(localized: String.LocalizationValue($0.kind)).lowercased()))" }
            .formatted(.list(type: .and))
        content.title = String(localized: "\(name) started talking to a tracker")
        content.body = String(localized: "\(list). See it in Activity > Apps, where you can block it.")
        content.threadIdentifier = app
        try? await center.add(UNNotificationRequest(identifier: "tracker-\(app)-\(Date().timeIntervalSince1970)", content: content, trigger: nil))
    }
}
