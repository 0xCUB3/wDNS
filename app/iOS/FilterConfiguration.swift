//
//  FilterConfiguration.swift
//  wDNS (iOS)
//
//  Saves the system's URL filter configuration, for the app and for the
//  background task (which resumes a pause that ran out).
//

import Foundation
import NetworkExtension
import os
import UserNotifications

private let log = Logger(subsystem: Bundles.app, category: "configuration")

@MainActor
enum FilterConfiguration {
    private static var refreshingCache = false

    /// Refresh the server parameters only after iOS has the matching filter.
    /// A failure or a delivery during the refresh leaves the next run free to retry.
    @discardableResult
    static func refreshDeliveredFilter() async -> Bool {
        guard !refreshingCache, let filter = Prefilter.load(),
              filter.needsCacheRefresh(delivered: Prefilter.delivered, resetFor: Prefilter.cacheResetFor) else { return false }
        refreshingCache = true
        defer { refreshingCache = false }
        let manager = NEURLFilterManager.shared
        do {
            try await manager.loadFromPreferences()
            let settings = Settings.load()
            guard manager.isEnabled, !settings.localOnly, settings.pausedUntil == 0,
                  await manager.status == .running, Prefilter.delivered == filter.tag else { return false }
            try Task.checkCancellation()
            try await manager.refreshPIRParameters()
            try await manager.resetPIRCache()
            guard await manager.status == .running, Prefilter.delivered == filter.tag,
                  Prefilter.load()?.tag == filter.tag else { return false }
            Prefilter.cacheResetFor = filter.tag
            ProviderLog.append("app: pir-refresh key=\(filter.tag)")
            return true
        } catch {
            ProviderLog.append("app: pir-refresh-error \(error.localizedDescription)")
            return false
        }
    }

    /// Update the approved configuration in place. Removing it revokes consent,
    /// so `recreate: true` is only used when the user explicitly taps Apply Changes or Fix.
    static func save(enabled: Bool, allowInstall: Bool = false, recreate: Bool = false) async throws {
        let manager = NEURLFilterManager.shared
        // The one gate for the plan: whatever turns the filter on comes through here.
        if enabled, !Plan.shared.isAllowed {
            throw WDNSError(message: String(localized: "The URL filter needs a plan."))
        }
        do {
            try await manager.loadFromPreferences()
            // A background refresh or expired pause must never start setup.
            guard manager.controlProviderBundleIdentifier != nil || (enabled && allowInstall) else {
                if !enabled { return }
                throw WDNSError(message: String(localized: "The URL filter is missing. Turn on wDNS to set it up again."))
            }
            guard let pir = Server.pir, let issuer = Server.issuer else {
                throw WDNSError(message: String(localized: "No filter server is set."))
            }
            if enabled, recreate, manager.controlProviderBundleIdentifier != nil {
                try await manager.removeFromPreferences()
                Prefilter.clearDelivered()
                Prefilter.cacheResetFor = nil
                try await manager.loadFromPreferences()
            }
            try manager.setConfiguration(
                pirServerURL: pir,
                pirPrivacyPassIssuerURL: issuer,
                pirAuthenticationToken: Server.accessToken,
                controlProviderBundleIdentifier: Bundles.urlFilter
            )
            manager.prefilterFetchInterval = 2700
            manager.shouldFailClosed = Settings.load().failClosed
            // Domain hierarchy + up to 4 path segments (covers 96%+ of exact
            // host/path ad and tracker rules while skipping query/fragment spam;
            // excludeIntermediates stays false so bare domains keep matching URLs
            // that have paths). iOS 26 ignores urlParsingConfiguration and checks
            // full URLs, which matches the same lowercase depth-<=4 keys.
            if #available(iOS 27.0, *) {
                let excludePath = desiredPathExcluded
                manager.urlParsingConfiguration = .init(
                    excludeScheme: true,
                    domain: .init(excluded: false, stripWWW: true, levels: 0, enumerateHierarchy: true),
                    path: .init(excluded: excludePath, segments: excludePath ? 0 : 4, enumerateHierarchy: !excludePath),
                    query: .init(excluded: true),
                    excludeFragment: true,
                    excludeIntermediates: false,
                    caseSensitive: false
                )
            }
            manager.localizedDescription = "wDNS"
            manager.isEnabled = enabled
            do {
                try await manager.saveToPreferences()
            } catch NEURLFilterManager.Error.configurationUnchanged {
                // Already saved as is; a rebuilt prefilter still reaches the
                // system at its next fetch.
            }
        } catch let error as NEURLFilterManager.Error {
            throw WDNSError(message: describe(error))
        }
    }

    /// True when the built filter has no path keys, letting iOS 27 skip path
    /// enumeration (3-5x fewer Bloom lookups and PIR round-trips).
    nonisolated static var desiredPathExcluded: Bool {
        !(Prefilter.load()?.hasPathKeys ?? false)
    }

    /// Turns filtering back on once a pause has run out. The built filter is
    /// unchanged, so nothing is rebuilt. True if it resumed.
    @discardableResult
    static func resumeIfDue() async -> Bool {
        let now = UInt64(Date().timeIntervalSince1970)
        guard let claimed = try? Settings.mutate({ s -> UInt64? in
            guard !s.localOnly, s.pausedUntil > 0, !Core.isPaused(now: now, until: s.pausedUntil) else { return nil }
            let paused = s.pausedUntil
            s.pausedUntil = 0
            return paused
        }).value else { return false }
        do {
            try await save(enabled: true)
            // Re-check in case a newer pause or mode switch happened concurrently.
            let latest = Settings.load()
            if Core.isPaused(now: UInt64(Date().timeIntervalSince1970), until: latest.pausedUntil) || latest.localOnly {
                try? await save(enabled: false)
                return false
            }
            log.info("pause over; filtering again")
            return true
        } catch {
            _ = try? Settings.mutate { s in
                if s.pausedUntil == 0 { s.pausedUntil = claimed }
            }
            log.error("resume: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    /// Turns the filter off when there's no plan (any more), before the server would
    /// start refusing it: with "Block If wDNS Is Down" on, that would block
    /// sites it shouldn't. True if it was on.
    @discardableResult
    static func stopWithoutPlan(notify: Bool = true) async -> Bool {
        await Plan.shared.refresh()
        let manager = NEURLFilterManager.shared
        try? await manager.loadFromPreferences()
        guard !Plan.shared.isAllowed, manager.isEnabled else { return false }
        do { try await save(enabled: false) } catch {
            log.error("no plan: \(error.localizedDescription, privacy: .public)")
            return false
        }
        ProviderLog.append("app: no plan; filter off")
        guard notify else { return true }
        let content = UNMutableNotificationContent()
        content.title = String(localized: "Blocking is off")
        content.body = Plan.hasFree
            ? String(localized: "Your plan ended. Open wDNS to keep blocking ad sites for free.")
            : String(localized: "Your plan ended. Open wDNS to renew.")
        try? await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "plan", content: content, trigger: nil))
        return true
    }

    /// iOS can't turn the filter back on from the background reliably, so
    /// a notification says when the pause is over; opening wDNS resumes.
    /// False when the notification couldn't be scheduled (permission denied).
    static func notifyWhenPauseEnds(_ end: Date) async -> Bool {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: ["pause"])
        guard (try? await center.requestAuthorization(options: [.alert, .sound])) == true else { return false }
        let content = UNMutableNotificationContent()
        content.title = String(localized: "Pause is over")
        content.body = String(localized: "Open wDNS to block ads and trackers again.")
        let seconds = max(1, end.timeIntervalSinceNow)
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: seconds, repeats: false)
        do {
            try await center.add(UNNotificationRequest(identifier: "pause", content: content, trigger: trigger))
            return true
        } catch {
            log.error("pause notification: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    static func cancelPauseNotification() {
        UNUserNotificationCenter.current().removePendingNotificationRequests(withIdentifiers: ["pause"])
    }

    /// URL filter only. The local tunnel handles its own alerts.
    private static let stoppedNotified = Saved<Bool>("stoppedNotified")

    /// Alerts the user once when blocking stops unexpectedly, using provisional
    /// delivery if notification permission hasn't been requested yet.
    static func notifyStopped(title: String, body: String) async {
        guard stoppedNotified.load() != true else { return }
        let center = UNUserNotificationCenter.current()
        var status = await center.notificationSettings().authorizationStatus
        if status == .notDetermined {
            _ = try? await center.requestAuthorization(options: [.alert, .sound, .provisional])
            status = await center.notificationSettings().authorizationStatus
        }
        guard status == .authorized || status == .provisional else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        do {
            try await center.add(UNNotificationRequest(identifier: "stopped", content: content, trigger: nil))
            stoppedNotified.save(true)
        } catch {
            log.error("stopped notification: \(error.localizedDescription, privacy: .public)")
        }
    }

    static func clearStoppedNotification() {
        guard stoppedNotified.load() == true else { return }
        stoppedNotified.save(nil)
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["stopped"])
    }

    static var invalidFilterHint: String {
        String(localized: "If you use another URL filter, turn it off in Settings before turning on wDNS.")
    }

    /// The system's URL filter errors in plain words.
    static func describe(_ error: NEURLFilterManager.Error) -> String {
        #if targetEnvironment(simulator)
        return "URL filters don't run in the Simulator. Use an iPhone or iPad."
        #else
        // The case name goes to the log; the user gets the sentence.
        log.error("filter: \(String(describing: error), privacy: .public)")
        switch error {
        case .configurationPermissionDenied:
            return String(localized: "iOS didn't allow the filter. Turn it on again and tap Allow.")
        case .configurationDisabled:
            return String(localized: "The filter is turned off in iOS Settings.")
        case .serverSetupIncomplete:
            return String(localized: "The filter server isn't set up yet.")
        case .extensionNotFound, .extensionFailedToLoad, .extensionCancelled:
            return String(localized: "The filter extension couldn't start. Reinstalling wDNS may help.")
        case .configurationInvalid: return invalidFilterHint
        case .configurationStale, .configurationNotLoaded:
            return String(localized: "iOS couldn't save the filter. Try again.")
        default:
            return String(localized: "iOS couldn't turn on the filter. Try again.")
        }
        #endif
    }
}
