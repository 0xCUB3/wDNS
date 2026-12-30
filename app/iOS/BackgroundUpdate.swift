//
//  BackgroundUpdate.swift
//  wDNS (iOS)
//
//  Rebuilds the filter in the background when the shared database has a new
//  version (or the user's lists changed), so the extension's next fetch picks
//  it up without the app being opened. Domains added in a new version were
//  never checked against the old filter (plan §10.1), so this also limits how
//  long a wrong block can last.
//
//  A processing task, not app refresh: refresh runs get about 30 seconds and
//  are handed out by how often the app is opened, and people rarely open an
//  ad blocker. Processing tasks run when the phone is idle and may take
//  minutes; the build takes seconds and a few hundred MB at most.
//

import BackgroundTasks
import Foundation
import NetworkExtension
import os

private let log = Logger(subsystem: Bundles.app, category: "background")

enum BackgroundUpdate {
    /// Also in Info.plist, BGTaskSchedulerPermittedIdentifiers.
    static let identifier = "\(Bundles.app).update"

    /// Must run before the app finishes launching.
    static func register() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: nil) { task in
            guard let task = task as? BGProcessingTask else { return task.setTaskCompleted(success: false) }
            handle(task)
        }
    }

    /// Asks for the next run (Settings.nextUpdate); the system decides
    /// when, at idle. There's one request at a time, so each keeps a
    /// pause's end.
    static func schedule() {
        let settings = Settings.load()
        let isPaused = Core.isPaused(now: UInt64(max(0, Date().timeIntervalSince1970)), until: settings.pausedUntil)
        let request = BGProcessingTaskRequest(identifier: identifier)
        // Re-enabling NEURLFilterManager when a pause expires is purely local.
        request.requiresNetworkConnectivity = !isPaused
        request.requiresExternalPower = false
        request.earliestBeginDate = settings.nextUpdate(after: .now)
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            log.error("schedule: \(error.localizedDescription, privacy: .public)")
        }
    }

    private static func handle(_ task: BGProcessingTask) {
        let completed = OSAllocatedUnfairLock(initialState: false)
        let complete: @Sendable (Bool) -> Void = { ok in
            let first = completed.withLock { done -> Bool in
                defer { done = true }
                return !done
            }
            if first {
                schedule()
                task.setTaskCompleted(success: ok)
            }
        }
        let work = Task {
            if Settings.load().localOnly {
                await LocalDNS.resumeIfDue()
                complete(await LocalDNS.backgroundUpdateIfNeeded())
            } else {
                if await FilterConfiguration.stopWithoutPlan() { return complete(true) }
                await FilterConfiguration.resumeIfDue()
                let ok = await runIfNeeded()
                await FilterConfiguration.refreshDeliveredFilter()
                await checkStoppedInBackground()
                complete(ok)
            }
        }
        task.expirationHandler = {
            work.cancel()
            complete(false)
        }
    }

    /// Best-effort alert when iOS stopped the URL filter while the app wasn't open.
    private static func checkStoppedInBackground() async {
        let settings = Settings.load()
        guard !settings.localOnly else { return }
        let isPaused = Core.isPaused(now: UInt64(max(0, Date().timeIntervalSince1970)), until: settings.pausedUntil)
        guard !isPaused else {
            await MainActor.run { FilterConfiguration.clearStoppedNotification() }
            return
        }
        let manager = NEURLFilterManager.shared
        try? await manager.loadFromPreferences()
        guard manager.isEnabled else {
            await MainActor.run { FilterConfiguration.clearStoppedNotification() }
            return
        }
        let status = await manager.status
        if status == .stopped || status == .invalid {
            await FilterConfiguration.notifyStopped(
                title: String(localized: "wDNS stopped blocking"),
                body: status == .invalid ? await FilterConfiguration.invalidFilterHint : ProtectionState.Problem.filterNotLoaded.reason
            )
        } else if status == .running {
            await MainActor.run { FilterConfiguration.clearStoppedNotification() }
        }
    }

    /// Rebuilds, with the choices the current filter was built from, if the
    /// filter is on and the database has a new version. Choices the user
    /// changed but didn't apply are applied only by Apply. Returns false on
    /// failure; only background runs record one, so an offline foreground
    /// check doesn't show as a failed update on Home.
    static func runIfNeeded(background: Bool = true) async -> Bool {
        let manager = NEURLFilterManager.shared
        do {
            try await manager.loadFromPreferences()
            guard manager.isEnabled, !Settings.load().localOnly, Prefilter.load() != nil else { return true }
            let result: FilterBuild.Result
            // A domain allowed from the share sheet asked to be applied.
            if let requested = Settings.applyRequestDate {
                let current = Settings.load()
                if let existing = Prefilter.load(), existing.matches(current), existing.hasCompleteBits() {
                    if Prefilter.delivered == existing.tag, await manager.status == .running {
                        Settings.clearApplyRequest(madeAt: requested)
                    }
                    return true
                }
                result = try await FilterBuild.run(current)
                ProviderLog.append("\(background ? "bg" : "fg"): share-apply tag=\(result.prefilter.tag)")
                log.info("applied a change from the share sheet")
                if Prefilter.delivered == result.prefilter.tag, await manager.status == .running {
                    Settings.clearApplyRequest(madeAt: requested)
                }
            } else if let rebuilt = try await FilterBuild.runForNewDatabase(background: background) {
                result = rebuilt
                ProviderLog.append("\(background ? "bg" : "fg"): rebuilt db=\(rebuilt.manifest.version) tag=\(rebuilt.prefilter.tag)")
                log.info("rebuilt for database \(rebuilt.manifest.version, privacy: .public)")
            } else {
                log.info("filter is current")
                return true
            }
            BuildRecord(date: .now, background: background, domains: result.summary.item_count, error: nil,
                        conflicts: result.summary.conflicts).save()
            // A rebuild can gain or lose path keys, and iOS 27 only looks at
            // paths when the configuration says so.
            if #available(iOS 27.0, *), manager.urlParsingConfiguration.path.excluded != FilterConfiguration.desiredPathExcluded {
                try Task.checkCancellation()
                try await manager.loadFromPreferences()
                let current = Settings.load()
                guard manager.isEnabled, !current.localOnly, current.pausedUntil == 0 else { return true }
                try await FilterConfiguration.save(enabled: true)
            }
            return true
        } catch {
            if background {
                BuildRecord(date: .now, background: true, domains: 0, error: error.localizedDescription).save()
            }
            ProviderLog.append("\(background ? "bg" : "fg"): update-error \(error.localizedDescription)")
            log.error("update: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }
}

extension Settings {
    /// When the share sheet last asked for its change to be applied, while it waits.
    static var applyRequestDate: Date? {
        (try? FileManager.default.attributesOfItem(atPath: applyRequestURL.path))?[.modificationDate] as? Date
    }

    /// Clears the request, unless the share sheet asked again after `date`.
    static func clearApplyRequest(madeAt date: Date) {
        if applyRequestDate == date { try? FileManager.default.removeItem(at: applyRequestURL) }
    }
}
