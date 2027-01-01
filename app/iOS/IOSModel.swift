//
//  IOSModel.swift
//  wDNS (iOS)
//
//  The app’s observable state, launch and the protection phase shared with widgets.
//

import Foundation
import NetworkExtension
import Observation
import os

@MainActor
@Observable
final class IOSModel {
    enum Phase: Equatable {
        case off
        /// Turned off by Pause until `settings.pausedUntil`.
        case paused
        /// Lists or the allowlist changed since the filter was built.
        case changesPending
        /// Built, but the system hasn't loaded it yet.
        case waitingForSystem
        /// Local DNS was on and iOS or another VPN ended it.
        case stopped
        case on
    }

    /// A pause waiting out its delay (Settings.pauseDelay). Kept across
    /// launches: a pause the user asked for shouldn't vanish because the app
    /// was closed in the meantime.
    struct PendingPause: Codable, Equatable {
        var seconds: TimeInterval
        var startsAt: Date

        static let saved = Saved<PendingPause>("pendingPause")
    }

    static let log = Logger(subsystem: Bundles.app, category: "model")

    var settings = Settings.load()
    var prefilter = Prefilter.load()
    var publishedCounts = Manifest.cachedCounts
    var delivered = Prefilter.delivered
    var lastBuild = BuildRecord.load()
    var summary: BloomSummary?
    var overLimitFailure: PrefilterCapacity.OverLimitRecord?
    var enabled = false
    var status: NEURLFilterManager.Status = .invalid
    var lastDisconnectError: String?
    var localDisconnectError: String?
    /// Recent NEURLFilterManager status transitions for diagnostics.
    var statusHistory: [String] = []
    var relayBlocked = false

    var localRecord = LocalBuildRecord.load()
    var localAcknowledgedGeneration: UInt64 = 0
    var localAcknowledgedDomains: UInt64 = 0
    var localEnabled = false
    var localVPNStatus: NEVPNStatus = .invalid
    var lastApplyDelivered = false
    /// Re-verified on foreground while `isEverywhereActive` so router-only setups don't mislead away from home.
    var everywhereVerified = true
    /// Local DNS should be running and hasn't been for a while. On Demand
    /// brings it back within seconds, which isn't worth an alarm.
    var localLoss: LocalDNSAlert.Loss?
    @ObservationIgnored var localStopCheck: Task<Void, Never>?

    var working: String?
    var message: String?
    /// True when the current `message` alert should offer an "Open Settings" button.
    var messageOpensSettings = false
    /// The plan's sheet, shown when turning on the URL filter needs it.
    var showingPlan = false
    var protectedCheck: (date: Date, blocked: Bool, tag: String)?
    @ObservationIgnored var syncingSince: Date?
    @ObservationIgnored var isRefreshing = false
    @ObservationIgnored var localWatchTask: Task<Void, Never>?
    @ObservationIgnored private var protectionAlert = ProtectionAlert()

    /// A pause waiting out its delay (Settings.pauseDelay).
    var pendingPause: PendingPause? {
        didSet { PendingPause.saved.save(pendingPause) }
    }
    /// The last pause couldn't notify when it ends: iOS notifications for
    /// wDNS are off, so the user has to open wDNS themselves.
    var pauseNotificationDenied = false
    @ObservationIgnored var pendingPauseTask: Task<Void, Never>?
    @ObservationIgnored let modes = ModeShields()

    @ObservationIgnored let manager = NEURLFilterManager.shared
    /// Resumes when a pause ends while the app is open.
    @ObservationIgnored var pauseEnd: Task<Void, Never>?

    #if DEBUG && targetEnvironment(simulator)
    /// URL filters don't run in the Simulator. `-wdns-simulate-filter` stands in
    /// for iOS there, to look at setup and the test: real lists and a real
    /// build, but the verdict is only whether a list has the site.
    static let simulatesFilter = ProcessInfo.processInfo.arguments.contains("-wdns-simulate-filter")
    var simulatedOn = false
    #endif

    init() {
        IntentTarget.current = self
        // This build has no free version, and an earlier one was using it.
        if settings.localOnly, !Plan.hasFree { update { $0.localOnly = false } }
        // One whose delay ran out while wDNS was closed still pauses, for what's left.
        pendingPause = PendingPause.saved.load().flatMap { $0.startsAt.addingTimeInterval($0.seconds) > .now ? $0 : nil }
        if pendingPause != nil { armPendingPause() }
        if settings.localOnly { startWatchingLocalDNS() }
        Task { await watchStatus() }
        CloudSync.shared.start { [weak self] choices, baseRevision, localBase, syncedAt in
            guard let self else { return }
            var diverged = false
            self.update { s in
                if s.revision != baseRevision { diverged = true }
                s = choices.applying(to: s, baseRevision: baseRevision, localBase: localBase, at: syncedAt)
            }
            if diverged { CloudSync.shared.changed() }
            self.modes.apply(self.settings)
            self.applyIfOn()
        }
        Plan.shared.start { [weak self] in await self?.planChanged() }
    }

    /// Bought, renewed, refunded or run out while the app is open.
    func planChanged() async {
        guard Plan.shared.isAllowed, showingPlan else { return await refresh() }
        showingPlan = false
        // The plan is for the URL filter, so buying it switches to it.
        if isLocalOnly { await setLocalOnly(false) }
        if !isLocalOnly, phase != .on { await apply(allowInstall: true, reusePrepared: true) }
    }

    // MARK: Protection phase

    var isLocalOnly: Bool { settings.localOnly }

    /// Path rules and the URL-paths list; false in Local DNS (domains only).
    var blocksPaths: Bool { !settings.localOnly }

    /// The core's pause rule, proven in core/proofs: never past a day.
    var isPaused: Bool { Core.isPaused(now: UInt64(Date().timeIntervalSince1970), until: settings.pausedUntil) }

    /// Only a nightly update with unchanged choices may use the old receipt.
    var waitingForNightly: Bool {
        guard !settings.localOnly, enabled, status == .running,
              let prefilter, prefilter.matches(settings) else { return false }
        return prefilter.isSyncingAutomaticUpdate(delivered: delivered)
    }

    /// After two hours require a recent live result. A failed check still
    /// reaches the filterIgnored state instead of suggesting a list change.
    var isSyncingUpdate: Bool {
        guard waitingForNightly else { return false }
        if let since = syncingSince, Date().timeIntervalSince(since) > 7200 {
            guard let check = protectedCheck, check.tag == delivered else { return false }
            return Date().timeIntervalSince(check.date) < 7200
        }
        return true
    }

    /// On only once iOS has the filter and says it's running.
    var phase: Phase {
        #if DEBUG && targetEnvironment(simulator)
        if Self.simulatesFilter { return simulatedOn ? .on : .off }
        #endif
        if settings.localOnly {
            if let localLoss, !isPaused, LocalDNS.isWanted {
                return localLoss == .stopped ? .stopped : .waitingForSystem
            }
            guard localEnabled else { return isPaused ? .paused : .off }
            switch localVPNStatus {
            case .connected:
                guard let record = localRecord, record.matches(settings) else { return .changesPending }
                if localAcknowledgedGeneration != record.generation
                    || (record.domains > 0 && localAcknowledgedDomains == 0) {
                    return .changesPending
                }
                return .on
            case .connecting, .reasserting:
                return .waitingForSystem
            default:
                return isPaused ? .paused : .off
            }
        }
        guard enabled else { return isPaused ? .paused : .off }
        // Only claim the previous filter is still blocking when it is actually running.
        guard status == .running, delivered != nil else {
            return .waitingForSystem
        }
        guard let prefilter, prefilter.matches(settings) else {
            return .changesPending
        }
        return (prefilter.tag == delivered || isSyncingUpdate) ? .on : .waitingForSystem
    }

    // MARK: Widgets and alerts

    /// What widgets and controls show: "Protected" only once iOS has the
    /// filter and the last check didn't find a site it should block.
    func syncWidgetSummary(forceReload: Bool = false) {
        var widget = WidgetSummary.load()
        let filterOn = settings.localOnly ? (localEnabled && localVPNStatus == .connected) : enabled
        let ready = settings.localOnly ? (phase == .on) : (phase == .on && !relayBlocked && protectedCheck?.blocked != false)
        let changed = widget.filterOn != filterOn || widget.filterReady != ready
        if changed {
            widget.filterOn = filterOn
            widget.filterReady = ready
            widget.save()
        }
        if changed || forceReload {
            WidgetRefresh.reload()
        }
        syncProtectionAlert()
    }

    func syncProtectionAlert() {
        // Local DNS alerts belong to the provider, which knows the stop
        // reason and can cancel them on restart even when this app is suspended.
        if isLocalOnly {
            protectionAlert = ProtectionAlert()
            FilterConfiguration.clearStoppedNotification()
            return
        }
        let current = state
        switch protectionAlert.update(current) {
        case .notify(let title, let body):
            Task { await FilterConfiguration.notifyStopped(title: title, body: body) }
        case .clear:
            FilterConfiguration.clearStoppedNotification()
        case nil:
            switch current {
            case .protected, .off, .paused, .pausingSoon, .offOnNetwork, .needsApproval, .needsPlan:
                FilterConfiguration.clearStoppedNotification()
            default:
                break
            }
        }
    }

    // MARK: Settings

    /// Changes the saved settings with coordinated read-modify-write so the share
    /// extension and widgets never get overwritten, and commits in memory only after saving.
    func update(_ change: (inout Settings) -> Void) {
        do {
            let (saved, _) = try Settings.mutate { change(&$0) }
            settings = saved
            syncWidgetSummary(forceReload: true)
            CloudSync.shared.changed()
        } catch {
            messageOpensSettings = false
            message = error.localizedDescription
        }
    }
}
