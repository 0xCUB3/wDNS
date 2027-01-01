//
//  AppModel.swift
//  wDNS
//
//  Observable state, startup, settings changes and periodic refresh.
//

import AppKit
import Foundation
import Observation

@MainActor
@Observable
final class AppModel {
    private(set) var settings = Settings.load()
    var status: ProviderStatus?
    private(set) var extensionState: ExtensionController.State = .unknown
    /// Blocks in the last 15 minutes, for Home and the menu bar.
    var recent: [LookupEvent] = []
    /// The app used last before wDNS or its menu, for "Something broke?".
    private(set) var lastApp: String?
    /// What the app itself is waiting on, such as turning on.
    var task: String?

    /// Status and in-flight state of macOS 26+ native URL filtering.
    var urlPathBusy = false
    var syncError: String?
    var urlPathError: String? { syncError ?? cacheError }
    var urlFilterCount = AppModel.savedCount.load() ?? 0
    var urlFilterUpdated = AppModel.savedUpdated.load()
    var urlFilterDelivered = false
    var prefilter = Prefilter.load()
    var overLimitFailure: PrefilterCapacity.OverLimitRecord?
    @ObservationIgnored static let savedCount = Saved<Int>("macURLFilterCount")
    @ObservationIgnored static let savedUpdated = Saved<Date>("macURLFilterUpdated")

    /// The menu bar icon.
    var showsMenuBar = Saved<Bool>("menuBar").load() ?? true {
        didSet { Saved("menuBar").save(showsMenuBar) }
    }

    var urlFilterManagerState = "unknown"
    var urlFilterManagerEnabled: Bool?
    var wasRunning = false
    var nextCacheAttempt = Date.distantPast
    var cacheError: String?
    @ObservationIgnored var urlFilterTask: Task<Void, Never>?

    var showingPlan = false
    /// A real error, shown in an alert.
    var message: String?
    /// A confirmation, shown briefly at the bottom of the window (see confirm).
    private(set) var notice: String?
    @ObservationIgnored private var noticeTask: Task<Void, Never>?
    /// The tab the main window shows; ⌘, selects Settings.
    var screen: Screen = .home

    /// Current filtering mode on this Mac.
    var filterMethod: FilterMethod { settings.filterMethod }
    /// True when the Mac is using Local + URL Paths mode (macOS 26+).
    var isURLPathsMode: Bool { filterMethod == .localAndURLPaths }
    /// True when the Mac is using URL Filter Only mode (macOS 26+, no DNS system extension).
    var isURLFilterOnly: Bool { filterMethod == .urlFilterOnly }
    /// True whenever Apple's native URL filter is in use on macOS 26+.
    var usesURLFilter: Bool { filterMethod != .local }

    /// Whether the macOS native URL filter manager is currently in `.running` state.
    var urlFilterRunning = false
    /// Re-verified on periodic refresh while `isEverywhereActive`.
    private(set) var everywhereVerified = true
    /// Remembers combined mode when a plan lapses so renewal automatically restores it.
    @ObservationIgnored let savedExpiredMethod = Saved<String>("planExpiredMethod")

    /// Whether lookups really reach wDNS right now (checkProtection).
    var protection: Protection = .checking
    /// A pause waiting out its delay (Settings.pauseDelay).
    var pendingPause: PendingPause?
    @ObservationIgnored var pendingPauseTask: Task<Void, Never>?
    /// Counts protection checks, so a slow lookup can't overwrite a newer answer.
    @ObservationIgnored var protectionChecks = 0
    @ObservationIgnored var protectionAlert = ProtectionAlert()
    @ObservationIgnored let networks = NetworkWatcher()

    @ObservationIgnored let controller = ExtensionController()
    @ObservationIgnored let provider = ProviderClient()
    @ObservationIgnored private var refresher: Task<Void, Never>?
    /// The last extension configuration change (see serially).
    @ObservationIgnored var extensionWork: Task<Void, Never>?
    /// Clears a pause when it ends, so the menu bar and Home change with it.
    @ObservationIgnored private var pauseEnd: Task<Void, Never>?
    /// Reconciles Mac URL filter when a timed mode, scheduled mode, or temporary allow changes state.
    @ObservationIgnored private var nextTransitionTask: Task<Void, Never>?
    /// The blocked count for the widgets.
    @ObservationIgnored private var widgetSummary = WidgetSummary.load()

    /// Downloaded lists, as the extension reports them.
    var publishedCounts = Manifest.cachedCounts

    init() {
        controller.onChange = { [weak self] state in self?.extensionState = state }
        lastApp = Self.frontmostOther()
        schedulePauseEnd()
        scheduleNextTransition()
        IntentTarget.current = self
        networks.onChange = { [weak self] network in self?.networkChanged(to: network) }
        networks.start(watching: !settings.offNetworks.isEmpty)
        Plan.shared.start { [weak self] in await self?.planChanged() }
        startCloudSync()
        SettingsSync.observe { [weak self] in self?.settingsChangedElsewhere() }
        #if DEBUG
        Task { [weak self] in await self?.runDevelopmentHooks() }
        #endif
        NotificationCenter.default.addObserver(forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main) { [weak self] note in
            let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
            MainActor.assumeIsolated {
                if let id = app?.bundleIdentifier, !Self.notAnApp.contains(id) { self?.lastApp = id }
            }
        }
        refresher = Task { [weak self] in
            // An updated app carries an updated extension; sysextd replaces
            // the running one only when asked, and ignores the request when
            // the version is the same.
            // Saving the configurations again renews the code signature the
            // system pinned for the extension (ExtensionController.build).
            await self?.serially { [weak self] in
                guard let self, self.settings.enabled, !self.isURLFilterOnly else { return }
                do {
                    try await self.controller.activate()
                    try await self.controller.setDNSProxy(enabled: true)
                    if await self.controller.contentFilterConfigured() {
                        try await self.controller.setContentFilter(enabled: self.settings.needsContentFilter)
                    }
                } catch is CancellationError {
                    // User cancelled or switched to URL Filter Only.
                } catch {
                    self.message = error.localizedDescription
                }
            }
            self?.reconcileURLFilter()
            var ticks = 0
            while !Task.isCancelled {
                await self?.refresh()
                if ticks % 6 == 0, let self, !self.isURLFilterOnly { await self.checkForNewTrackers() }
                // Check for nightly URL filter database updates every 6 hours while opted in.
                if ticks > 0 && ticks % 2160 == 0, let self, self.usesURLFilter || self.savedExpiredMethod.load() != nil {
                    await Plan.shared.refreshAndTell()
                }
                ticks += 1
                try? await Task.sleep(for: .seconds(10))
            }
        }
    }

    /// Shows a confirmation for a few seconds. Errors go to `message`.
    func confirm(_ text: String) {
        notice = text
        noticeTask?.cancel()
        noticeTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(5))
            guard !Task.isCancelled else { return }
            self?.notice = nil
        }
    }

    /// What wDNS is busy with, from the app or the extension.
    var working: String? {
        if !isURLFilterOnly && extensionState == .needsApproval { return nil }
        return task ?? status?.activity ?? (isURLFilterOnly && urlPathBusy ? String(localized: "Updating filter…") : nil)
    }

    // MARK: Settings

    @discardableResult
    func update(_ change: (inout Settings) -> Void) -> Bool {
        let prev = settings
        let next: Settings
        do {
            let (saved, _) = try Settings.mutate { change(&$0) }
            next = saved
        } catch {
            message = error.localizedDescription
            return false
        }
        guard next != prev else { return true }
        settings = next
        WidgetRefresh.reload()
        CloudSync.shared.changed()
        scheduleNextTransition()
        // Automatically reconcile MacURLFilter whenever any relevant input changes.
        let prevUsesURL = prev.filterMethod != .local
        let nextUsesURL = next.filterMethod != .local
        let urlPathsListChanged = next.urlPathFiltering
            && prev.selectedLists.contains("url-paths") != next.selectedLists.contains("url-paths")
        let fullInputsChanged = next.urlFilterOnly && (
            prev.selectedLists != next.selectedLists
            || prev.everywhere != next.everywhere
            || prev.blocked != next.blocked
            || prev.customLists != next.customLists
            || prev.modes != next.modes
        )
        let urlChanged = prev.enabled != next.enabled
            || prev.pausedUntil != next.pausedUntil
            || prev.offOnNetwork != next.offOnNetwork
            || prev.urlPathFiltering != next.urlPathFiltering
            || prev.urlFilterOnly != next.urlFilterOnly
            || prev.localOnly != next.localOnly
            || prev.allowed != next.allowed
            || prev.allowedUntil != next.allowedUntil
            || urlPathsListChanged
            || fullInputsChanged
        if urlChanged && (prevUsesURL || nextUsesURL) {
            // Only an explicit Fix may remove an approved configuration.
            reconcileURLFilter()
        }
        return true
    }

    private func scheduleNextTransition() {
        nextTransitionTask?.cancel()
        guard usesURLFilter, let nextDate = settings.nextTransition(after: .now) else { return }
        let wait = max(1, nextDate.timeIntervalSinceNow + 1)
        nextTransitionTask = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(wait)) } catch { return }
            guard !Task.isCancelled, let self else { return }
            self.reconcileURLFilter()
            self.scheduleNextTransition()
        }
    }

    /// A widget or a control saved settings and sent them to the extension
    /// (SettingsSync); the content filter is the app's to turn on.
    private func settingsChangedElsewhere() {
        let saved = Settings.load()
        guard saved != settings else { return }
        settings = saved
        schedulePauseEnd()
        scheduleNextTransition()
        reconcileURLFilter()
        guard !isURLFilterOnly else { return }
        Task { await apply(); await syncContentFilter() }
    }

    /// Saves the change, sends it to the extension, and turns the content
    /// filter on or off if the change needs it.
    @discardableResult
    func updateAndApply(_ change: (inout Settings) -> Void) -> Bool {
        guard update(change) else { return false }
        guard !isURLFilterOnly else {
            Task { await checkProtection() }
            return true
        }
        Task { await apply(); await syncContentFilter() }
        return true
    }

    // MARK: Pause

    func pause(seconds: UInt64) {
        cancelPendingPause()
        updateAndApply { $0.pause(for: seconds) }
        schedulePauseEnd()
    }

    private func schedulePauseEnd() {
        pauseEnd?.cancel()
        guard isPaused else { return }
        let left = TimeInterval(settings.pausedUntil) - Date().timeIntervalSince1970
        pauseEnd = Task { [weak self] in
            try? await Task.sleep(for: .seconds(max(0, left) + 1))
            guard !Task.isCancelled, let self, !self.isPaused, self.settings.pausedUntil != 0 else { return }
            self.updateAndApply { $0.pausedUntil = 0 }
        }
    }

    func pauseUntilTomorrow() { requestPause(seconds: Settings.secondsUntilTomorrow()) }

    func resume() {
        cancelPendingPause()
        pauseEnd?.cancel()
        updateAndApply { $0.pausedUntil = 0 }
    }

    // MARK: Refresh

    /// Blocks shown on Home: the last 15 minutes.
    static let recentWindow: TimeInterval = 15 * 60

    func refresh() async {
        if #available(macOS 26.0, *) { await refreshURLStatus() }
        // Re-checked after each wait: a switch to URL Filter Only clears both.
        let fresh = isURLFilterOnly ? nil : await provider.status()
        status = isURLFilterOnly || !provider.isDelivered ? nil : fresh
        if isEverywhereActive {
            everywhereVerified = await LiveTest.resolvesToSelfTest()
        }
        await checkProtection()
        syncWidgetSummary()
        let blocks = settings.enabled && !isURLFilterOnly
            ? await provider.lookups(since: Date().addingTimeInterval(-Self.recentWindow)).filter(\.blocks)
            : []
        recent = isURLFilterOnly ? [] : blocks
    }

    /// The widgets' copy of the blocked counts and of whether Mac protection is degraded.
    private func syncWidgetSummary() {
        let blocked = status?.blocked ?? widgetSummary.blocked
        let degraded = isDegraded
        guard blocked != widgetSummary.blocked || degraded != widgetSummary.macDegraded else { return }
        widgetSummary.blocked = blocked
        widgetSummary.macDegraded = degraded
        widgetSummary.save()
        WidgetRefresh.reload()
    }

    private static func frontmostOther() -> String? {
        let id = NSWorkspace.shared.frontmostApplication?.bundleIdentifier
        return id.flatMap { notAnApp.contains($0) ? nil : $0 }
    }

    /// wDNS itself and system UI that comes to the front without being what
    /// the user was using (the lock screen, the Dock, Spotlight).
    private static let notAnApp: Set<String> = [
        Bundles.app, "com.apple.loginwindow", "com.apple.dock", "com.apple.Spotlight",
        "com.apple.controlcenter", "com.apple.notificationcenterui",
    ]
}
