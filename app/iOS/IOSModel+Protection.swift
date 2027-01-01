//
//  IOSModel+Protection.swift
//  wDNS (iOS)
//
//  Build, install, switch and pause the device’s filters.
//

import Foundation
import NetworkExtension
import UIKit
import os

extension IOSModel {
    // MARK: Building the filter

    /// Builds the filter from the current choices (or reuses an already-built
    /// complete filter when `reusePrepared` is true) and turns filtering on.
    /// Pass `recreate: true` only from explicit user actions (Apply Changes / Fix),
    /// since removing the profile asks iOS for consent again.
    @discardableResult
    func apply(allowInstall: Bool = false, recreate: Bool = false, reusePrepared: Bool = false) async -> Bool {
        guard working == nil else { return false }
        #if DEBUG && targetEnvironment(simulator)
        if Self.simulatesFilter { simulatedOn = true; return true }
        #endif
        // The share extension may have saved a rule since; build what's saved.
        settings = Settings.load()
        let local = settings.localOnly
        guard local || Plan.shared.isAllowed else { showingPlan = true; return false }
        let pauseAtStart = settings.pausedUntil
        // Set before any await, so a second tap can't start a second build.
        working = local ? String(localized: "Downloading lists…")
            : (reusePrepared ? String(localized: "Loading filter…") : String(localized: "Checking for updates…"))
        // The first build downloads about 60 MB; switching apps meanwhile
        // shouldn't fail it.
        let endBackground = backgroundTime("build")
        defer {
            working = nil
            endBackground()
            checkLocalStopped()
        }
        var deliveredOK = false
        do {
            if local {
                localRecord = try await LocalDNS.build(settings) { step in await self.show(step) }
                guard Settings.load().pausedUntil == pauseAtStart else { return false }
                working = String(localized: "Starting local DNS…")
                startWatchingLocalDNS()
                let started = try await LocalDNS.start()
                if let reply = started.reply {
                    localAcknowledgedGeneration = reply.generation
                    localAcknowledgedDomains = reply.domains
                    deliveredOK = reply.generation == localRecord?.generation
                } else {
                    deliveredOK = false
                }
            } else {
                let targetPrefilter = try await builtFilter(reusePrepared: reusePrepared)
                guard Settings.load().pausedUntil == pauseAtStart else { return false }
                let tag = targetPrefilter.tag
                // Skip destructive recreate if iOS already delivered this exact tag and is running.
                let currentStatus = await manager.status
                let shouldRecreate = (recreate || (allowInstall && Prefilter.delivered != tag))
                    && !(Prefilter.delivered == tag && currentStatus == .running && protectedCheck?.blocked != false)
                working = shouldRecreate ? String(localized: "Loading filter…") : String(localized: "Turning on…")
                try await configure(enabled: true, allowInstall: allowInstall || shouldRecreate, recreate: shouldRecreate)
                if shouldRecreate {
                    delivered = Prefilter.delivered
                    protectedCheck = nil
                }
                ProviderLog.append("app: apply recreate=\(shouldRecreate) reused=\(reusePrepared) tag=\(tag)")
                // Still "Turning on…" while iOS loads it, not a problem to fix.
                if shouldRecreate || currentStatus != .running || Prefilter.delivered != tag {
                    deliveredOK = await waitForDelivery(tag: tag, attempts: 30)
                } else {
                    let isRunning = await manager.status == .running
                    deliveredOK = Prefilter.delivered == tag && isRunning
                }
            }
            clearPause()
        } catch let limitError as PrefilterLimitError {
            let allowlistIDs = Set(Catalog.lists.filter(\.isAllowlist).map(\.id))
            overLimitFailure = PrefilterCapacity.OverLimitRecord(
                lists: Set(activeLists.filter { !allowlistIDs.contains($0) }),
                blockedCount: settings.blocked.count,
                neededBits: limitError.neededBits
            )
            ProviderLog.append("app: apply-over-limit needed=\(limitError.neededBits) limit=\(limitError.limitBits)")
            Self.log.error("apply: \(limitError.localizedDescription, privacy: .public)")
            messageOpensSettings = false
            message = limitError.localizedDescription
            return false
        } catch {
            ProviderLog.append("app: apply-error \(error.localizedDescription)")
            Self.log.error("apply: \(error.localizedDescription, privacy: .public)")
            messageOpensSettings = false
            message = error.localizedDescription
            return false
        }
        lastApplyDelivered = deliveredOK
        if local { await refreshLocalDNSState() } else { await refresh() }
        if deliveredOK { Haptics.success() }
        return true
    }

    /// The filter for the current choices: the one on disk if `reusePrepared`
    /// and it still fits them, or a new build.
    private func builtFilter(reusePrepared: Bool) async throws -> Prefilter {
        if reusePrepared, let existing = Prefilter.load(), existing.matches(settings), existing.hasCompleteBits() {
            prefilter = existing
            return existing
        }
        let result = try await FilterBuild.run(settings) { step in await self.show(step) }
        overLimitFailure = nil
        summary = result.summary
        publishedCounts = Manifest.cachedCounts
        prefilter = result.prefilter
        lastBuild = BuildRecord(date: .now, background: false, domains: result.summary.item_count, error: nil,
                                conflicts: result.summary.conflicts)
        lastBuild?.save()
        return result.prefilter
    }

    /// Builds the filter without turning anything on, so setup can do the slow
    /// part while the user reads and iOS asks for permission right away.
    /// Returns what went wrong, or nil when the filter is ready.
    func prepareFilter() async -> String? {
        guard working == nil else { return String(localized: "wDNS is busy. Try again in a moment.") }
        settings = Settings.load()
        guard !settings.localOnly else { return nil }
        working = String(localized: "Downloading lists…")
        let endBackground = backgroundTime("prepare")
        defer {
            working = nil
            endBackground()
        }
        do {
            _ = try await builtFilter(reusePrepared: true)
            return nil
        } catch { return error.localizedDescription }
    }

    /// Waits for iOS to load the filter (or for the local DNS tunnel to acknowledge). False if it takes over a minute.
    func waitUntilFiltering() async -> Bool {
        for _ in 0..<60 {
            if phase == .on {
                // Clears iOS's cached answers first, so the test asks fresh.
                if !settings.localOnly { await refresh() }
                return phase == .on
            }
            if settings.localOnly {
                await refreshLocalDNSState()
                if phase == .on { return true }
            } else {
                delivered = Prefilter.delivered
                status = await manager.status
            }
            do { try await Task.sleep(for: .seconds(1)) } catch { return false }
        }
        return phase == .on
    }

    private func show(_ step: String) { working = step }

    /// Asks iOS for time to finish if the user leaves the app meanwhile.
    /// Call the result when done.
    func backgroundTime(_ name: String) -> () -> Void {
        var id = UIBackgroundTaskIdentifier.invalid
        let end = {
            if id != .invalid { UIApplication.shared.endBackgroundTask(id) }
            id = .invalid
        }
        id = UIApplication.shared.beginBackgroundTask(withName: name) { end() }
        return end
    }

    /// Ends a pause (or forgets one that ran out) without touching filtering.
    private func clearPause() {
        pauseEnd?.cancel()
        if Settings.load().pausedUntil != 0 { update { $0.pausedUntil = 0 } }
        FilterConfiguration.cancelPauseNotification()
    }

    func turnOff() async {
        guard working == nil else { return }
        cancelPendingPause()
        if settings.localOnly {
            let stopped = await LocalDNS.stop(remove: false)
            await refreshLocalDNSState()
            if !stopped {
                messageOpensSettings = false
                message = String(localized: "Couldn’t turn off local DNS. Try again.")
                return
            }
        } else {
            do { try await configure(enabled: false) } catch {
                messageOpensSettings = false
                message = error.localizedDescription
                return
            }
        }
        lastDisconnectError = nil
        relayBlocked = false
        protectedCheck = nil
        clearPause()
    }

    // MARK: Settings

    /// Leave Off alone. Keep the prior configuration until its replacement starts.
    func setLocalOnly(_ on: Bool) async {
        let recoveringFromExpiredPlan = on && !Plan.shared.isAllowed
        guard working == nil, (!isPaused || recoveringFromExpiredPlan), settings.localOnly != on else { return }
        if recoveringFromExpiredPlan && isPaused { clearPause() }
        let wasOn = on ? enabled : localEnabled
        // Local DNS keeps running until there's a plan to switch with.
        if !on, wasOn, !Plan.shared.isAllowed { showingPlan = true; return }
        working = String(localized: "Switching filters…")
        if on {
            do { if enabled { try await configure(enabled: false) } }
            catch { working = nil; messageOpensSettings = false; message = error.localizedDescription; return }
        } else {
            stopWatchingLocalDNS()
            guard await LocalDNS.stop() else {
                working = nil
                startWatchingLocalDNS()
                messageOpensSettings = false
                message = String(localized: "Couldn’t stop local DNS to switch. Try again.")
                return
            }
            localEnabled = false
            localVPNStatus = .invalid
        }
        relayBlocked = false
        lastDisconnectError = nil
        protectedCheck = nil
        update { $0.localOnly = on }
        Setup.shared.choseMethod()
        working = nil
        if !wasOn {
            if on { startWatchingLocalDNS() } else { _ = await LocalDNS.stop(remove: true) }
            await refresh()
            return
        }
        if await apply(allowInstall: !on) {
            if !on { _ = await LocalDNS.stop(remove: true) }
            return
        }
        update { $0.localOnly = !on }
        do {
            if on {
                stopWatchingLocalDNS()
                _ = await LocalDNS.stop(remove: true)
                if !isPaused { try await configure(enabled: true) }
            } else {
                if enabled { try await configure(enabled: false) }
                startWatchingLocalDNS()
                if !isPaused { _ = try await LocalDNS.start() }
            }
        } catch { messageOpensSettings = false; message = error.localizedDescription }
        await refresh()
    }

    func setResolver(_ resolver: Resolver) async {
        update { $0.resolver = resolver }
        if settings.localOnly {
            if let reply = await LocalDNS.reloadTunnel(), reply.generation > 0 {
                localAcknowledgedGeneration = reply.generation
            }
        }
    }

    /// Saved to the system configuration right away; no rebuild needed.
    func setFailClosed(_ on: Bool) async {
        update { $0.failClosed = on }
        guard enabled, !settings.localOnly else { return }
        do { try await configure(enabled: true) } catch { message = error.localizedDescription }
    }

    // MARK: Pause

    /// Turns filtering off for a while, for a site whose anti-adblock wall
    /// won't let you in (build plan §1, cameren). The built filter stays, so
    /// resuming is instant.
    /// Only while filtering is on or paused: Control Center's toggle and
    /// Shortcuts can ask when it's off, and pausing then would turn it on
    /// when the pause ends.
    func pause(seconds: TimeInterval) async {
        guard working == nil else { return }
        do {
            if settings.localOnly {
                await refreshLocalDNSState()
                guard phase != .off || isPaused else { throw WDNSError(message: String(localized: "wDNS is off, so there's nothing to pause.")) }
                guard await LocalDNS.stop(remove: false) else {
                    throw WDNSError(message: String(localized: "Couldn’t turn off local DNS. Try again."))
                }
            } else {
                try await manager.loadFromPreferences()
                guard manager.isEnabled || isPaused else { throw WDNSError(message: String(localized: "wDNS is off, so there's nothing to pause.")) }
                try await configure(enabled: false)
            }
        } catch {
            message = error.localizedDescription
            return
        }
        // A pause from a widget or Shortcut replaces one still waiting out its delay.
        if pendingPause != nil { cancelPendingPause() }
        update { $0.pause(for: UInt64(max(0, seconds))) }
        let end = Date(timeIntervalSince1970: TimeInterval(settings.pausedUntil))
        schedulePauseEnd()
        BackgroundUpdate.schedule()
        pauseNotificationDenied = !(await FilterConfiguration.notifyWhenPauseEnds(end))
        if settings.localOnly { await refreshLocalDNSState() }
    }

    func schedulePauseEnd() {
        pauseEnd?.cancel()
        guard isPaused else { return }
        let left = TimeInterval(settings.pausedUntil) - Date().timeIntervalSince1970
        pauseEnd = Task { [weak self] in
            try? await Task.sleep(for: .seconds(max(0, left) + 1))
            guard !Task.isCancelled else { return }
            await self?.refresh()
        }
    }

    /// Until the start of tomorrow (DST-safe), after the pause delay like any pause.
    func pauseUntilTomorrow() async {
        await requestPause(seconds: TimeInterval(Settings.secondsUntilTomorrow()))
    }

    /// Ends a pause, or one waiting out its delay. Does nothing when wDNS
    /// wasn't paused: Shortcuts' Resume mustn't turn on a filter turned off.
    func resume() async {
        cancelPendingPause()
        settings = Settings.load()
        guard settings.pausedUntil > 0 else { return }
        if settings.localOnly, !FileManager.default.fileExists(atPath: LocalDNS.snapshotURL.path) {
            await apply()
            return
        }
        do {
            if settings.localOnly { _ = try await LocalDNS.start() } else { try await configure(enabled: true) }
            clearPause()
        } catch {
            message = error.localizedDescription
        }
        if settings.localOnly { await refreshLocalDNSState() }
    }

    // MARK: URL filter checks and configuration

    /// Re-runs the live protection probe when the user taps Fix.
    /// Checks first before resetting PIR cache so an already-working filter
    /// isn't disrupted, and retries briefly while PIR parameters settle.
    func recheckProtection() async {
        guard working == nil, !settings.localOnly else { return }
        working = String(localized: "Checking…")
        defer { working = nil }
        await readFilterState()
        if phase == .on {
            await checkProtection(force: true)
            if protectedCheck?.blocked == true {
                await checkRelayConflict()
                return
            }
            protectedCheck = nil
            try? await resetCache()
        }
        await checkProtection(force: true, retries: 3)
        await checkRelayConflict()
    }

    @discardableResult
    private func waitForDelivery(tag: String, attempts: Int = 20) async -> Bool {
        for _ in 0..<attempts {
            delivered = Prefilter.delivered
            status = await manager.status
            if delivered == tag && status == .running {
                syncWidgetSummary()
                return true
            }
            try? await Task.sleep(for: .milliseconds(300))
        }
        syncWidgetSummary()
        return false
    }

    func configure(enabled: Bool, allowInstall: Bool = false, recreate: Bool = false) async throws {
        do { try await FilterConfiguration.save(enabled: enabled, allowInstall: allowInstall, recreate: recreate) }
        catch { await readFilterState(); throw error }
        self.enabled = manager.isEnabled
        status = await manager.status
        syncWidgetSummary()
    }

    /// A new prefilter means a new database on the server, which answers
    /// only for its own parameters: without a refresh iOS keeps asking with
    /// the old ones, the server says they're gone, and every site is allowed.
    func resetCache() async throws {
        try await manager.loadFromPreferences()
        try await manager.refreshPIRParameters()
        try await manager.resetPIRCache()
    }
}
