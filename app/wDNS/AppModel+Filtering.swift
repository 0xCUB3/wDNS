//
//  AppModel+Filtering.swift
//  wDNS
//
//  Coordinate the network extension and the system URL filter as protection changes.
//

import Foundation
import NetworkExtension

extension AppModel {
    /// Runs extension configuration changes one after another, so one that
    /// finishes late can't undo a newer one (Turn On racing a switch to URL
    /// Filter Only). A wait for approval ends with cancelTurningOn.
    func serially(_ work: @escaping @MainActor () async -> Void) async {
        let previous = extensionWork
        let mine = Task { await previous?.value; await work() }
        extensionWork = mine
        await mine.value
    }

    /// Sends settings to the extension and waits until it has applied them,
    /// which may include downloading lists and rebuilding. Status is polled
    /// quickly meanwhile, so progress shows.
    func apply() async {
        let result = await tracking(nil) { await $0.reload() }
        if !result.ok, result.delivered, settings.enabled, !isURLFilterOnly { message = result.message }
        if let invalid = status?.invalidRules, !invalid.isEmpty {
            message = String(localized: "These rules can't be matched: \(invalid.joined(separator: ", "))")
        }
    }

    /// Runs an extension request, polling status meanwhile so its progress
    /// shows, and refreshes once it's done.
    func tracking(
        _ label: String?,
        _ request: (ProviderClient) async -> ProviderClient.Reply
    ) async -> ProviderClient.Reply {
        if let label { task = label }
        let poll = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(500))
                await self?.refresh()
            }
        }
        let result = await request(provider)
        poll.cancel()
        if label != nil { task = nil }
        await refresh()
        return result
    }

    /// Turns the content filter on when a setting needs it and off when none
    /// does. It is configured only the first time it is needed.
    func syncContentFilter() async {
        guard settings.enabled, !isURLFilterOnly else { return }
        do {
            try await controller.setContentFilter(enabled: settings.needsContentFilter)
        } catch {
            message = error.localizedDescription
        }
    }

    // MARK: Protection controls

    /// Paused by hand (a Wi-Fi network wDNS is off on is shown apart).
    var isPaused: Bool {
        Core.isPaused(now: UInt64(Date().timeIntervalSince1970), until: settings.pausedUntil)
    }

    func cancelTurningOn() {
        controller.cancelPending()
        task = nil
        if settings.enabled { Task { await setEnabled(false) } }
    }

    func setEnabled(_ on: Bool) async {
        if !on {
            // A Turn On still waiting for approval mustn't turn wDNS back on later.
            controller.cancelPending()
            cancelPendingPause()
        }
        if isURLFilterOnly {
            if on { syncError = nil }
            update { $0.enabled = on }
            await checkProtection()
            return
        }
        // Turning on already; the approval card is showing.
        if on, extensionState == .activating || extensionState == .needsApproval { return }
        await serially { [self] in
            guard on else {
                do {
                    try await controller.setDNSProxy(enabled: false)
                    update { $0.enabled = false }
                    await apply()
                } catch {
                    message = error.localizedDescription
                }
                return
            }
            guard !isURLFilterOnly else { return }
            task = String(localized: "Turning on…")
            do {
                try await controller.activate()
                try await controller.setDNSProxy(enabled: true)
                update { $0.enabled = true }
                if settings.needsContentFilter { try await controller.setContentFilter(enabled: true) }
            } catch {
                task = nil
                if !(error is CancellationError) { update { $0.enabled = false }; message = error.localizedDescription }
                return
            }
            task = nil
            await apply()
        }
    }

    /// Switches between Mac's three modes: Local, Local + URL Paths, and URL Filter Only.
    func setFilterMethod(_ mode: FilterMethod, preserveExpiredMethod: Bool = false) {
        Setup.shared.choseMethod()
        if !preserveExpiredMethod { savedExpiredMethod.save(nil) }
        guard mode != filterMethod else { return }
        guard mode == .local || Plan.shared.isAllowed else {
            showingPlan = true
            return
        }
        let wasURLFilterOnly = isURLFilterOnly
        if mode == .urlFilterOnly { controller.cancelPending(); task = nil }
        syncError = nil
        // Leaving Local + URL Paths for Local removes the URL filter (reconcileURLFilter).
        update { $0.use(mode) }
        switch mode {
        case .local, .localAndURLPaths:
            if !wasURLFilterOnly { Task { await apply(); await syncContentFilter() } }
            if wasURLFilterOnly, settings.enabled { Task { await setEnabled(true) } }
            if mode == .local {
                confirm(settings.resolver.isEverywhere
                        ? String(localized: "Switched to the free version.")
                        : String(localized: "Switched to the free version. wDNS is never contacted."))
            }
        case .urlFilterOnly:
            recent = []
            status = nil
            Task {
                await serially { [self] in
                    do {
                        try await controller.setDNSProxy(enabled: false)
                        try await controller.setContentFilter(enabled: false)
                    } catch {
                        message = error.localizedDescription
                    }
                }
                await checkProtection()
            }
            confirm(String(localized: "Now works with VPNs."))
        }
    }

    /// Bought, renewed, refunded or run out: the URL filter follows.
    func planChanged() async {
        if Plan.shared.isAllowed {
            if showingPlan {
                // Bought from the free version: add the URL filter to it. Paying mustn't
                // leave only the free one running.
                let method = filterMethod == .local ? .localAndURLPaths : filterMethod
                showingPlan = false
                setFilterMethod(method)
            } else if savedExpiredMethod.load() == "localAndURLPaths", filterMethod == .local {
                // Automatically restore combined mode once a lapsed plan renews.
                savedExpiredMethod.save(nil)
                setFilterMethod(.localAndURLPaths)
            }
        } else if isURLPathsMode {
            // Remember combined mode before stepping down so renewal restores it automatically.
            savedExpiredMethod.save("localAndURLPaths")
            setFilterMethod(.local, preserveExpiredMethod: true)
        }
        reconcileURLFilter()
        await checkProtection()
    }

    /// Setup ended without the paid version: what it showed stops. the free version, if it ran beside it, goes on.
    func endPreview() async {
        await Plan.shared.endPreview()
        guard !Plan.shared.isAllowed else { return }
        if isURLFilterOnly { await setEnabled(false) } else { setFilterMethod(.local) }
    }

    // MARK: URL filter

    func refreshURLPaths(recreate: Bool = false) {
        guard urlFilterActive, !urlPathBusy else { return }
        nextCacheAttempt = .distantPast
        reconcileURLFilter(userRefresh: !recreate, recreate: recreate)
    }

    /// Effective allowlist for MacURLFilter (permanent allows + active temporary allows).
    var effectiveURLAllows: [String] {
        let now = UInt64(Date().timeIntervalSince1970)
        let temp = settings.allowedUntil.filter { $0.value > now }.map(\.key)
        return Array(Set(settings.allowed + temp)).sorted()
    }

    /// Whether macOS's URL filter should be filtering right now.
    var urlFilterActive: Bool {
        // The one gate for the plan on the Mac: the URL filter runs only while this is true.
        guard settings.enabled && !isPaused && settings.offOnNetwork == nil && usesURLFilter && Plan.shared.isAllowed else { return false }
        return isURLFilterOnly || settings.selectedLists.contains("url-paths")
    }

    /// Single serialized reconciliation loop for macOS 26+ native URL filtering.
    /// Cancels any stale build and waits for it, so its save can't land after
    /// a newer one (a Pause, Off or mode switch).
    func reconcileURLFilter(userRefresh: Bool = false, recreate: Bool = false) {
        guard #available(macOS 26.0, *) else { return }
        let previous = urlFilterTask
        previous?.cancel()
        syncError = nil
        guard usesURLFilter else {
            // Local: wDNS servers aren't contacted, so the configuration goes.
            urlPathBusy = false
            urlFilterDelivered = false
            urlFilterRunning = false
            urlFilterTask = Task { [weak self] in
                await previous?.value
                guard !Task.isCancelled else { return }
                do { try await MacURLFilter.remove() } catch { self?.syncError = error.localizedDescription }
            }
            return
        }
        let mode: MacURLFilter.Mode = isURLFilterOnly ? .full : .pathsOnly
        let active = urlFilterActive
        let snapshotSettings = settings
        let allows = effectiveURLAllows
        urlPathBusy = active
        urlFilterTask = Task { [weak self] in
            await previous?.value
            guard !Task.isCancelled else { return }
            do {
                let result = try await MacURLFilter.sync(
                    mode: mode,
                    enabled: active,
                    settings: snapshotSettings,
                    allowed: allows,
                    recreate: recreate,
                    stillActive: { [weak self] in self?.urlFilterActive ?? false }
                )
                guard !Task.isCancelled, let self else { return }
                self.urlPathBusy = false
                if let result {
                    self.overLimitFailure = nil
                    self.prefilter = Prefilter.load()
                    self.publishedCounts = Manifest.cachedCounts
                    self.urlFilterDelivered = result.delivered
                    self.urlFilterRunning = result.running
                    if result.delivered { self.wasRunning = true }
                    if result.itemCount > 0 {
                        self.urlFilterCount = result.itemCount
                        self.urlFilterUpdated = .now
                        Self.savedCount.save(result.itemCount)
                        Self.savedUpdated.save(self.urlFilterUpdated)
                    }
                    if userRefresh && result.delivered {
                        self.confirm(result.itemCount == 0 ? String(localized: "URL filter is up to date.") : String(localized: "URL filter updated."))
                    }
                }
                await self.checkProtection()
            } catch is CancellationError {
                return
            } catch let limitError as PrefilterLimitError {
                guard !Task.isCancelled, let self else { return }
                self.urlPathBusy = false
                let allowlistIDs = Set(Catalog.lists.filter(\.isAllowlist).map(\.id))
                let blocked = Set(snapshotSettings.blocked + snapshotSettings.activeModes().flatMap(\.domains))
                self.overLimitFailure = PrefilterCapacity.OverLimitRecord(
                    lists: Set(snapshotSettings.effectiveLists(planAllowed: true).filter { !allowlistIDs.contains($0) }),
                    blockedCount: blocked.count,
                    neededBits: limitError.neededBits
                )
                self.syncError = limitError.localizedDescription
                await self.checkProtection()
            } catch {
                guard !Task.isCancelled, let self else { return }
                self.urlPathBusy = false
                self.syncError = error.localizedDescription
                await self.checkProtection()
            }
        }
    }

    @available(macOS 26.0, *)
    func refreshURLStatus() async {
        guard urlFilterActive else {
            wasRunning = false
            urlFilterDelivered = false
            urlFilterRunning = false
            urlFilterManagerState = "inactive"
            urlFilterManagerEnabled = nil
            cacheError = nil
            return
        }
        guard !urlPathBusy else { return }
        let manager = NEURLFilterManager.shared
        var state = await manager.status
        if state == .invalid {
            try? await manager.loadFromPreferences()
            state = await manager.status
        }
        guard urlFilterActive, !urlPathBusy else { return }
        urlFilterManagerState = String(describing: state)
        urlFilterManagerEnabled = manager.isEnabled
        urlFilterRunning = state == .running
        let tag = Prefilter.load()?.runningTag(running: state == .running, delivered: Prefilter.delivered)
        urlFilterDelivered = tag != nil
        if state == .running {
            wasRunning = true
            // A new database can require new PIR parameters. Keep retrying after an offline wake.
            guard let tag, Prefilter.cacheResetFor != tag,
                  Date.now >= nextCacheAttempt else { return }
            nextCacheAttempt = Date.now.addingTimeInterval(60)
            do {
                try await manager.refreshPIRParameters()
                try await manager.resetPIRCache()
                Prefilter.cacheResetFor = tag
                nextCacheAttempt = .distantPast
                cacheError = nil
            } catch { cacheError = error.localizedDescription }
        } else if (state == .stopped || state == .invalid), wasRunning, urlPathError == nil {
            // Retry once per interruption. Respect an explicit system opt-out.
            wasRunning = false
            do {
                try await manager.loadFromPreferences()
                guard urlFilterActive, !urlPathBusy else { return }
                guard manager.isEnabled else {
                    syncError = String(localized: "URL filtering is off in System Settings → Network → Filters.")
                    return
                }
                Prefilter.cacheResetFor = nil
                reconcileURLFilter()
            } catch { syncError = error.localizedDescription }
        }
    }
}
