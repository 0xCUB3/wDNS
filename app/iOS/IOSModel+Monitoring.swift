//
//  IOSModel+Monitoring.swift
//  wDNS (iOS)
//
//  Observe Local DNS and URL filter changes and refresh the app after background work.
//

import Foundation
import NetworkExtension
import UIKit

extension IOSModel {
    func startWatchingLocalDNS() {
        guard localWatchTask == nil else { return }
        localWatchTask = Task { @MainActor [weak self] in
            for await state in LocalDNS.statusUpdates() {
                guard let self, !Task.isCancelled else { break }
                self.localEnabled = state.enabled
                self.localVPNStatus = state.status
                if state.enabled && state.status == .connected {
                    await self.refreshLocalDNSState()
                } else {
                    if state.status != .connecting && state.status != .reasserting {
                        self.localAcknowledgedGeneration = 0
                        self.localAcknowledgedDomains = 0
                    }
                    self.checkLocalStopped()
                    self.syncWidgetSummary()
                }
            }
        }
    }

    func stopWatchingLocalDNS() {
        localWatchTask?.cancel()
        localWatchTask = nil
        localStopCheck?.cancel()
        localStopCheck = nil
        localLoss = nil
    }

    func checkLocalStopped(rechecked: Bool = false) {
        localLoss = LocalDNSAlert.loss(wanted: settings.localOnly && LocalDNS.isWanted,
                                      enabled: localEnabled, status: localVPNStatus,
                                      rechecked: rechecked || localLoss == .stopped)
        guard localLoss == .reconnecting else {
            localStopCheck?.cancel()
            localStopCheck = nil
            return
        }
        guard localStopCheck == nil else { return }
        localStopCheck = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(LocalDNSAlert.delay)) } catch { return }
            // The app may have been suspended for the entire grace period.
            let latest = await LocalDNS.currentState()
            guard let self, !Task.isCancelled else { return }
            self.localStopCheck = nil
            self.localEnabled = latest.enabled
            self.localVPNStatus = latest.status
            self.checkLocalStopped(rechecked: true)
            if latest.status == .connected { await self.refreshLocalDNSState() }
            else { self.syncWidgetSummary() }
        }
    }

    func refreshLocalDNSState() async {
        let state = await LocalDNS.currentState()
        localEnabled = state.enabled
        localVPNStatus = state.status
        localDisconnectError = await LocalDNS.lastDisconnectError()
        if state.enabled && state.status == .connected {
            // Query status without flushing the tunnel's DNS cache unless its generation lags behind.
            if let reply = await LocalDNS.tunnelStatus() {
                if let expected = localRecord?.generation, reply.generation != expected,
                   let reloaded = await LocalDNS.reloadTunnel() {
                    localAcknowledgedGeneration = reloaded.generation
                    localAcknowledgedDomains = reloaded.domains
                } else {
                    localAcknowledgedGeneration = reply.generation
                    localAcknowledgedDomains = reply.domains
                }
            }
        } else if state.status != .connecting && state.status != .reasserting {
            localAcknowledgedGeneration = 0
            localAcknowledgedDomains = 0
        }
        checkLocalStopped()
        syncWidgetSummary()
    }

    // MARK: URL filter

    /// The URL filter's saved state, as the system has it now.
    func readFilterState() async {
        try? await manager.loadFromPreferences()
        let isEnabled = manager.isEnabled
        var next = await manager.status
        // Right after loading, a running filter can briefly read as invalid.
        if isEnabled && next == .invalid {
            try? await Task.sleep(for: .milliseconds(300))
            next = await manager.status
        }
        let err = await manager.lastDisconnectError
        let errText = err?.localizedDescription
        if !settings.localOnly, next != status || errText != lastDisconnectError {
            recordStatus(next, error: errText)
        }
        enabled = isEnabled
        status = next
        lastDisconnectError = settings.localOnly ? nil : errText
        delivered = Prefilter.delivered
        syncWidgetSummary()
    }

    private static func statusName(_ s: NEURLFilterManager.Status) -> String {
        switch s {
        case .invalid: "invalid"
        case .stopped: "stopped"
        case .starting: "starting"
        case .running: "running"
        case .stopping: "stopping"
        @unknown default: "unknown(\(s.rawValue))"
        }
    }

    private func recordStatus(_ next: NEURLFilterManager.Status, error: String? = nil) {
        let stamp = Date().formatted(.iso8601)
        let name = Self.statusName(next)
        let suffix = error.map { " err=\($0)" } ?? ""
        statusHistory.append("\(stamp) status=\(name)\(suffix)")
        if statusHistory.count > 12 { statusHistory.removeFirst(statusHistory.count - 12) }
        ProviderLog.append("app: status=\(name)\(suffix)")
    }

    func watchStatus() async {
        await readFilterState()
        await withTaskGroup(of: Void.self) { group in
            group.addTask { @MainActor in
                for await next in self.manager.handleStatusChange() {
                    let errText = (await self.manager.lastDisconnectError)?.localizedDescription
                    let changed = next != self.status || errText != self.lastDisconnectError
                    self.status = next
                    self.lastDisconnectError = self.settings.localOnly ? nil : errText
                    if !self.settings.localOnly, changed { self.recordStatus(next, error: errText) }
                    self.delivered = Prefilter.delivered
                    self.syncWidgetSummary()
                    guard !self.settings.localOnly else { continue }
                    if next == .running, let tag = self.prefilter?.tag, self.delivered == tag {
                        if Prefilter.cacheResetFor != tag {
                            await self.refresh()
                        } else {
                            self.relayBlocked = false
                            if self.protectedCheck?.blocked != true {
                                await self.checkProtection(force: true)
                            }
                        }
                    } else if next != .running {
                        await self.checkRelayConflict()
                    } else {
                        self.relayBlocked = false
                    }
                }
            }
            group.addTask { @MainActor in
                for await _ in self.manager.handleConfigChange() {
                    guard self.working == nil else { continue }
                    await self.readFilterState()
                    guard !self.settings.localOnly else { continue }
                    await self.checkRelayConflict()
                }
            }
        }
    }

    /// The provider can deliver new bits while the manager stays running.
    /// Observe the receipt on Home without rewriting the system configuration.
    func watchDelivery() async {
        while !Task.isCancelled, !isLocalOnly, phase == .waitingForSystem || isSyncingUpdate {
            do { try await Task.sleep(for: .seconds(5)) } catch { return }
            guard !isLocalOnly, phase == .waitingForSystem || isSyncingUpdate, working == nil,
                  !isRefreshing, let tag = prefilter?.tag, Prefilter.delivered == tag,
                  await manager.status == .running else { continue }
            await refresh()
        }
    }

    // MARK: Refresh

    /// On launch and whenever the app comes to the foreground: picks up a
    /// background build or a change the share sheet asked to apply, rebuilds
    /// for a new database version, and once the system holds the new filter,
    /// clears its cache of PIR answers BEFORE running the protection probe so
    /// a fresh database never trips a false alarm.
    func refresh() async {
        guard !isRefreshing else { return }
        CloudSync.shared.sync()
        isRefreshing = true
        defer {
            isRefreshing = false
            syncWidgetSummary()
        }
        if Settings.load().localOnly {
            await LocalDNS.resumeIfDue()
            settings = Settings.load()
            schedulePauseEnd()
            startWatchingLocalDNS()
            await refreshLocalDNSState()
            // apply doesn't refresh in Local DNS, so it can run in here.
            if localEnabled, working == nil, let requested = Settings.applyRequestDate, await apply(), lastApplyDelivered {
                Settings.clearApplyRequest(madeAt: requested)
            }
            localRecord = LocalBuildRecord.load()
            modes.apply(settings)
            relayBlocked = false
            lastDisconnectError = nil
            protectedCheck = nil
            return
        }
        await FilterConfiguration.stopWithoutPlan()
        await FilterConfiguration.resumeIfDue()
        settings = Settings.load()
        schedulePauseEnd()
        await readFilterState()
        var needsConfigSave = manager.pirServerURL != Server.pir
            || manager.pirPrivacyPassIssuerURL != Server.issuer
            || manager.pirAuthenticationToken != Server.accessToken
        if #available(iOS 27.0, *) {
            needsConfigSave = needsConfigSave || manager.urlParsingConfiguration.path.excluded != FilterConfiguration.desiredPathExcluded
        }
        if enabled, working == nil, needsConfigSave {
            do { try await configure(enabled: true) } catch { message = error.localizedDescription }
        }
        if enabled, working == nil {
            if let requested = Settings.applyRequestDate {
                settings = Settings.load()
                if let existing = Prefilter.load(), existing.matches(settings), existing.hasCompleteBits() {
                    if delivered == existing.tag && status == .running {
                        Settings.clearApplyRequest(madeAt: requested)
                    }
                } else {
                    // apply refreshes when it's done, so let it in, and finish here if it worked.
                    isRefreshing = false
                    let applied = await apply(reusePrepared: true)
                    isRefreshing = true
                    if applied && lastApplyDelivered {
                        Settings.clearApplyRequest(madeAt: requested)
                        return
                    }
                }
            } else {
                _ = await BackgroundUpdate.runIfNeeded(background: false)
            }
        }
        publishedCounts = Manifest.cachedCounts
        prefilter = Prefilter.load()
        lastBuild = BuildRecord.load()
        delivered = Prefilter.delivered
        if let p = prefilter, p.isSyncingAutomaticUpdate(delivered: delivered) {
            if syncingSince == nil { syncingSince = .now }
        } else {
            syncingSince = nil
        }
        if protectedCheck?.tag != delivered { protectedCheck = nil }
        modes.apply(settings)
        let justResetCache = await FilterConfiguration.refreshDeliveredFilter()
        await checkProtection(force: justResetCache, retries: justResetCache || waitingForNightly ? 3 : 0)
        if isEverywhereActive {
            everywhereVerified = await LiveTest.resolvesToSelfTest()
        }
        await checkRelayConflict()
    }

    // MARK: Diagnostics

    /// Versions, state and settings for a bug report; no browsing.
    func diagnostics() -> String {
        if settings.localOnly {
            return LocalDNS.diagnostics(
                settings: settings,
                phase: "\(phase)",
                enabled: localEnabled,
                status: localVPNStatus,
                record: localRecord,
                lastDisconnect: localDisconnectError
            )
        }
        let info = Bundle.main.infoDictionary ?? [:]
        let pirLabel = Server.pir.map { $0.host()?.hasSuffix(".local") == true ? "local" : $0.absoluteString } ?? "none"
        let dlLabel = Server.downloads.map { $0.host()?.hasSuffix(".local") == true ? "local" : $0.absoluteString } ?? "none"
        var lines = [
            "wDNS \(info["CFBundleShortVersionString"] ?? "?") (\(info["CFBundleVersion"] ?? "?"))",
            "\(UIDevice.current.systemName) \(UIDevice.current.systemVersion)",
            "URL filter installed: \(manager.controlProviderBundleIdentifier != nil)",
            "Phase: \(phase), enabled: \(enabled), status: \(Self.statusName(status)), syncingUpdate: \(isSyncingUpdate), fetchInterval: \(Int(manager.prefilterFetchInterval))s",
            "Lists: \(activeLists.joined(separator: ", "))\(isEverywhereActive ? " (wDNS Everywhere)" : ""), allowed: \(settings.allowed.count), blocked: \(settings.blocked.count), fail closed: \(settings.failClosed)",
            "Server: \(pirLabel), downloads: \(dlLabel)",
        ]
        if let p = prefilter {
            lines.append("Filter: database \(p.databaseVersion), \(p.bitCount) bits, complete: \(p.hasCompleteBits()), receipt matches: \(delivered == p.tag)")
            lines.append("Filter tags: current=\(p.tag), delivered=\(delivered ?? "none"), cacheResetFor=\(Prefilter.cacheResetFor ?? "none")")
        }
        if let b = lastBuild {
            lines.append("Last build: \(b.date.formatted(.iso8601)), \(b.domains) domains, background: \(b.background)\(b.error.map { ", error: \($0)" } ?? "")")
        }
        if let err = lastDisconnectError {
            lines.append("Last disconnect error: \(err)")
        }
        if !statusHistory.isEmpty {
            lines.append("Status history: \(statusHistory.joined(separator: " | "))")
        }
        lines.append("Apple relay blocked: \(relayBlocked), check: \(protectedCheck.map { $0.blocked ? "blocked" : "allowed" } ?? "none")")
        if #available(iOS 27.0, *) {
            lines.append("URL parsing: paths \(manager.urlParsingConfiguration.path.excluded ? "excluded (DNS-only fast path)" : "included (4 segments)")")
        }
        return lines.joined(separator: "\n")
    }
}
