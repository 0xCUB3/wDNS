//
//  IOSModel+Features.swift
//  wDNS (iOS)
//
//  "Am I protected?", a pause that waits, modes, and Shortcuts and Focus.
//

import FamilyControls
import Foundation
import NetworkExtension
import UIKit

extension IOSModel {
    var state: ProtectionState {
        var facts = ProtectionState.Facts()
        facts.working = working
        facts.hasStandard = Plan.hasFree
        facts.needsPlan = !isLocalOnly && !Plan.shared.isAllowed && (enabled || delivered != nil)
        facts.pausingSoon = pendingPause != nil
        facts.on = phase != .off && phase != .paused
        facts.paused = phase == .paused
        facts.conflict = !isLocalOnly && relayBlocked
        switch phase {
        case .changesPending: facts.changesPending = true
        case .waitingForSystem:
            if isLocalOnly {
                facts.working = facts.working ?? (localLoss == nil
                    ? String(localized: "Turning on…") : String(localized: "Reconnecting"))
            } else if status == .invalid {
                facts.problem = .filterFailed(FilterConfiguration.invalidFilterHint)
            }
            // Running an older filter: it blocks, just not with the latest changes.
            else if status == .running && delivered != nil { facts.changesPending = true }
            else { facts.problem = .filterNotLoaded }
        case .stopped: facts.problem = .filterNotLoaded
        case .on: if !isLocalOnly && protectedCheck?.blocked == false { facts.problem = .filterIgnored }
        case .off, .paused: break
        }
        return ProtectionState(facts)
    }

    /// Under "Protected": how fresh the lists are, or that an update failed.
    var updateNote: String? {
        let (date, error) = isLocalOnly ? (localRecord?.date, localRecord?.error) : (lastBuild?.date, lastBuild?.error)
        if let error { return String(localized: "Update failed: \(error)") }
        return date.map { String(localized: "Updated \($0.formatted(.relative(presentation: .named)))") }
    }

    /// Setup ended without the plan: the filter it showed stops.
    func endPreview() async {
        await Plan.shared.endPreview()
        await FilterConfiguration.stopWithoutPlan(notify: false)
        await refresh()
    }

    /// Goes on without the plan.
    func useLocalDNS() async {
        await setLocalOnly(true)
        guard isLocalOnly else { return } // it didn't switch; don't turn on the other filter
        if phase == .off { await apply(allowInstall: true) }
    }

    func isAllowed(_ site: String) -> Bool {
        ListLookup.matches(ListLookup.key(site), in: Set(settings.allowed.map(ListLookup.key)))
    }

    /// Allows a site and puts it to use, unless wDNS is off or paused.
    func allowNow(_ site: String) { if allow(site) { applyIfOn() } }

    func applyIfOn() {
        if phase == .on || phase == .changesPending { Task { await apply() } }
    }

    /// Loads the user's changes; a filter already built for them is reused.
    func applyChanges() async {
        await apply(allowInstall: true, recreate: true, reusePrepared: true)
    }

    /// The one repair: ask again, and if that isn't enough, load the filter anew.
    func fix() async {
        if state == .notBlocking(.filterIgnored) {
            await recheckProtection()
            guard protectedCheck?.blocked == false else { return }
        }
        await apply(allowInstall: true, recreate: true, reusePrepared: true)
    }

    // MARK: Am I protected?

    /// Asks iOS whether it would block a domain the filter holds. Runs at
    /// most every ten minutes on its own (it's a real lookup), or now.
    func checkProtection(force: Bool = false, retries: Int = 0) async {
        guard !settings.localOnly else {
            protectedCheck = nil
            return
        }
        guard phase == .on || waitingForNightly, let activeTag = delivered, let probe = prefilter?.probe(for: activeTag) else {
            protectedCheck = nil
            return
        }
        func stillCurrent() -> Bool {
            !Task.isCancelled && !isLocalOnly && (phase == .on || waitingForNightly)
                && delivered == activeTag && Prefilter.delivered == activeTag
                && prefilter?.probe(for: activeTag) == probe
        }
        // Only throttle passing checks for the same active filter tag.
        if !force, let last = protectedCheck, last.blocked, last.tag == activeTag, Date().timeIntervalSince(last.date) < 600 { return }
        var verdict = await liveVerdict(probe)
        var remaining = retries
        while verdict == .allowed && remaining > 0 {
            try? await Task.sleep(for: .seconds(1.5))
            guard stillCurrent() else { return }
            verdict = await liveVerdict(probe)
            remaining -= 1
        }
        guard stillCurrent() else { return }
        // If an existing prefilter stored an unusual probe (e.g. a 63-char double-hyphen domain),
        // double-check a standard ad server from the user's lists before reporting a failure.
        if !waitingForNightly, verdict == .allowed, probe.count > 40 || probe.contains("--"), let filter = prefilter {
            for candidate in LiveTest.adServers where await FilterBuild.blocker(of: candidate, in: filter) != nil {
                let fallback = await liveVerdict(candidate)
                if fallback == .blocked {
                    verdict = .blocked
                    break
                }
                if fallback == .allowed { break }
            }
        }
        guard stillCurrent() else { return }
        // Treat .unknown (offline / transient timeout) as inconclusive instead of a false alarm.
        guard verdict != .unknown else { return }
        protectedCheck = (Date(), verdict == .blocked, activeTag)
        syncWidgetSummary()
    }

    /// The live test's view of this iPhone (LiveTestView).
    var liveTest: LiveTestSource {
        LiveTestSource(
            asksServer: !isLocalOnly,
            ready: { await self.waitUntilFiltering() },
            list: { site in
                if self.isLocalOnly {
                    let settings = self.settings
                    return await Task.detached(priority: .userInitiated) {
                        LocalDNS.blocker(of: site, settings: settings)
                    }.value
                }
                guard let filter = self.prefilter else { return nil }
                return await FilterBuild.blocker(of: site, in: filter)
            },
            verdict: { await self.liveVerdict($0) },
            knownBlocked: isLocalOnly ? nil : prefilter?.probe,
            // Home's own check may have run before iOS caught up.
            passed: { await self.checkProtection(force: true) }
        )
    }

    /// What iOS really does with a site right now.
    private func liveVerdict(_ site: String) async -> LiveTest.Verdict {
        #if DEBUG && targetEnvironment(simulator)
        if Self.simulatesFilter { return await liveTest.list(site) == nil ? .allowed : .blocked }
        #endif
        if isLocalOnly { return await LiveTest.resolve(site) }
        guard let url = URL(string: "https://\(site)\(site.contains("/") ? "" : "/")") else { return .unknown }
        return switch await NEURLFilter.verdict(for: url) {
        case .deny: .blocked
        case .allow: .allowed
        default: .unknown
        }
    }

    /// Checks whether another DNS blocker or VPN (such as NextDNS's "Block
    /// Bypass Methods") is blocking Apple's privacy relay, which stops iOS
    /// from starting NEURLFilter.
    func checkRelayConflict() async {
        guard !isLocalOnly, enabled || lastDisconnectError != nil else {
            relayBlocked = false
            return
        }
        if phase == .on && protectedCheck?.blocked != false {
            relayBlocked = false
            return
        }
        let control = Server.pir?.host() ?? "pir.wdns.app"
        let blocked = await RelayCheck.probe(controlHost: control)
        relayBlocked = blocked && !isLocalOnly && (enabled || lastDisconnectError != nil) && phase != .paused
        syncProtectionAlert()
    }

    // MARK: Pausing on purpose

    /// From the app's own menus: waits out Settings.pauseDelay first. Widgets,
    /// Control Center and Shortcuts call `pause` directly and skip the delay.
    func requestPause(seconds: TimeInterval) async {
        guard settings.pauseDelay > 0 else { await pause(seconds: seconds); return }
        pendingPause = PendingPause(seconds: seconds, startsAt: Date().addingTimeInterval(TimeInterval(settings.pauseDelay)))
        armPendingPause()
    }

    /// Starts the pending pause when its delay is over. Also run on launch,
    /// for a pause still waiting from before the app was closed.
    func armPendingPause() {
        pendingPauseTask?.cancel()
        guard let pending = pendingPause else { return }
        // The user is likely off to the site meanwhile: a short delay keeps
        // running in the background, and a longer one pauses on return for
        // what's left of the pause.
        let endBackground = backgroundTime("pause")
        pendingPauseTask = Task { [weak self] in
            defer { endBackground() }
            try? await Task.sleep(for: .seconds(max(0, pending.startsAt.timeIntervalSinceNow)))
            guard !Task.isCancelled, let self, self.pendingPause == pending else { return }
            self.pendingPause = nil
            let left = pending.seconds + min(0, pending.startsAt.timeIntervalSinceNow)
            if left > 0 { await self.pause(seconds: left) }
        }
    }

    func cancelPendingPause() {
        pendingPauseTask?.cancel()
        pendingPause = nil
    }

    func setPauseDelay(_ seconds: Int) { update { $0.pauseDelay = seconds } }
    func setAdvancedMode(_ on: Bool) { update { $0.advancedMode = on } }

    // MARK: Modes

    private func reloadLocalModesIfNeeded() {
        guard settings.localOnly else { return }
        Task { _ = await LocalDNS.reloadTunnel() }
    }

    func saveMode(_ mode: Mode) { update { $0.saveMode(mode) }; modes.apply(settings); reloadLocalModesIfNeeded() }

    func removeMode(_ id: String) { update { $0.removeMode(id) }; modes.forget(id); modes.apply(settings); reloadLocalModesIfNeeded() }

    /// On for `seconds` (nil: until turned off). A mode on for a while ends
    /// with wDNS closed too (ModeShields). Modes block through Screen Time,
    /// which asks once for access.
    func turnModeOn(_ id: String, for seconds: TimeInterval? = nil) async {
        if let problem = await ScreenTimeAccess.request() {
            messageOpensSettings = true
            message = problem
            return
        }
        turnMode(id, on: true, for: seconds)
    }

    func turnMode(_ id: String, on: Bool, for seconds: TimeInterval? = nil) {
        update { $0.setMode(id, on: on, for: seconds) }
        modes.apply(settings)
        reloadLocalModesIfNeeded()
    }

    func setFocusMode(_ id: String?) {
        update { $0.setFocusMode(id) }
        modes.apply(settings)
        reloadLocalModesIfNeeded()
    }
}

extension IOSModel: IntentHandling {
    func intentPause(minutes: Int) async { await pause(seconds: TimeInterval(minutes * 60)) }
    func intentResume() async { await resume() }
    func intentMode(_ id: String, on: Bool, minutes: Int?) async {
        if on { await turnModeOn(id, for: minutes.map { TimeInterval($0) * 60 }) } else { turnMode(id, on: false) }
    }
    func intentFocusMode(_ id: String?) async { setFocusMode(id) }
    func intentProtectionSummary() async -> String {
        await refresh()
        await checkProtection(force: true)
        return state.sentence
    }
}
