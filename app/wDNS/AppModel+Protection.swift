//
//  AppModel+Protection.swift
//  wDNS
//
//  "Am I protected?", allowing for a while, modes, a pause that waits, and
//  turning off on chosen Wi-Fi networks.
//

import AppKit
import CoreLocation
import CoreWLAN
import Foundation
import Network
import UserNotifications

/// What Home says about protection, from a real lookup.
enum Protection: Equatable {
    case checking
    case protected
    case off
    case paused
    case offOnNetwork(String)
    /// Lookups aren't reaching wDNS: another VPN or DNS app took over.
    case bypassed
    /// A Wi-Fi sign-in page; the network's DNS is in use until it's gone.
    case signingIn
    /// The encrypted resolver can't be reached.
    case resolverDown
    case waitingForURL, urlFailed, urlPathsNotWorking, noLists, helperUnavailable
}

struct PendingPause: Equatable {
    var seconds: UInt64
    var startsAt: Date
}

extension AppModel {
    /// Where macOS asks you to approve the DNS extension.
    static let extensionSettings = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!

    var state: ProtectionState {
        var facts = ProtectionState.Facts()
        facts.needsApproval = !isURLFilterOnly && extensionState == .needsApproval
        facts.working = working
        facts.on = settings.enabled
        // Local DNS goes on blocking without a plan; only the URL filter stops.
        facts.needsPlan = settings.enabled && isURLFilterOnly && !Plan.shared.isAllowed
        facts.pausingSoon = settings.enabled && pendingPause != nil
        facts.paused = settings.enabled && isPaused
        facts.offNetwork = settings.offOnNetwork
        switch protection {
        case .checking: if settings.enabled { facts.working = working ?? String(localized: "Checking…") }
        case .bypassed: facts.conflict = settings.enabled
        case .signingIn: facts.problem = .wifiSignIn
        case .resolverDown: facts.problem = .resolverDown
        case .waitingForURL: facts.problem = .filterNotLoaded
        case .urlFailed: facts.problem = urlPathError.map { .filterFailed($0) } ?? .filterNotLoaded
        case .urlPathsNotWorking: facts.problem = .urlPathsNotWorking(urlPathError)
        case .noLists: facts.problem = .noLists
        case .helperUnavailable: facts.problem = .extensionSilent
        case .protected, .off, .paused, .offOnNetwork: break
        }
        return ProtectionState(facts)
    }

    /// Under "Protected": how fresh the filter is, or which DNS is in use.
    var stateNote: String {
        if isURLFilterOnly {
            return urlFilterUpdated.map { String(localized: "Updated \($0.formatted(.relative(presentation: .named)))") } ?? ""
        }
        if let status, status.resolverDegraded, !status.captivePortal, status.route == .plaintext {
            return String(localized: "\(settings.resolver.name) isn’t responding. Using network DNS for now.")
        }
        return ""
    }

    /// What the state's button does, for Home and the menu bar.
    func run(_ action: ProtectionState.Action) {
        switch action {
        case .openSystemSettings: NSWorkspace.shared.open(Self.extensionSettings)
        case .turnOn:
            if Setup.shared.openIfSkipped(choseMethod: usesURLFilter) { return }
            Task { await setEnabled(true) }
        case .resume: resume()
        case .cancelPause: cancelPendingPause()
        case .useNetworkDNS: setFallback(.system)
        case .chooseLists: screen = .filters
        case .useStandard: setFilterMethod(.local)
        case .seePlans: showingPlan = true
        case .explainConflict:
            if #available(macOS 26.0, *) {
                message = String(localized: "Lookups are going around wDNS. Turn off any other DNS app, or turn off custom DNS in your VPN app. If you need to keep it, choose Block More Ads in Settings and turn on Work with VPNs.")
            } else {
                message = String(localized: "Lookups are going around wDNS. Turn off any other DNS app, or turn off custom DNS in your VPN app.")
            }
        case .fix, .applyChanges: Task { await fix() }
        }
    }

    func isAllowed(_ site: String) -> Bool {
        ListLookup.matches(ListLookup.key(site), in: Set(settings.allowed.map(ListLookup.key)))
    }

    /// The one repair, for whichever part stopped.
    private func fix() async {
        if urlFilterActive, urlPathError != nil || !urlFilterDelivered {
            // An error may pass by itself; a filter macOS never loaded needs the prompt again.
            refreshURLPaths(recreate: urlPathError == nil)
        } else if !isURLFilterOnly {
            await setEnabled(false)
            await setEnabled(true)
        }
    }

    // MARK: Am I protected?

    /// Resolves the name only wDNS answers. Anything else means lookups go
    /// around it, which is what a VPN with its own DNS or another DNS app
    /// does, and nothing else would tell you.
    func checkProtection() async {
        defer { syncProtectionAlert() }
        protectionChecks += 1
        let check = protectionChecks
        guard settings.enabled else { protection = .off; return }
        if let network = settings.offOnNetwork { protection = .offOnNetwork(network); return }
        if isPaused { protection = .paused; return }
        let hasBlockingInputs = !activeLists.isEmpty
            || !settings.blocked.isEmpty
            || !settings.activeModes().flatMap(\.domains).isEmpty
        if !hasBlockingInputs {
            protection = .noLists
            return
        }
        if isURLFilterOnly {
            protection = urlPathError != nil ? .urlFailed : urlFilterDelivered ? .protected : .waitingForURL
            return
        }
        guard status != nil else { protection = .helperUnavailable; return }
        let reached = await LiveTest.resolvesToSelfTest()
        // A newer check (after Pause, Off or a switch) already said where things stand.
        guard check == protectionChecks else { return }
        // Plaintext DNS is the fallback the user chose, so it isn't "can't be reached".
        if !reached {
            protection = .bypassed
        } else if status?.captivePortal == true {
            protection = .signingIn
        } else if status?.resolverDegraded == true && status?.route != .plaintext {
            protection = .resolverDown
        } else if status?.filterAvailable == false {
            protection = .noLists
        } else if isURLPathsMode, Plan.shared.isAllowed, !urlPathBusy,
                  settings.selectedLists.contains("url-paths"),
                  urlPathError != nil || (!urlFilterDelivered && !(urlFilterRunning && Prefilter.delivered != nil)) {
            protection = .urlPathsNotWorking
        } else {
            protection = .protected
        }
    }

    func syncProtectionAlert() {
        switch protectionAlert.update(state) {
        case .notify(let title, let body):
            Task {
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
                try? await center.add(UNNotificationRequest(identifier: "stopped", content: content, trigger: nil))
            }
        case .clear:
            UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["stopped"])
        case nil:
            break
        }
    }

    /// Lookups go around wDNS, the resolver is down, or no list is loaded:
    /// what Home, the menu bar and the widgets warn about.
    var isDegraded: Bool {
        switch protection {
        case .bypassed, .resolverDown, .noLists, .waitingForURL, .urlFailed, .helperUnavailable: true
        default: false
        }
    }

    // MARK: Allow for a while

    /// Allows `domain` and its subdomains for `seconds`, in every app. The
    /// extension checks the time itself, so it ends without anything to do.
    func allow(_ domain: String, for seconds: TimeInterval) {
        let now = UInt64(Date().timeIntervalSince1970)
        updateAndApply { s in
            s.allowedUntil = s.allowedUntil.filter { $0.value > now }
            s.allowedUntil[domain] = now + UInt64(seconds)
        }
    }

    func endTemporaryAllow(_ domain: String) {
        updateAndApply { $0.allowedUntil[domain] = nil }
    }

    /// Domains allowed for a while, soonest to end first.
    var temporaryAllows: [(domain: String, until: Date)] {
        let now = UInt64(Date().timeIntervalSince1970)
        return settings.allowedUntil.filter { $0.value > now }
            .map { ($0.key, Date(timeIntervalSince1970: TimeInterval($0.value))) }
            .sorted { $0.1 < $1.1 }
    }

    // MARK: Modes

    func saveMode(_ mode: Mode) {
        let saved = updateAndApply { $0.saveMode(mode) }
        if saved, isURLFilterOnly, !mode.domains.isEmpty {
            let domains = mode.domains.map(ListLookup.key)
            let jws = Plan.shared.entitlementJWS
            Task { _ = await FilterFeed.submit(to: Server.submit, token: Server.accessToken, domains: domains, lists: [], jws: jws) }
        }
    }

    func removeMode(_ id: String) { updateAndApply { $0.removeMode(id) } }

    /// Turns a mode on for `seconds` (nil: until turned off), or off now,
    /// including a scheduled one until its window ends.
    func turnMode(_ id: String, on: Bool, for seconds: TimeInterval? = nil) {
        updateAndApply { $0.setMode(id, on: on, for: seconds) }
    }

    /// For the Focus filter and Shortcuts: which mode a Focus turned on.
    func setFocusMode(_ id: String?) {
        updateAndApply { $0.setFocusMode(id) }
    }

    // MARK: Pausing on purpose

    /// Pauses, after the delay the user chose to make pausing deliberate.
    func requestPause(seconds: UInt64) {
        guard settings.pauseDelay > 0 else { pause(seconds: seconds); return }
        pendingPauseTask?.cancel()
        let delay = TimeInterval(settings.pauseDelay)
        pendingPause = PendingPause(seconds: seconds, startsAt: Date().addingTimeInterval(delay))
        pendingPauseTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(delay))
            guard !Task.isCancelled, let self, let pending = self.pendingPause else { return }
            self.pause(seconds: pending.seconds)
        }
    }

    func cancelPendingPause() {
        pendingPauseTask?.cancel()
        pendingPause = nil
    }

    /// Apps set to Block internet: the extension keeps blocking them while DNS filtering is paused.
    var hasInternetBlocks: Bool { settings.apps.contains { $0.mode == .blockInternet } }

    /// When a timed pause ends, for PauseCountdown.
    var pausedUntilDate: Date { Date(timeIntervalSince1970: TimeInterval(settings.pausedUntil)) }

    /// Shown after the countdown while a pause is on: what stays blocked anyway.
    var pauseNote: String? { !isURLFilterOnly && hasInternetBlocks ? String(localized: "apps set to Block internet stay blocked") : nil }

    func setPauseDelay(_ seconds: Int) { update { $0.pauseDelay = seconds } }
    func setAdvancedMode(_ on: Bool) { update { $0.advancedMode = on } }

    // MARK: Off on chosen networks

    func networkChanged(to network: String?) {
        let off = network.flatMap { settings.offNetworks.contains($0) ? $0 : nil }
        guard off != settings.offOnNetwork else { return }
        updateAndApply { $0.offOnNetwork = off }
    }

    /// Adds the Wi-Fi network the Mac is on now. Reading its name needs
    /// Location access, which macOS asks for once.
    func addCurrentNetwork() async {
        guard let name = await networks.currentNetwork() else {
            if networks.locationAuthorized {
                message = String(localized: "This Mac isn't connected to a Wi-Fi network.")
            } else {
                message = String(localized: "wDNS couldn't read the Wi-Fi network's name. macOS needs Location access for it: System Settings > Privacy & Security > Location Services.")
            }
            return
        }
        update { if !$0.offNetworks.contains(name) { $0.offNetworks.append(name) } }
        networks.start(watching: true)
        networkChanged(to: name)
    }

    func removeNetwork(_ name: String) {
        update { $0.offNetworks.removeAll { $0 == name } }
        networks.start(watching: !settings.offNetworks.isEmpty)
        networkChanged(to: networks.lastNetwork)
    }

    // MARK: Protection extras

    func setStopBypasses(_ on: Bool) { updateAndApply { $0.stopBypasses = on } }
    func setBlockRebinding(_ on: Bool) { updateAndApply { $0.blockRebinding = on } }
    func setUncloakCNAMEs(_ on: Bool) { updateAndApply { $0.uncloakCNAMEs = on } }
}

/// The Wi-Fi network's name, as it changes. macOS only gives it out with
/// Location access.
@MainActor
final class NetworkWatcher: NSObject, CLLocationManagerDelegate {
    var onChange: ((String?) -> Void)?
    private(set) var lastNetwork: String?
    private let location = CLLocationManager()
    private var monitor: NWPathMonitor?
    private var authorized: CheckedContinuation<Void, Never>?

    override init() {
        super.init()
        location.delegate = self
    }

    func start(watching: Bool) {
        monitor?.cancel()
        monitor = nil
        guard watching else { return }
        let monitor = NWPathMonitor(requiredInterfaceType: .wifi)
        monitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor in self?.report() }
        }
        monitor.start(queue: .main)
        self.monitor = monitor
    }

    private func report() {
        let network = CWWiFiClient.shared().interface()?.ssid()
        lastNetwork = network
        onChange?(network)
    }

    var locationAuthorized: Bool {
        location.authorizationStatus == .authorizedAlways || location.authorizationStatus == .authorized
    }

    func currentNetwork() async -> String? {
        if location.authorizationStatus == .notDetermined {
            await withCheckedContinuation { next in
                authorized?.resume()
                authorized = next
                location.requestWhenInUseAuthorization()
            }
        }
        lastNetwork = CWWiFiClient.shared().interface()?.ssid()
        return lastNetwork
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            guard manager.authorizationStatus != .notDetermined else { return }
            authorized?.resume()
            authorized = nil
        }
    }
}

extension AppModel: IntentHandling {
    func intentPause(minutes: Int) async { pause(seconds: UInt64(minutes) * 60) }
    func intentResume() async { resume() }
    func intentMode(_ id: String, on: Bool, minutes: Int?) async {
        turnMode(id, on: on, for: minutes.map { TimeInterval($0) * 60 })
    }
    func intentFocusMode(_ id: String?) async { setFocusMode(id) }
    func intentProtectionSummary() async -> String {
        await checkProtection()
        return state.sentence
    }
}
