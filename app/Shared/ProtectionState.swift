//
//  ProtectionState.swift
//  wDNS
//
//  The one state machine behind Home and the menu bar, on iPhone and Mac.
//  Each app only reports facts; what they mean, what it's called and the one
//  button that helps are decided here.
//

import Foundation

enum ProtectionState: Equatable, Sendable {
    /// macOS wants the DNS extension approved in System Settings.
    case needsApproval
    /// Something is under way; its name.
    case working(String)
    /// The paid version was in use, but there's no plan (any more). the free version is the way
    /// on, except in an iPhone build without it.
    case needsPlan(canUseStandard: Bool)
    case pausingSoon
    case paused
    /// Off on this Wi-Fi network, as chosen in Settings.
    case offOnNetwork(String)
    /// The old filter is still blocking until the user applies the new one.
    case changesPending
    /// Another VPN or DNS app keeps wDNS from working.
    case conflict
    /// On, but not blocking.
    case notBlocking(Problem)
    case off
    case protected

    enum Problem: Equatable, Sendable {
        /// The system turned the filter off or hasn't loaded it.
        case filterNotLoaded
        /// The filter says it's running, but a site it should block got through.
        case filterIgnored
        case filterFailed(String)
        /// Another VPN took the place of wDNS's.
        case replacedByVPN
        case noLists
        case extensionSilent
        /// The encrypted DNS server can't be reached.
        case resolverDown
        /// A Wi-Fi sign-in page; it passes by itself.
        case wifiSignIn
        /// Mac combined mode: DNS is running, but the URL-path filter isn't.
        case urlPathsNotWorking(String?)
    }

    enum Action: Equatable, Sendable {
        case openSystemSettings, cancelPause, resume, applyChanges, explainConflict, fix, chooseLists, useNetworkDNS, turnOn, useStandard, seePlans
    }

    struct Facts: Equatable, Sendable {
        var needsApproval = false
        var working: String?
        var needsPlan = false
        var hasStandard = true
        var pausingSoon = false
        var paused = false
        var offNetwork: String?
        var changesPending = false
        var conflict = false
        var problem: Problem?
        /// The user turned wDNS on.
        var on = false
    }

    /// First match wins. Everything above `off` that isn't about being on
    /// (approval, work, a missing plan, pauses, a conflict that stopped Turn On) shows even
    /// while off; the rest needs wDNS to be on.
    init(_ f: Facts) {
        let rank = ProtectionStateKernel().resolve(
            needsApproval: f.needsApproval,
            hasWorking: f.working != nil,
            needsPlan: f.needsPlan,
            pausingSoon: f.pausingSoon,
            paused: f.paused,
            conflict: f.conflict,
            on: f.on,
            hasOffNetwork: f.offNetwork != nil,
            changesPending: f.changesPending,
            hasProblem: f.problem != nil
        )
        switch rank {
        case 0: self = .needsApproval
        case 1: self = .working(f.working ?? "")
        case 2: self = .needsPlan(canUseStandard: f.hasStandard)
        case 3: self = .pausingSoon
        case 4: self = .paused
        case 5: self = .conflict
        case 6: self = .off
        case 7: self = .offOnNetwork(f.offNetwork ?? "")
        case 8: self = .changesPending
        case 9: self = .notBlocking(f.problem ?? .filterNotLoaded)
        case 10: self = .protected
        default: self = .notBlocking(f.problem ?? .filterNotLoaded)
        }
    }

    var title: String {
        switch self {
        case .needsApproval: String(localized: "Needs Your Approval")
        case .working(let step): step
        case .needsPlan: String(localized: "Off")
        case .pausingSoon: String(localized: "Pausing Soon")
        case .paused: String(localized: "Paused")
        case .offOnNetwork: String(localized: "Off on This Wi-Fi")
        case .changesPending: String(localized: "Changes Not Applied")
        case .conflict: String(localized: "Another App Is in the Way")
        case .notBlocking(.wifiSignIn): String(localized: "Waiting for Wi-Fi Sign-In")
        case .notBlocking(.urlPathsNotWorking): String(localized: "Blocking Ad Sites Only")
        case .notBlocking: String(localized: "Not Blocking")
        case .off: String(localized: "Off")
        case .protected: String(localized: "Protected")
        }
    }

    /// Why, in a sentence. Nil when the title says it all.
    var reason: String? {
        switch self {
        case .needsApproval: String(localized: "Turn on wDNS under Network Extensions in System Settings.")
        case .needsPlan: String(localized: "Your plan isn’t active. Your lists and rules are still here.")
        case .offOnNetwork(let network): String(localized: "You chose to turn wDNS off on \(network).")
        case .changesPending: String(localized: "Your old filter keeps blocking until you apply them.")
        case .conflict: String(localized: "A VPN or another DNS app is stopping wDNS.")
        case .notBlocking(let problem): problem.reason
        case .off: String(localized: "Turn on to block ads and trackers.")
        case .working, .pausingSoon, .paused, .protected: nil
        }
    }

    /// For Shortcuts and Siri.
    var sentence: String { [title, reason].compactMap { $0 }.joined(separator: ". ") }

    /// The one thing to do about it.
    var action: Action? {
        switch self {
        case .needsApproval: .openSystemSettings
        case .needsPlan(let canUseStandard): canUseStandard ? .useStandard : .seePlans
        case .pausingSoon: .cancelPause
        case .paused: .resume
        case .changesPending: .applyChanges
        case .conflict: .explainConflict
        case .notBlocking(let problem): problem.action
        case .off: .turnOn
        case .working, .offOnNetwork, .protected: nil
        }
    }

    /// Pause makes sense only while something is blocking or should be.
    var canPause: Bool {
        switch self {
        case .changesPending, .notBlocking, .protected: true
        default: false
        }
    }

    var isWorking: Bool { if case .working = self { true } else { false } }
}

extension ProtectionState.Problem {
    var reason: String {
        switch self {
        case .filterNotLoaded: String(localized: "Your filter isn’t running.")
        case .filterIgnored: String(localized: "A site on your lists got through.")
        case .filterFailed(let error): error
        case .replacedByVPN: String(localized: "Another VPN turned on. iOS only allows one at a time.")
        case .noLists: String(localized: "No block list is loaded.")
        case .extensionSilent: String(localized: "The wDNS extension isn’t responding.")
        case .resolverDown: String(localized: "Your DNS provider isn’t responding.")
        case .wifiSignIn: String(localized: "Sign in to this Wi-Fi network first. Blocking starts by itself afterward.")
        case .urlPathsNotWorking(let error): error ?? String(localized: "Ad & Tracker URLs isn’t running.")
        }
    }

    var action: ProtectionState.Action? {
        switch self {
        case .filterNotLoaded, .filterIgnored, .filterFailed, .replacedByVPN, .extensionSilent, .urlPathsNotWorking: .fix
        case .noLists: .chooseLists
        case .resolverDown: .useNetworkDNS
        case .wifiSignIn: nil
        }
    }
}

extension ProtectionState.Action {
    var title: String {
        switch self {
        case .openSystemSettings: String(localized: "Open System Settings")
        case .cancelPause: String(localized: "Cancel")
        case .resume: String(localized: "Resume")
        case .applyChanges: String(localized: "Apply Changes")
        case .explainConflict: String(localized: "How to Fix")
        case .fix: String(localized: "Fix")
        case .chooseLists: String(localized: "Choose Lists")
        case .useNetworkDNS: String(localized: "Use Network DNS")
        case .turnOn: String(localized: "Turn On")
        case .useStandard: String(localized: "Use Free Version")
        case .seePlans: String(localized: "See Options")
        }
    }
}

/// Fires one notification when protection stops unexpectedly after running,
/// and clears it once blocking recovers or the user turns wDNS off or pauses.
struct ProtectionAlert: Equatable, Sendable {
    enum Event: Equatable, Sendable {
        case notify(title: String, body: String)
        case clear
    }

    private var kernel = ProtectionAlertKernel()
    var armed: Bool { kernel.armed }
    var alerted: Bool { kernel.alerted }

    mutating func update(_ state: ProtectionState) -> Event? {
        let kind: Int = switch state {
        case .protected: 0
        case .off, .paused, .pausingSoon, .offOnNetwork, .needsApproval, .needsPlan: 1
        case .working, .changesPending, .notBlocking(.wifiSignIn), .notBlocking(.urlPathsNotWorking): 2
        case .conflict, .notBlocking: 3
        }
        switch kernel.step(kind: kind) {
        case 1:
            let body = state.reason ?? String(localized: "Open wDNS to turn blocking back on.")
            return .notify(title: String(localized: "wDNS stopped blocking"), body: body)
        case 2:
            return .clear
        default:
            return nil
        }
    }
}
