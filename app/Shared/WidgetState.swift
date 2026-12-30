//
//  WidgetState.swift
//  wDNS
//
//  What the widgets and controls show. They read settings from the app
//  group; the rest (whether iOS has the filter on, the Mac's blocked counts)
//  the app writes here.
//

import Foundation
import WidgetKit
#if os(macOS)
import notify
#endif

struct WidgetSummary: Codable, Equatable {
    /// iPhone: the URL filter is on in iOS.
    var filterOn = false
    /// iPhone: true when the filter is delivered, running, and the last check passed (or wasn't failed).
    var filterReady: Bool? = nil
    /// Mac: true when the encrypted resolver is degraded or DNS is bypassed.
    var macDegraded: Bool? = nil
    /// Mac: the extension's blocked counts, as of the app's last look.
    var blocked = BlockCounts()

    static var url: URL { GroupIdentifier.container.appendingPathComponent("widgets.json") }

    static func load() -> WidgetSummary {
        (try? Data(contentsOf: url)).flatMap { try? JSONDecoder().decode(WidgetSummary.self, from: $0) } ?? WidgetSummary()
    }

    func save() {
        try? JSONEncoder().encode(self).write(to: Self.url, options: .atomic)
    }
}

enum WidgetStatus: Equatable {
    case protected
    case paused(until: Date)
    case offOnNetwork(String)
    case degraded
    case off

    init(_ settings: Settings, _ summary: WidgetSummary, at date: Date = .now) {
        let paused = Core.isPaused(now: UInt64(max(0, date.timeIntervalSince1970)), until: settings.pausedUntil)
        let until = Date(timeIntervalSince1970: TimeInterval(settings.pausedUntil))
        #if os(macOS)
        // As the menu bar shows it.
        if !settings.enabled { self = .off }
        else if paused { self = .paused(until: until) }
        else if let network = settings.offOnNetwork { self = .offOnNetwork(network) }
        else if summary.macDegraded == true { self = .degraded }
        else { self = .protected }
        #else
        // Pausing turns the filter off in iOS.
        if paused { self = .paused(until: until) }
        else if !summary.filterOn { self = .off }
        else if summary.filterReady == false { self = .degraded }
        else { self = .protected }
        #endif
    }
}

enum WidgetRefresh {
    /// After settings change, so widgets and controls show it.
    static func reload() {
        WidgetCenter.shared.reloadAllTimelines()
        if #available(iOS 18.0, macOS 26.0, *) { ControlCenter.shared.reloadAllControls() }
    }
}

#if os(macOS)
/// Settings changed by a widget or a control, which on the Mac run in the
/// widget extension, maybe with the app closed. They're saved to the app
/// group and sent to the system extension from there (CodeRequirement lets
/// the widget extension connect), and a running app loads them again.
enum SettingsSync {
    private static let provider = ProviderClient()
    private static var name: String { "\(GroupIdentifier.value).settings-changed" }

    static func change(_ change: (inout Settings) -> Void) async throws {
        let current = Settings.load()
        if current.filterMethod != .local {
            throw WDNSError(message: String(localized: "Open wDNS to pause or resume while Block More Ads is on."))
        }
        _ = try Settings.mutate { change(&$0) }
        notify_post(name)
        let reply = await provider.reload()
        WidgetRefresh.reload()
        if !reply.ok {
            throw WDNSError(message: reply.message)
        }
    }

    /// The app: `handler` runs on the main queue after a widget saved.
    static func observe(_ handler: @escaping @MainActor () -> Void) {
        var token: Int32 = 0
        notify_register_dispatch(name, &token, .main) { _ in MainActor.assumeIsolated { handler() } }
    }
}
#endif
