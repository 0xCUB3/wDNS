//
//  WidgetIntents.swift
//  wDNS
//
//  What the app intents share with the widgets and controls: the app's
//  model (IntentTarget), modes as entities, and the intents a widget or a
//  control runs. App Intents run where the system chooses: on iPhone these
//  run in the app (LiveActivityIntent), which may be launched for them; on
//  the Mac they run in the widget's process when wDNS isn't the one
//  running them, so they change the settings themselves (SettingsSync).
//

import AppIntents
import Foundation

/// What the intents need from the running app.
@MainActor
protocol IntentHandling: AnyObject {
    func intentPause(minutes: Int) async
    func intentResume() async
    func intentMode(_ id: String, on: Bool, minutes: Int?) async
    func intentFocusMode(_ id: String?) async
    func intentProtectionSummary() async -> String
}

@MainActor
enum IntentTarget {
    static weak var current: IntentHandling?

    /// The app's model; an intent can arrive while the app is still starting.
    static func handler() async throws -> IntentHandling {
        for _ in 0..<50 {
            if let current { return current }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw WDNSError(message: String(localized: "wDNS isn't ready yet. Try again in a moment."))
    }
}

struct ModeEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Mode"
    static let defaultQuery = ModeQuery()
    var id: String
    var name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }

    init(_ mode: Mode) {
        id = mode.id
        name = mode.name
    }
}

struct ModeQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [ModeEntity] {
        Settings.load().modes.filter { identifiers.contains($0.id) }.map(ModeEntity.init)
    }

    func suggestedEntities() async throws -> [ModeEntity] {
        Settings.load().modes.map(ModeEntity.init)
    }
}

/// Turns a mode on until turned off, or off: the modes widget's switches
/// and the mode control.
struct SetModeIntent: SetValueIntent {
    static let title: LocalizedStringResource = "Turn a wDNS Mode On or Off"
    static let isDiscoverable = false

    @Parameter(title: "Mode") var mode: ModeEntity?
    @Parameter(title: "On") var value: Bool

    init() {}

    init(_ mode: ModeEntity?) {
        self.mode = mode
    }

    @MainActor
    func perform() async throws -> some IntentResult {
        guard let mode else { return .result() }
        let on = value
        try await WidgetAction.run({ await $0.intentMode(mode.id, on: on, minutes: nil) }) { $0.setMode(mode.id, on: on) }
        return .result()
    }
}

/// Pauses for 5 minutes, or resumes: the pause control. Like Shortcuts,
/// it doesn't wait out a pause delay.
struct SetPausedIntent: SetValueIntent {
    static let title: LocalizedStringResource = "Pause or Resume wDNS"
    static let isDiscoverable = false
    static let minutes = 5

    @Parameter(title: "Paused") var value: Bool

    @MainActor
    func perform() async throws -> some IntentResult {
        if value {
            try await WidgetAction.run({ await $0.intentPause(minutes: Self.minutes) }) { $0.pause(for: UInt64(Self.minutes) * 60) }
        } else {
            try await WidgetAction.run({ await $0.intentResume() }) { $0.pausedUntil = 0 }
        }
        return .result()
    }
}

#if os(iOS)
// The URL filter and Screen Time are the app's to change, so on iPhone
// these run in the app's process.
extension SetModeIntent: LiveActivityIntent {}
extension SetPausedIntent: LiveActivityIntent {}
#endif

@MainActor
enum WidgetAction {
    /// The app's model does the work when it's there. On the Mac, a widget
    /// runs the intent in its own process with the app possibly closed:
    /// `change` is saved and sent to the extension from there.
    static func run(_ inApp: (IntentHandling) async -> Void, elsewhere change: (inout Settings) -> Void) async throws {
        #if os(macOS)
        guard let target = IntentTarget.current else {
            try await SettingsSync.change(change)
            return
        }
        await inApp(target)
        #else
        await inApp(try await IntentTarget.handler())
        #endif
    }
}
