//
//  Intents.swift
//  wDNS
//
//  Shortcuts, Siri, Spotlight and Focus filters: pause, resume, turn modes
//  on and off, and ask whether you're protected. Each app's model does the
//  work (IntentTarget, WidgetIntents.swift). App only: the widgets have
//  their own intents.
//

import AppIntents
import Foundation

struct PauseIntent: AppIntent {
    static let title: LocalizedStringResource = "Pause wDNS"
    static let description = IntentDescription("Stops blocking for a while, then turns blocking back on.")

    @Parameter(title: "Minutes", default: 5, inclusiveRange: (1, 1440))
    var minutes: Int

    static var parameterSummary: some ParameterSummary { Summary("Pause wDNS for \(\.$minutes) minutes") }

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        try await IntentTarget.handler().intentPause(minutes: minutes)
        if minutes == 1 { return .result(dialog: "wDNS is paused for 1 minute.") }
        return .result(dialog: "wDNS is paused for \(minutes) minutes.")
    }
}

struct ResumeIntent: AppIntent {
    static let title: LocalizedStringResource = "Resume wDNS"
    static let description = IntentDescription("Ends a pause and blocks again.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        try await IntentTarget.handler().intentResume()
        return .result(dialog: "wDNS is blocking again.")
    }
}

struct TurnOnModeIntent: AppIntent {
    static let title: LocalizedStringResource = "Turn On a wDNS Mode"
    static let description = IntentDescription("Blocks a mode's sites and apps, for a while or until you turn it off.")

    @Parameter(title: "Mode") var mode: ModeEntity
    @Parameter(title: "Minutes", description: "Leave empty to keep it on until you turn it off.", inclusiveRange: (1, 1440))
    var minutes: Int?

    static var parameterSummary: some ParameterSummary { Summary("Turn on \(\.$mode) for \(\.$minutes) minutes") }

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        try await IntentTarget.handler().intentMode(mode.id, on: true, minutes: minutes)
        return .result(dialog: "\(mode.name) is on.")
    }
}

struct TurnOffModeIntent: AppIntent {
    static let title: LocalizedStringResource = "Turn Off a wDNS Mode"

    @Parameter(title: "Mode") var mode: ModeEntity

    static var parameterSummary: some ParameterSummary { Summary("Turn off \(\.$mode)") }

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        try await IntentTarget.handler().intentMode(mode.id, on: false, minutes: nil)
        return .result(dialog: "\(mode.name) is off.")
    }
}

struct CheckProtectionIntent: AppIntent {
    static let title: LocalizedStringResource = "Am I Protected?"
    static let description = IntentDescription("Checks that wDNS is blocking right now.")

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        let summary = try await IntentTarget.handler().intentProtectionSummary()
        return .result(value: summary, dialog: "\(summary)")
    }
}

/// A Focus can turn a mode on: Settings > Focus > a Focus > Focus Filters.
struct ModeFocusFilter: SetFocusFilterIntent {
    static let title: LocalizedStringResource = "wDNS Mode"
    static let description = IntentDescription("Turns on a wDNS mode while this Focus is on.")

    @Parameter(title: "Mode") var mode: ModeEntity?

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "\(mode?.name ?? String(localized: "No mode"))")
    }

    @MainActor
    func perform() async throws -> some IntentResult {
        // The system calls this again with no mode when the Focus ends.
        try await IntentTarget.handler().intentFocusMode(mode?.id)
        return .result()
    }
}

struct WDNSShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: PauseIntent(), phrases: ["Pause \(.applicationName)"], shortTitle: "Pause", systemImageName: "pause.circle")
        AppShortcut(intent: ResumeIntent(), phrases: ["Resume \(.applicationName)"], shortTitle: "Resume", systemImageName: "play.circle")
        AppShortcut(intent: TurnOnModeIntent(), phrases: ["Turn on \(\.$mode) in \(.applicationName)"], shortTitle: "Turn On Mode", systemImageName: "moon")
        AppShortcut(intent: CheckProtectionIntent(), phrases: ["Am I protected by \(.applicationName)", "Check \(.applicationName)"], shortTitle: "Am I Protected?", systemImageName: "checkmark.shield")
    }
}
