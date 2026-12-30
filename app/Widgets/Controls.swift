//
//  Controls.swift
//  wDNS Widgets
//
//  Control Center: pause and resume, and a mode on and off.
//

import AppIntents
import SwiftUI
import WidgetKit

@available(iOS 18.0, macOS 26.0, *)
struct PauseControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "pause", provider: Provider()) { status in
            let paused = if case .paused = status { true } else { false }
            ControlWidgetToggle(isOn: paused, action: SetPausedIntent()) {
                Label("Pause wDNS", systemImage: paused ? "pause.circle.fill" : "checkmark.shield")
            } valueLabel: { _ in
                switch status {
                case .protected: Label(String(localized: "Protected"), systemImage: "checkmark.shield")
                case .paused: Label(String(localized: "Paused"), systemImage: "pause.circle.fill")
                case .offOnNetwork: Label(String(localized: "Off"), systemImage: "shield.slash")
                case .degraded: Label(String(localized: "Not Blocking"), systemImage: "exclamationmark.shield")
                case .off: Label(String(localized: "Off"), systemImage: "shield.slash")
                }
            }
        }
        .displayName("Pause wDNS")
        .description("Pauses blocking for 5 minutes.")
    }

    struct Provider: ControlValueProvider {
        var previewValue: WidgetStatus { .protected }

        func currentValue() async throws -> WidgetStatus {
            WidgetStatus(Settings.load(), WidgetSummary.load())
        }
    }
}

@available(iOS 18.0, macOS 26.0, *)
struct ModeControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        AppIntentControlConfiguration(kind: "mode", provider: Provider()) { value in
            ControlWidgetToggle(isOn: value.on, action: SetModeIntent(value.mode)) {
                Label(value.mode?.name ?? String(localized: "Mode"), systemImage: value.symbol)
            } valueLabel: { on in
                Text(on ? String(localized: "On") : String(localized: "Off"))
            }
        }
        .displayName("wDNS Mode")
        .description("Turns a mode on and off.")
        .promptsForUserConfiguration()
    }

    struct Value {
        var mode: ModeEntity?
        var symbol = "moon"
        var on = false
    }

    struct Provider: AppIntentControlValueProvider {
        func previewValue(configuration: ModeControlConfiguration) -> Value {
            Value(mode: configuration.mode)
        }

        func currentValue(configuration: ModeControlConfiguration) async throws -> Value {
            guard let id = configuration.mode?.id, let mode = Settings.load().modes.first(where: { $0.id == id }) else {
                return Value()
            }
            return Value(mode: ModeEntity(mode), symbol: mode.symbol, on: mode.isOn())
        }
    }
}

@available(iOS 18.0, macOS 26.0, *)
struct ModeControlConfiguration: ControlConfigurationIntent {
    static let title: LocalizedStringResource = "Mode"

    @Parameter(title: "Mode") var mode: ModeEntity?
}
