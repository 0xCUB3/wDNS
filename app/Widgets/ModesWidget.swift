//
//  ModesWidget.swift
//  wDNS Widgets
//
//  Each mode with a switch. A mode turned on here stays on until turned
//  off.
//

import AppIntents
import SwiftUI
import WidgetKit

struct ModesWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "modes", provider: WidgetProvider()) { entry in
            ModesView(entry: entry)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Modes")
        .description("Turn modes on and off.")
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge])
    }
}

struct ModesView: View {
    @Environment(\.widgetFamily) private var family
    let entry: WidgetEntry

    var body: some View {
        let modes = entry.settings.modes
        let shown = family == .systemLarge ? 8 : 3
        VStack(alignment: .leading, spacing: 6) {
            Text("Modes")
                .font(.body)
            if modes.isEmpty {
                Spacer(minLength: 0)
                Text("Add modes in wDNS.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Spacer(minLength: 0)
            } else {
                ForEach(modes.prefix(shown)) { mode in
                    row(mode)
                }
                if modes.count > shown {
                    Text("+\(modes.count - shown) more")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private func row(_ mode: Mode) -> some View {
        let on = mode.isOn(at: entry.date)
        return Toggle(isOn: on, intent: SetModeIntent(ModeEntity(mode))) {
            VStack(alignment: .leading, spacing: 0) {
                Label(mode.name, systemImage: mode.symbol)
                    .lineLimit(1)
                if family != .systemSmall, on, let end = mode.endsAt(after: entry.date) {
                    Text("Until \(end.formatted(date: .omitted, time: .shortened))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .toggleStyle(.switch)
        .tint(.accentColor)
        .font(family == .systemSmall ? .caption : .body)
    }
}
