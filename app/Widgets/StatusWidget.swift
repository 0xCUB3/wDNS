//
//  StatusWidget.swift
//  wDNS Widgets
//
//  Protected, paused or off, and on the Mac how much was blocked today.
//

import SwiftUI
import WidgetKit

struct StatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "status", provider: WidgetProvider()) { entry in
            StatusView(entry: entry)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("wDNS")
        .description("Whether wDNS is blocking.")
        .supportedFamilies([.systemSmall])
    }
}

struct StatusView: View {
    let entry: WidgetEntry

    var body: some View {
        let status = WidgetStatus(entry.settings, entry.summary, at: entry.date)
        VStack(alignment: .leading, spacing: 4) {
            Image(systemName: symbol(status))
                .font(.system(size: 34))
                .foregroundStyle(status == .protected ? Color.accentColor : .secondary)
            Spacer(minLength: 0)
            Text(title(status))
                .font(.body)
            if let detail = detail(status) {
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
    }

    private func symbol(_ status: WidgetStatus) -> String {
        switch status {
        case .protected: "checkmark.shield.fill"
        case .paused, .offOnNetwork, .off: "shield.slash.fill"
        case .degraded: "exclamationmark.shield.fill"
        }
    }

    private func title(_ status: WidgetStatus) -> String {
        switch status {
        case .protected: String(localized: "Protected")
        case .paused: String(localized: "Paused")
        case .offOnNetwork: String(localized: "Off on This Wi-Fi")
        case .degraded: String(localized: "Not Blocking")
        case .off: String(localized: "Off")
        }
    }

    private func detail(_ status: WidgetStatus) -> String? {
        switch status {
        case .paused(let until):
            return String(localized: "Until \(until.formatted(date: .omitted, time: .shortened))")
        case .protected:
            #if os(macOS)
            let blocked = entry.summary.blocked.today(at: entry.date)
            return blocked == 1 ? String(localized: "1 blocked today") : String(localized: "\(blocked.formatted()) blocked today")
            #else
            return nil
            #endif
        case .offOnNetwork, .degraded, .off:
            return nil
        }
    }
}
