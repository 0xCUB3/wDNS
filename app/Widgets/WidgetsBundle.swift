//
//  WidgetsBundle.swift
//  wDNS Widgets
//
//  Widgets on the Mac and the iPhone: whether wDNS is blocking, and modes
//  with switches. Controls (Controls.swift) on iOS 18 and macOS 26.
//

import SwiftUI
import WidgetKit

@main
struct WDNSWidgets: WidgetBundle {
    var body: some Widget {
        StatusWidget()
        ModesWidget()
        if #available(iOS 18.0, macOS 26.0, *) {
            PauseControl()
            ModeControl()
        }
    }
}

struct WidgetEntry: TimelineEntry {
    var date: Date
    var settings: Settings
    var summary: WidgetSummary
}

/// Settings and the app's summary, again at each moment the widget would
/// change by itself: a pause or a mode running out.
struct WidgetProvider: TimelineProvider {
    func placeholder(in context: Context) -> WidgetEntry {
        var settings = Settings()
        settings.enabled = true
        settings.modes = Array(Mode.suggestions.prefix(3))
        var summary = WidgetSummary()
        summary.filterOn = true
        return WidgetEntry(date: .now, settings: settings, summary: summary)
    }

    func getSnapshot(in context: Context, completion: @escaping (WidgetEntry) -> Void) {
        completion(context.isPreview ? placeholder(in: context) : entry(at: .now))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<WidgetEntry>) -> Void) {
        let now = Date()
        let settings = Settings.load()
        let summary = WidgetSummary.load()
        let pauseEnd = Date(timeIntervalSince1970: TimeInterval(settings.pausedUntil))
        let changes = ([pauseEnd] + settings.modes.compactMap { $0.endsAt(after: now) })
            .filter { $0 > now }.map { $0.addingTimeInterval(1) }
        let dates = [now] + Set(changes).sorted()
        // The blocked count and schedules: every 15 minutes.
        completion(Timeline(entries: dates.map { WidgetEntry(date: $0, settings: settings, summary: summary) },
                            policy: .after(now.addingTimeInterval(15 * 60))))
    }

    private func entry(at date: Date) -> WidgetEntry {
        WidgetEntry(date: date, settings: Settings.load(), summary: WidgetSummary.load())
    }
}
