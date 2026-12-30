//
//  BlockedSection.swift
//  wDNS
//
//  Home's Blocked section: today, the week and the total, a chart by hour
//  or by day, and the apps with the most blocks.
//

import Charts
import SwiftUI

struct BlockedSection: View {
    @Environment(AppModel.self) private var model
    @State private var range: Range = .hours
    @State private var hovered: Date?
    @State private var apps: [(id: String, blocked: Int)] = []

    private enum Range: Hashable { case hours, days }

    var body: some View {
        let counts = model.status?.blocked ?? BlockCounts()
        let week = counts.series(.day, count: 7).reduce(0) { $0 + $1.blocked }
        Section {
            HStack(alignment: .firstTextBaseline, spacing: 32) {
                Figure(value: counts.today(), label: String(localized: "Today"))
                Figure(value: week, label: String(localized: "Last 7 days"))
                if counts.since > 0 {
                    let since = Date(timeIntervalSince1970: counts.since)
                    Figure(value: counts.total, label: String(localized: "Since \(since.formatted(date: .abbreviated, time: .omitted))"))
                }
                Spacer()
            }
            .padding(.vertical, 4)

            VStack(alignment: .leading, spacing: 10) {
                Picker("Show", selection: $range) {
                    Text("Last 24 hours").tag(Range.hours)
                    Text("Last 30 days").tag(Range.days)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                chart(counts)
            }
            .padding(.vertical, 4)

            if !apps.isEmpty {
                AppBars(apps: apps)
            }
        } header: {
            SectionHeaderText("Blocked")
        }
        .task(id: counts.total) {
            let rows = await model.connections()
            apps = Dictionary(grouping: rows, by: \.app)
                .map { (id: $0.key, blocked: $0.value.reduce(0) { $0 + $1.blocked }) }
                .filter { $0.blocked > 0 }
                .sorted { $0.blocked > $1.blocked }
                .prefix(5).map { $0 }
        }
    }

    private func chart(_ counts: BlockCounts) -> some View {
        let unit: Calendar.Component = range == .hours ? .hour : .day
        let series = counts.series(unit, count: range == .hours ? 24 : 30)
        let selected = hovered.flatMap { date in series.last { $0.start <= date } }
        return Chart {
            ForEach(series, id: \.start) { point in
                BarMark(x: .value("Time", point.start, unit: unit), y: .value("Blocked", point.blocked), width: .ratio(0.7))
                    .foregroundStyle(Color.accentColor.opacity(selected == nil || selected?.start == point.start ? 1 : 0.4))
                    .clipShape(UnevenRoundedRectangle(topLeadingRadius: 4, topTrailingRadius: 4))
                    .accessibilityLabel(label(point.start, unit))
                    .accessibilityValue("\(point.blocked)")
            }
            if let selected {
                RuleMark(x: .value("Time", selected.start, unit: unit))
                    .foregroundStyle(.secondary.opacity(0.25))
                    .zIndex(-1)
                    .annotation(position: .top, spacing: 4, overflowResolution: .init(x: .fit(to: .chart), y: .disabled)) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(label(selected.start, unit)).font(.caption).foregroundStyle(.secondary)
                            Text(selected.blocked == 1 ? String(localized: "1 blocked") : String(localized: "\(selected.blocked.formatted()) blocked"))
                                .font(.callout).monospacedDigit()
                        }
                        .padding(.horizontal, 8).padding(.vertical, 5)
                        .background(.background, in: RoundedRectangle(cornerRadius: 6))
                        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.separator))
                    }
            }
        }
        .chartXAxis {
            AxisMarks(values: .stride(by: unit, count: range == .hours ? 6 : 7)) { _ in
                AxisValueLabel(format: range == .hours ? .dateTime.hour() : .dateTime.month(.abbreviated).day())
            }
        }
        .chartYAxis {
            AxisMarks(position: .leading, values: .automatic(desiredCount: 3)) { _ in
                AxisGridLine().foregroundStyle(.quaternary)
                AxisValueLabel()
            }
        }
        .chartOverlay { proxy in
            GeometryReader { geometry in
                Rectangle().fill(.clear).contentShape(Rectangle())
                    .onContinuousHover { phase in
                        guard case .active(let point) = phase, let frame = proxy.plotFrame else { return hovered = nil }
                        hovered = proxy.value(atX: point.x - geometry[frame].origin.x)
                    }
            }
        }
        .frame(height: 150)
        .padding(.top, 36)
    }

    private func label(_ start: Date, _ unit: Calendar.Component) -> String {
        if unit == .hour {
            let end = start.addingTimeInterval(3600)
            return "\(start.formatted(date: .omitted, time: .shortened)) – \(end.formatted(date: .omitted, time: .shortened))"
        }
        return start.formatted(date: .abbreviated, time: .omitted)
    }
}

/// A number and what it counts.
private struct Figure: View {
    let value: UInt64
    let label: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value.formatted()).font(.title2).monospacedDigit().contentTransition(.numericText())
            Text(label).font(.callout).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}

/// The apps with the most blocks, each bar against the largest.
private struct AppBars: View {
    let apps: [(id: String, blocked: Int)]

    var body: some View {
        let most = Double(apps.first?.blocked ?? 1)
        VStack(alignment: .leading, spacing: 8) {
            Text("Most blocked apps").font(.callout).foregroundStyle(.secondary)
            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                ForEach(apps, id: \.id) { app in
                    GridRow {
                        HStack(spacing: 6) {
                            AppIcon(identifier: app.id, size: 16)
                            Text(AppModel.appName(app.id)).lineLimit(1)
                        }
                        .frame(width: 150, alignment: .leading)
                        GeometryReader { geometry in
                            UnevenRoundedRectangle(bottomTrailingRadius: 4, topTrailingRadius: 4)
                                .fill(Color.accentColor)
                                .frame(width: max(2, geometry.size.width * Double(app.blocked) / most))
                        }
                        .frame(height: 10)
                        Text(app.blocked.formatted()).monospacedDigit().foregroundStyle(.secondary)
                            .gridColumnAlignment(.trailing)
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(AppModel.appName(app.id))
                    .accessibilityValue("\(app.blocked) blocked")
                }
            }
        }
        .padding(.vertical, 4)
    }
}
