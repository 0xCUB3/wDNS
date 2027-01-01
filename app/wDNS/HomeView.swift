//
//  HomeView.swift
//  wDNS
//

import SwiftUI

struct HomeView: View {
    @Environment(AppModel.self) private var model
    @State private var showingCapacity = false
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let counts = model.status?.blocked ?? BlockCounts()
        let week = counts.series(.day, count: 7).reduce(0) { $0 + $1.blocked }
        let domains = model.status?.blockedDomains ?? 0

        Form {
            Section {
                MacStatusHero()
            }

            if model.settings.enabled {
                Section {
                    EmptyView()
                } header: {
                    let prefilter = model.usesURLFilter ? (model.prefilter ?? Prefilter.load()) : nil
                    let capacity = model.prefilterCapacity
                    let listsCount = model.settings.listCount(in: model.activeLists, count: model.ruleCount)
                    if model.isURLFilterOnly {
                        StatsCardsView {
                            Button { showingCapacity = true } label: {
                                StatCard(
                                    title: "Rules",
                                    value: model.urlFilterCount > 0 ? model.urlFilterCount.formatted() : "–",
                                    icon: "line.3.horizontal.decrease.circle",
                                    tint: Tone.green.color,
                                    warningColor: FilterCapacityView.warningColor(for: capacity?.neededBits ?? prefilter?.bitCount)
                                )
                            }
                            .buttonStyle(.plain)
                            .popover(isPresented: $showingCapacity) {
                                FilterCapacityView(
                                    rulesCount: model.urlFilterCount,
                                    listsCount: listsCount,
                                    bitCount: prefilter?.bitCount,
                                    neededBitCount: capacity?.neededBits,
                                    isEstimated: capacity?.estimated ?? false,
                                    databaseVersion: prefilter?.databaseVersion,
                                    isLocalDNS: false
                                )
                            }
                            Button { model.screen = .filters } label: {
                                StatCard(title: "Lists", value: listsCount.formatted(), icon: "list.bullet", tint: .accentColor)
                            }
                            .buttonStyle(.plain)
                        }
                        .formHeaderBleed()
                    } else {
                        StatsCardsView {
                            Button { openWindow(id: "activity") } label: {
                                StatCard(title: "Today", value: counts.today().formatted(), icon: "shield.lefthalf.filled", tint: Tone.green.color)
                            }
                            .buttonStyle(.plain)
                            Button { openWindow(id: "activity") } label: {
                                StatCard(title: "7 Days", value: week.formatted(), icon: "chart.bar.fill", tint: .accentColor)
                            }
                            .buttonStyle(.plain)
                            Button { showingCapacity = true } label: {
                                StatCard(
                                    title: "Domains",
                                    value: domains > 0 ? domains.formatted() : "–",
                                    icon: "list.bullet",
                                    tint: .secondary
                                )
                            }
                            .buttonStyle(.plain)
                            .popover(isPresented: $showingCapacity) {
                                FilterCapacityView(
                                    rulesCount: Int(domains),
                                    listsCount: listsCount,
                                    bitCount: model.isURLPathsMode ? prefilter?.bitCount : nil,
                                    databaseVersion: model.isURLPathsMode ? prefilter?.databaseVersion : nil,
                                    isLocalDNS: !model.isURLPathsMode
                                )
                            }
                        }
                        .formHeaderBleed()
                    }
                }
            }

            if model.state == .protected { SiteTestSection(source: model.liveTest) }
            if model.settings.enabled {
                HelpSection(source: model.liveTest, everywhereActive: model.isEverywhereActive, isAllowed: model.isAllowed) { model.allow($0) }
            }

            if !model.settings.modes.isEmpty || model.settings.enabled {
                ModesSection()
            }

            if model.settings.enabled && !model.isURLFilterOnly {
                Section {
                    RecentBlocks()
                } header: {
                    HStack {
                        SectionHeaderText("Recent Blocks")
                        Spacer()
                        Button("Show Activity") { openWindow(id: "activity") }
                            .buttonStyle(.link)
                            .font(.callout)
                    }
                }
            }
        }
    }
}

private struct MacStatusHero: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let state = model.state
        StatusHeader(
            symbol: state.symbol,
            tone: state.tone,
            working: state.isWorking,
            title: state.title
        ) {
            StateDetail(state: state)
        } trailing: {
            if !state.isWorking {
                HStack(spacing: 8) {
                    if let action = state.action {
                        Button(action.title) { model.run(action) }
                            .buttonStyle(.borderedProminent)
                            .tint(state.tone == .orange ? .orange : .accentColor)
                    }
                    if state == .needsApproval {
                        Button("Cancel") { model.cancelTurningOn() }
                    } else {
                        if state.canPause { Menu("Pause") { PauseChoices() }.fixedSize() }
                        if model.settings.enabled {
                            Button("Turn Off", role: .destructive) { Task { await model.setEnabled(false) } }
                        }
                    }
                }
                .controlSize(.small)
            }
        }
    }
}

/// The line under the state's title, on Home and in the menu bar.
struct StateDetail: View {
    @Environment(AppModel.self) private var model
    let state: ProtectionState

    var body: some View {
        StateDetailText(
            state: state,
            pausingAt: model.pendingPause?.startsAt,
            pausedUntil: model.pausedUntilDate,
            pauseNote: model.pauseNote,
            pauseExtraNote: (model.isEverywhereActive && model.everywhereVerified) ? String(localized: "wDNS Everywhere keeps blocking.") : nil,
            protectedNote: model.stateNote
        )
    }
}

/// Recent blocks, newest first, capped at 5 rows on Home.
private struct RecentBlocks: View {
    @Environment(AppModel.self) private var model

    private struct Row: Identifiable {
        var event: LookupEvent
        var last: Date
        var count: Int
        var app: String { event.app }
        var name: String { event.name }
        var id: String { app + "\u{0}" + name }
    }

    private var rows: [Row] {
        var rows: [String: Row] = [:]
        for event in model.recent {
            let key = event.app + "\u{0}" + event.name
            let time = Date(timeIntervalSince1970: event.time)
            if var row = rows[key] {
                row.count += 1
                row.last = max(row.last, time)
                rows[key] = row
            } else {
                rows[key] = Row(event: event, last: time, count: 1)
            }
        }
        return rows.values.sorted { $0.last > $1.last }
    }

    var body: some View {
        let rows = rows
        if rows.isEmpty {
            Text("Nothing blocked in the last 15 minutes.")
                .foregroundStyle(.secondary)
        }
        ForEach(rows.prefix(5)) { row in
            HStack(spacing: 10) {
                AppIcon(identifier: row.app)
                VStack(alignment: .leading, spacing: 1) {
                    Text(row.name)
                        .font(.body.weight(.medium))
                        .textSelection(.enabled)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text(subtitle(row))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                AllowMenu(event: row.event)
            }
        }
    }

    private func subtitle(_ row: Row) -> String {
        if let reason = row.event.reasonText { return reason }
        let app = row.app.isEmpty ? String(localized: "Unknown app") : AppModel.appName(row.app)
        let when = row.last.formatted(.relative(presentation: .named))
        return row.count > 1 ? String(localized: "\(app) · \(row.count) times, \(when)") : "\(app) · \(when)"
    }
}

/// The pause lengths, shared by Home's Pause menu and the menu bar.
struct PauseChoices: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Group {
            Button("5 Minutes") { model.requestPause(seconds: 300) }
            Button("1 Hour") { model.requestPause(seconds: 3600) }
            Button("Until Tomorrow") { model.pauseUntilTomorrow() }
        }
    }
}
