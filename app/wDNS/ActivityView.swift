//
//  ActivityView.swift
//  wDNS
//
//  The last day of lookups: every block, and allowed lookups when
//  Settings > Log every lookup is on. Search, filter, block or allow.
//

import SwiftUI

/// Activity: every lookup, or who each app talks to.
struct ActivityView: View {
    @State private var page: Page = .overview
    private enum Page: Hashable { case overview, lookups, apps }

    var body: some View {
        Group {
            switch page {
            case .overview:
                Form { BlockedSection() }
                    .formStyle(.grouped)
            case .lookups: LookupsTable()
            case .apps: AppsReport()
            }
        }
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Activity", selection: $page) {
                    Text("Overview").tag(Page.overview)
                    Text("Lookups").tag(Page.lookups)
                    Text("Apps").tag(Page.apps)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
        }
        .frame(minWidth: 680, minHeight: 420)
    }
}

private struct LookupsTable: View {
    @Environment(AppModel.self) private var model
    @State private var events: [LookupEvent] = []
    @State private var search = ""
    @State private var show: Show = .all
    @State private var selection = Set<LookupEvent.ID>()
    @State private var confirmClear = false

    private enum Show: Hashable { case all, blocked, allowed }

    private var shown: [LookupEvent] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        return events.reversed().filter { event in
            switch show {
            case .all: break
            case .blocked: if !event.blocks { return false }
            case .allowed: if event.blocks { return false }
            }
            guard !query.isEmpty else { return true }
            return event.name.contains(query) || appName(event).lowercased().contains(query)
        }
    }

    var body: some View {
        let shown = shown
        Table(shown, selection: $selection) {
            TableColumn("Time") { event in
                Text(Date(timeIntervalSince1970: event.time).formatted(date: .omitted, time: .standard))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
            .width(min: 70, ideal: 80, max: 100)
            TableColumn("App") { event in
                HStack(spacing: 6) {
                    AppIcon(identifier: event.app, size: 16)
                    Text(appName(event)).lineLimit(1)
                }
            }
            .width(min: 100, ideal: 150)
            TableColumn("Domain") { event in
                Text(event.name).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            }
            .width(min: 160, ideal: 280)
            TableColumn("Result") { event in
                Text(result(event))
                    .help(result(event))
                    .foregroundStyle(event.blocks ? Color.orange : Color.secondary)
            }
            .width(min: 120, ideal: 260)
        }
        .contextMenu(forSelectionType: LookupEvent.ID.self) { ids in
            if let event = events.first(where: { ids.contains($0.id) }) {
                actions(event)
            }
        }
        .searchable(text: $search, prompt: Text("Domain or app"))
        .toolbar {
            ToolbarItem {
                Picker("Show", selection: $show) {
                    Text("All").tag(Show.all)
                    Text("Blocked").tag(Show.blocked)
                    Text("Allowed").tag(Show.allowed)
                }
                .pickerStyle(.segmented)
            }
            ToolbarItem {
                Toggle("Log Allowed Lookups", isOn: Binding(
                    get: { model.settings.logLookups },
                    set: { model.setLogLookups($0) }
                ))
                .toggleStyle(.checkbox)
            }
            ToolbarItem {
                Button("Clear", systemImage: "trash") { confirmClear = true }
                    .help("Clear logged lookups")
            }
            ToolbarItem {
                Button("Refresh", systemImage: "arrow.clockwise") { Task { await load() } }
            }
        }
        .confirmationDialog("Clear log?", isPresented: $confirmClear) {
            Button("Clear", role: .destructive) {
                Task {
                    await model.clearLog()
                    events = []
                }
            }
        } message: {
            Text("Removes every logged lookup and resets the blocked count.")
        }
        .overlay {
            if shown.isEmpty {
                ContentUnavailableView {
                    Label(events.isEmpty ? "Nothing logged yet" : "No matches", systemImage: "list.bullet.rectangle")
                } description: {
                    if events.isEmpty {
                        Text(model.settings.logLookups
                            ? "Lookups show here as apps make them."
                            : "Blocked lookups show here.")
                    }
                }
            }
        }
        .frame(minWidth: 620, minHeight: 360)
        .task {
            while !Task.isCancelled {
                await load()
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    @ViewBuilder private func actions(_ event: LookupEvent) -> some View {
        let app = event.app.isEmpty ? nil : event.app
        if event.blocks {
            if let mode = event.modeName, let id = model.settings.modes.first(where: { $0.name == mode })?.id {
                Button("Turn off \(mode)") { model.turnMode(id, on: false) }
            } else {
                AllowMenuItems(event: event)
            }
        } else {
            Button("Block \(event.name) everywhere") { model.block(event.name) }
            if let app {
                Button("Block in \(AppModel.appName(app)) only") { model.block(event.name, forApp: app) }
            }
        }
        Divider()
        Button("Copy domain") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(event.name, forType: .string)
        }
    }

    private func load() async {
        if let lastTime = events.last?.time {
            let delta = await model.activity(since: Date(timeIntervalSince1970: lastTime + 0.0001))
            if !delta.isEmpty {
                events.append(contentsOf: delta)
                let cutoff = Date().timeIntervalSince1970 - 24 * 3600
                if let first = events.firstIndex(where: { $0.time >= cutoff }), first > 0 {
                    events.removeFirst(first)
                }
            }
        } else {
            events = await model.activity()
        }
    }

    private func appName(_ event: LookupEvent) -> String {
        event.app.isEmpty ? String(localized: "Unknown app") : AppModel.appName(event.app)
    }

    private func result(_ event: LookupEvent) -> String {
        if let reason = event.reasonText { return reason }
        return switch Verdict(rawValue: event.verdict) ?? .passDefault {
        case .blockList: String(localized: "Blocked by a list")
        case .blockUser: String(localized: "Blocked by you")
        case .blockApp: String(localized: "Blocked for this app")
        case .passPaused: String(localized: "Allowed, paused")
        case .passUserAllow, .passAppAllow: String(localized: "Allowed by you")
        case .passAppAlwaysAllow: String(localized: "App always allowed")
        case .passException: String(localized: "Apple exception")
        case .passListAllow: String(localized: "Allowed by a list")
        case .passDefault, .passDisabled: String(localized: "Allowed")
        }
    }
}
