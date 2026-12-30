//
//  AppsReport.swift
//  wDNS
//
//  Who each app talks to this week: the tracker companies first, with
//  what kind of tracking they do, then everything else, all from this
//  Mac's own lookups.
//

import SwiftUI

/// Counts with their singular and plural forms, for the list and the detail.
private enum Counted {
    static func domains(_ n: Int) -> String { n == 1 ? String(localized: "1 domain") : String(localized: "\(n) domains") }
    static func trackers(_ n: Int) -> String { n == 1 ? String(localized: "1 tracker company") : String(localized: "\(n) tracker companies") }
}

struct AppsReport: View {
    @Environment(AppModel.self) private var model
    @State private var entries: [AppDomain] = []
    @State private var selected: String?

    private struct AppSummary: Identifiable {
        var id: String
        var name: String
        var trackers: Int
        var domains: Int
    }

    private var apps: [AppSummary] {
        Dictionary(grouping: entries, by: \.app).map { app, rows in
            let companies = Set(rows.compactMap { Companies.of($0.host).flatMap { $0.tracks ? $0.name : nil } })
            return AppSummary(id: app, name: AppModel.appName(app), trackers: companies.count, domains: rows.count)
        }
        .sorted { ($0.trackers, $1.name) > ($1.trackers, $0.name) }
    }

    var body: some View {
        NavigationSplitView {
            List(apps, selection: $selected) { app in
                HStack(spacing: 8) {
                    AppIcon(identifier: app.id, size: 22)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(app.name).lineLimit(1)
                        Text(app.trackers == 0 ? String(localized: "No known trackers") : Counted.trackers(app.trackers))
                            .font(.caption).foregroundStyle(app.trackers > 0 ? Color.orange : .secondary)
                    }
                }
                .tag(app.id)
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 240)
        } detail: {
            if let selected {
                AppDetail(app: selected, rows: entries.filter { $0.app == selected })
            } else {
                ContentUnavailableView {
                    Label(entries.isEmpty ? "Nothing yet" : "Choose an app", systemImage: "app.connected.to.app.below.fill")
                } description: {
                    Text(entries.isEmpty
                         ? (model.settings.rememberConnections
                            ? "As apps look things up, this shows who each one talks to."
                            : "Turn on app connection tracking to see which companies each app contacts.")
                         : "See which companies it talks to, and block any of them.")
                } actions: {
                    if entries.isEmpty && !model.settings.rememberConnections {
                        Button("Turn On") { model.setRememberConnections(true) }
                            .buttonStyle(.borderedProminent)
                    }
                }
            }
        }
        .task {
            while !Task.isCancelled {
                entries = await model.connections()
                try? await Task.sleep(for: .seconds(10))
            }
        }
    }
}

private struct AppDetail: View {
    @Environment(AppModel.self) private var model
    let app: String
    let rows: [AppDomain]

    private struct Group: Identifiable {
        var id: String
        var title: String
        var kind: String?
        var hosts: [AppDomain]
        var lookups: Int { hosts.reduce(0) { $0 + $1.count } }
        var blocked: Int { hosts.reduce(0) { $0 + $1.blocked } }
        /// First reached today by an app wDNS has seen for longer.
        func isNew(appFirstSeen: Double) -> Bool {
            hosts.contains { Date().timeIntervalSince1970 - $0.first < 86_400 && $0.first - appFirstSeen > 86_400 }
        }
    }

    private var appFirstSeen: Double { rows.map(\.first).min() ?? 0 }

    private var trackers: [Group] {
        let tracked = rows.compactMap { row in Companies.of(row.host).flatMap { $0.tracks ? ($0, row) : nil } }
        return Dictionary(grouping: tracked, by: { $0.0.name }).map { name, pairs in
            Group(id: name, title: name, kind: pairs.first?.0.kind, hosts: pairs.map(\.1).sorted { $0.count > $1.count })
        }
        .sorted { $0.lookups > $1.lookups }
    }

    private var others: [Group] {
        let rest = rows.filter { Companies.of($0.host)?.tracks != true }
        return Dictionary(grouping: rest, by: { Self.site($0.host) }).map { site, hosts in
            Group(id: site, title: Companies.of(site)?.name ?? site, kind: nil, hosts: hosts.sorted { $0.count > $1.count })
        }
        .sorted { $0.lookups > $1.lookups }
    }

    var body: some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    AppIcon(identifier: app, size: 40)
                    VStack(alignment: .leading) {
                        Text(AppModel.appName(app)).font(.title3)
                        Text("\(Counted.domains(rows.count)) this week, \(Counted.trackers(trackers.count))")
                            .foregroundStyle(.secondary)
                    }
                }
            }
            if !trackers.isEmpty {
                Section {
                    ForEach(trackers) { group in GroupRow(app: app, group: group, isTracker: true, isNew: group.isNew(appFirstSeen: appFirstSeen)) }
                } header: {
                    Text("Trackers")
                } footer: {
                    Note("Block a company here to stop this app reaching it. Company data from AdGuard's companiesdb.")
                }
            }
            Section("Everything else") {
                ForEach(others) { group in GroupRow(app: app, group: group, isTracker: false, isNew: group.isNew(appFirstSeen: appFirstSeen)) }
            }
        }
        .formStyle(.grouped)
    }

    /// The site a host belongs to: its last two labels, three under a
    /// two-letter country code with a short second label (shop.co.uk).
    static func site(_ host: String) -> String {
        let labels = host.split(separator: ".")
        guard labels.count > 2 else { return host }
        let last = labels[labels.count - 1], second = labels[labels.count - 2]
        let keep = last.count == 2 && ["co", "com", "net", "org", "gov", "ac", "edu", "ne", "or"].contains(String(second)) ? 3 : 2
        return labels.suffix(keep).joined(separator: ".")
    }

    private struct GroupRow: View {
        @Environment(AppModel.self) private var model
        let app: String
        let group: Group
        let isTracker: Bool
        let isNew: Bool
        @State private var expanded = false

        var body: some View {
            DisclosureGroup(isExpanded: $expanded) {
                ForEach(group.hosts, id: \.host) { host in
                    HStack {
                        Text(host.host).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Text(host.blocked == host.count ? String(localized: "blocked") : "\(host.count)")
                            .foregroundStyle(.secondary).monospacedDigit()
                    }
                    .font(.callout)
                }
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        HStack(spacing: 6) {
                            Text(group.title)
                            if isNew {
                                Text("New today").font(.caption).padding(.horizontal, 5).background(.orange.opacity(0.2), in: Capsule())
                                    .help(Text("This app reached it for the first time today."))
                            }
                        }
                        Text(detail).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if group.blocked < group.lookups {
                        Menu("Block") {
                            Button("Block in \(AppModel.appName(app)) only") { for h in group.hosts { model.block(h.host, forApp: app) } }
                            Button("Block everywhere") { for h in group.hosts { model.block(h.host) } }
                        }
                        .fixedSize()
                    } else {
                        Text("Blocked").foregroundStyle(.secondary)
                    }
                }
            }
        }

        private var detail: String {
            var parts: [String] = []
            if let kind = group.kind { parts.append(String(localized: String.LocalizationValue(kind))) }
            parts.append(Counted.domains(group.hosts.count))
            parts.append(group.blocked == 0
                         ? (group.lookups == 1 ? String(localized: "1 lookup") : String(localized: "\(group.lookups) lookups"))
                         : String(localized: "\(group.blocked) of \(group.lookups) blocked"))
            return parts.joined(separator: " · ")
        }
    }
}
