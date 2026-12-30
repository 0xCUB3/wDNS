//
//  AppReportScreen.swift
//  wDNS (iOS)
//
//  Import a privacy report and check the domains used by each app.
//

import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

struct AppReportScreen: View {
    @Environment(IOSModel.self) private var model
    var initialURL: URL? = nil
    @State private var importing = false
    @State private var loading = false
    @State private var apps: [String: Set<String>] = [:]
    @State private var search = ""

    var body: some View {
        List {
            if apps.isEmpty {
                Section {
                    Text("1. Turn on App Privacy Report in Settings → Privacy & Security.")
                    Text("2. Pause wDNS, use the part of the app that’s broken, then resume.")
                    Text("3. In App Privacy Report, tap Share → wDNS, or Save to Files and import below.")
                    if loading { ProgressView() } else { Button("Import Privacy Report…") { importing = true } }
                } footer: {
                    Text("The report never leaves this device.")
                }
            } else {
                Section {
                    TextField("Search app identifiers", text: $search)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    ForEach(apps.keys.sorted().filter { search.isEmpty || $0.localizedCaseInsensitiveContains(search) }, id: \.self) { app in
                        NavigationLink(app) { AppDomainCheck(domains: apps[app, default: []].sorted()) }
                    }
                } header: {
                    Text("Choose an App to Check")
                } footer: {
                    Text("This report is gone when you close this screen.")
                }
            }
        }
        .navigationTitle("Troubleshoot an App")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if !apps.isEmpty {
                ToolbarItem(placement: .primaryAction) {
                    Button("Clear", role: .destructive) { apps = [:]; search = "" }
                }
            }
        }
        .task(id: initialURL) {
            if let initialURL { await loadReport(from: initialURL) }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            guard case .success(let url) = result else {
                model.message = String(localized: "Couldn’t open the report. Save it to Files and try again.")
                return
            }
            Task { await loadReport(from: url) }
        }
    }

    private func loadReport(from url: URL) async {
        loading = true
        defer { loading = false }
        do {
            apps = try await Task.detached(priority: .userInitiated) {
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                let limit = 32 * 1024 * 1024
                guard try file.seekToEnd() <= limit else { throw WDNSError(message: String(localized: "Choose a report no larger than 32 MB.")) }
                try file.seek(toOffset: 0)
                let data = try file.read(upToCount: limit) ?? Data()
                return DomainText.reportDomains(data)
            }.value
            if apps.isEmpty { model.message = String(localized: "No app domains found. Choose an exported App Privacy Report with network activity.") }
        } catch { model.message = error.localizedDescription }
    }
}

private struct AppDomainCheck: View {
    @Environment(IOSModel.self) private var model
    let domains: [String]
    @State private var blocked: [String] = []
    @State private var checked = 0
    @State private var unknown = 0

    private var filter: String? {
        guard !model.isLocalOnly, model.phase == .on || model.phase == .changesPending,
              model.status == .running, model.prefilter?.tag == model.delivered else { return nil }
        return model.delivered
    }

    var body: some View {
        List {
            if filter == nil {
                Text("wDNS needs to be on to check this. Turn it on, then come back.")
            } else {
                Section {
                    if checked < domains.count { ProgressView(value: Double(checked), total: Double(domains.count)) }
                    Text("Checked \(checked) of \(domains.count) domains. Blocked: \(blocked.count). Unknown: \(unknown).")
                } footer: {
                    Text("Allows the whole site, in every app.")
                }
                ForEach(blocked, id: \.self) { host in
                    let choices = DomainText.prefixChoices(for: host)
                    let allowedMatch = choices.first { model.settings.allowed.contains($0) }
                    HStack {
                        Text(host)
                        Spacer()
                        if let allowedMatch {
                            Text(allowedMatch == host ? String(localized: "Allowed") : String(localized: "Allowed (\(allowedMatch))"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else if choices.count > 1 {
                            Menu("Allow") {
                                ForEach(choices, id: \.self) { choice in
                                    Button(choice == host ? String(localized: "Allow \(choice)") : String(localized: "Allow \(choice) (and subdomains)")) {
                                        _ = model.allow(choice)
                                    }
                                }
                            }
                            .buttonStyle(.borderless)
                        } else {
                            Button("Allow") { _ = model.allow(host) }.buttonStyle(.borderless)
                        }
                    }
                }
            }
        }
        .navigationTitle("Blocked Domains")
        .toolbar { ApplyButton() }
        .task(id: filter) {
            blocked = []; checked = 0; unknown = 0
            guard filter != nil else { return }
            for host in domains {
                guard !Task.isCancelled, let url = URL(string: "https://\(host)/") else { return }
                let verdict = await NEURLFilter.verdict(for: url)
                guard !Task.isCancelled else { return }
                if verdict == .deny { blocked.append(host) }
                else if verdict != .allow { unknown += 1 }
                checked += 1
            }
        }
    }
}
