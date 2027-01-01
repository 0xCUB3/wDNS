//
//  SettingsView.swift
//  wDNS
//

import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var customURL = ""
    @State private var tlsServer = ""
    @State private var plainServer = ""
    @State private var entering: ResolverChoice?

    private enum ResolverChoice: Hashable { case cloudflare, quad9, google, controlD, custom, tls, plain, system }

    var body: some View {
        NavigationStack {
            Form {
                if #available(macOS 26.0, *) {
                    Section {
                        // Local DNS goes on without a plan, and that's the free version.
                        LevelRows(enhanced: model.usesURLFilter && Plan.shared.isAllowed ? true : model.isURLFilterOnly ? nil : false) { enhanced in
                            if !enhanced { model.setFilterMethod(.local) }
                            else if !Plan.shared.isAllowed { model.showingPlan = true }
                            else if !model.usesURLFilter { model.setFilterMethod(.localAndURLPaths) }
                        }
                        if model.usesURLFilter && Plan.shared.isAllowed {
                            MacToggleRow(
                                "Work with VPNs",
                                detail: "Includes Private Relay. Turns off Activity and app rules.",
                                isOn: Binding(get: { model.isURLFilterOnly }, set: { model.setFilterMethod($0 ? .urlFilterOnly : .localAndURLPaths) })
                            )
                        }
                        NavigationLink(FreeAndWhy.title) { Form { FreeAndWhy() }.formStyle(.grouped).navigationTitle(FreeAndWhy.title) }
                    } header: {
                        SectionHeaderText("Blocking")
                    }
                }

                if !model.isURLFilterOnly {
                    Section {
                        Picker("DNS Provider", selection: Binding(get: { choice }, set: choose)) {
                            Text("Cloudflare (1.1.1.1)").tag(ResolverChoice.cloudflare)
                            Text("Quad9 (9.9.9.9)").tag(ResolverChoice.quad9)
                            Text("Google (8.8.8.8)").tag(ResolverChoice.google)
                            Text("Control D").tag(ResolverChoice.controlD)
                            Text("Network DNS (Unencrypted)").tag(ResolverChoice.system)
                            Divider()
                            Text("Custom DNS over HTTPS…").tag(ResolverChoice.custom)
                            Text("Custom DNS over TLS…").tag(ResolverChoice.tls)
                            Text("Your Own Plain DNS…").tag(ResolverChoice.plain)
                        }
                        switch choice {
                        case .custom: addressField($customURL, prompt: "https://dns.example/dns-query")
                        case .tls: addressField($tlsServer, prompt: "dns.example")
                        case .plain: addressField($plainServer, prompt: "192.168.1.2:53")
                        default: EmptyView()
                        }
                    }
                }

                Section {
                    HStack(alignment: .center, spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Pause Delay")
                            Text("Waits before pausing blocking, giving you time to cancel.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 12)
                        Picker("Pause Delay", selection: Binding(get: { model.settings.pauseDelay }, set: { model.setPauseDelay($0) })) {
                            Text("None").tag(0); Text("15 Seconds").tag(15); Text("1 Minute").tag(60); Text("5 Minutes").tag(300)
                        }
                        .labelsHidden()
                        .fixedSize()
                    }
                    if !model.isURLFilterOnly {
                        MacToggleRow(
                            "Keep Browsers on wDNS",
                            detail: model.isURLPathsMode
                                ? "Turns off their own DNS."
                                : "Turns off their own DNS and iCloud Private Relay.",
                            isOn: Binding(get: { model.settings.stopBypasses }, set: model.setStopBypasses)
                        )
                        MacToggleRow(
                            "Remember App Connections",
                            detail: "The last 7 days, in Activity.",
                            isOn: Binding(get: { model.settings.rememberConnections }, set: model.setRememberConnections)
                        )
                        if model.settings.rememberConnections {
                            Toggle("Tracker Alerts", isOn: Binding(get: { model.settings.trackerAlerts }, set: model.setTrackerAlerts))
                        }
                    }
                    Toggle("Open at Login", isOn: Binding(get: { model.opensAtLogin }, set: { model.setOpensAtLogin($0) }))
                    Toggle("Show in Menu Bar", isOn: Bindable(model).showsMenuBar)
                } header: {
                    SectionHeaderText("General")
                } footer: {
                    Text("Blocking keeps running after you quit.")
                }

                if model.state == .off { SetupAgainSection() }

                if #available(macOS 26.0, *), Plan.shared.productID != nil {
                    Section { PlanRow { model.showingPlan = true } }
                }

                CloudSyncSection()

                if Settings.isEverywhereAvailable {
                    EverywhereSection(
                        stage: model.everywhereStage,
                        isOn: model.settings.everywhere,
                        onToggle: { model.setEverywhere($0) }
                    )
                }

                Section {
                    NavigationLink("How wDNS Works") {
                        Form {
                            HowItWorks(
                                method: model.filterMethod,
                                dns: model.isEverywhereActive ? "wDNS Everywhere" : (model.isURLFilterOnly ? nil : model.settings.resolver.name),
                                dnsIsEverywhere: model.isEverywhereActive || (!model.isURLFilterOnly && model.settings.resolver.isEverywhere)
                            )
                        }
                        .formStyle(.grouped)
                        .navigationTitle("How wDNS Works")
                    }
                    NavigationLink("Credits & Licenses") { Form { CreditsSections() }.formStyle(.grouped).navigationTitle("Credits & Licenses") }
                    NavigationLink("Advanced") { MacAdvancedSettingsScreen() }
                }
            }
            .onAppear {
                switch model.settings.resolver {
                case .custom(let url) where url != Resolver.google.dohURL && url != Resolver.controlD.dohURL:
                    customURL = url.absoluteString
                case .tls(let server): tlsServer = server
                case .plain(let server): plainServer = server
                default: break
                }
            }
        }
    }

    private func addressField(_ text: Binding<String>, prompt: String) -> some View {
        HStack { TextField("Address", text: text, prompt: Text(verbatim: prompt)).onSubmit(saveEntered); Button("Use", action: saveEntered) }
    }

    private var choice: ResolverChoice {
        if let entering { return entering }
        return switch model.settings.resolver {
        case .cloudflare: .cloudflare
        case .quad9: .quad9
        case .custom(let url) where url == Resolver.google.dohURL: .google
        case .custom(let url) where url == Resolver.controlD.dohURL: .controlD
        case .custom: .custom
        case .tls: .tls
        case .plain: .plain
        case .system: .system
        }
    }

    private func choose(_ c: ResolverChoice) {
        entering = nil
        switch c {
        case .cloudflare: model.setResolver(.cloudflare)
        case .quad9: model.setResolver(.quad9)
        case .google: model.setResolver(.google)
        case .controlD: model.setResolver(.controlD)
        case .system: model.setResolver(.system)
        case .custom, .tls, .plain:
            if let r = resolver(for: c) { model.setResolver(r) } else { entering = c }
        }
    }

    private func resolver(for c: ResolverChoice) -> Resolver? {
        switch c {
        case .custom:
            guard let url = URL(string: customURL), url.scheme == "https", url.host() != nil else { return nil }
            return .custom(url)
        case .tls: return ServerAddress(tlsServer, defaultPort: 853) == nil ? nil : .tls(tlsServer.trimmingCharacters(in: .whitespaces))
        case .plain: return ServerAddress(plainServer, defaultPort: 53) == nil ? nil : .plain(plainServer.trimmingCharacters(in: .whitespaces))
        default: return nil
        }
    }

    private func saveEntered() {
        guard let r = resolver(for: choice) else {
            model.message = choice == .custom ? String(localized: "Enter an https:// address.") : String(localized: "Enter a host name or IP address.")
            return
        }
        entering = nil; model.setResolver(r)
    }
}

private struct MacAdvancedSettingsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var showExceptions = false
    @State private var confirmUninstall = false
    @State private var exporting = false
    @State private var importing = false
    @State private var confirmingAdvancedMode = false

    var body: some View {
        Form {
            Section {
                Toggle("Custom & Specialist Lists", isOn: Binding(
                    get: { model.settings.advancedMode },
                    set: { on in
                        if on { confirmingAdvancedMode = true } else { model.setAdvancedMode(false) }
                    }
                ))
            } header: { SectionHeaderText("Lists") }
            if !model.isURLFilterOnly {
                Section {
                    if !model.settings.resolver.isPlaintext {
                        Picker("If Encrypted DNS Is Down", selection: Binding(get: { model.settings.fallback }, set: { model.setFallback($0) })) {
                            Text("Wait for It").tag(FallbackPolicy.refuse)
                            Text("Use Network DNS").tag(FallbackPolicy.system)
                        }
                    }
                    toggleRow("Uncover Hidden Trackers", "Finds trackers posing as the site.", \.uncloakCNAMEs, model.setUncloakCNAMEs)
                    toggleRow("Block Rebinding Attacks", "Keeps sites out of your home network.", \.blockRebinding, model.setBlockRebinding)
                    toggleRow("Also Block Apps That Skip System DNS", "Nothing is decrypted. Turns off HTTP/3.", \.hostnameBlocking, model.setHostnameBlocking)
                    toggleRow("Apple Compatibility Exceptions", "Keeps \(Catalog.exceptions.count) core Apple services working.", \.exceptionsEnabled, model.setExceptions(enabled:))
                    if model.settings.exceptionsEnabled {
                        DisclosureGroup("Choose Exceptions", isExpanded: $showExceptions) {
                            ForEach(Catalog.exceptions) { ex in
                                MacToggleRow(
                                    LocalizedStringKey(ex.domain),
                                    detail: LocalizedStringKey(ex.localizedReason),
                                    isOn: Binding(get: { !model.settings.disabledExceptions.contains(ex.domain) }, set: { model.setException(ex.domain, enabled: $0) })
                                )
                            }
                        }
                    }
                } header: { SectionHeaderText("Protection & Fallback") }
            }

            Section {
                ForEach(model.settings.offNetworks, id: \.self) { network in
                    HStack {
                        Image(systemName: "wifi").foregroundStyle(.secondary)
                        Text(network)
                        if model.settings.offOnNetwork == network { Text("Connected").font(.caption).foregroundStyle(.secondary) }
                        Spacer()
                        RemoveButton(label: "Remove network") { model.removeNetwork(network) }
                    }
                }
                Button("Turn Off on This Wi-Fi Network") { Task { await model.addCurrentNetwork() } }
            } header: { SectionHeaderText("Networks") }

            Section {
                Picker("Update Lists", selection: Binding(get: { model.settings.updateIntervalHours }, set: { model.setUpdateInterval(hours: $0) })) {
                    Text("Every 6 Hours").tag(6); Text("Every Day").tag(24); Text("Every Week").tag(168)
                }
            } header: { SectionHeaderText("Updates") }

            Section {
                if model.isURLFilterOnly {
                    LabeledContent("Rules Loaded", value: model.urlFilterCount > 0 ? model.urlFilterCount.formatted() : "–")
                } else if let status = model.status {
                    LabeledContent("Domains Loaded", value: status.blockedDomains.formatted())
                    LabeledContent("Total Blocked", value: status.blocked.total.formatted())
                    LabeledContent("Route", value: status.route == .doh ? String(localized: "Encrypted") : String(localized: "Unencrypted"))
                }
                NavigationLink("Diagnostics & Logs") {
                    DiagnosticsLogsView(
                        report: { model.diagnostics() },
                        logs: { ProviderLog.tail(100) },
                        onCopy: {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString($0, forType: .string)
                        },
                        onClearLogs: { ProviderLog.clear() }
                    )
                }
                HStack {
                    Button("Export Settings…") { exporting = true }
                    Button("Import Settings…") { importing = true }
                }
                if !model.isURLFilterOnly {
                    Button("Remove Network Extension…", role: .destructive) { confirmUninstall = true }
                        .confirmationDialog("Remove network extension?", isPresented: $confirmUninstall) {
                            Button("Remove", role: .destructive) { Task { await model.uninstall() } }
                        } message: { Text("Your lists and rules stay on this Mac.") }
                }
            } header: { SectionHeaderText("Diagnostics & Data") }
        }
        .navigationTitle("Advanced")
        .fileExporter(isPresented: $exporting, document: SettingsFile(data: model.exportSettings() ?? Data()), contentType: .json, defaultFilename: "wDNS Settings") {
            if case .failure(let e) = $0 { model.message = e.localizedDescription }
        }
        .settingsImporter(
            isPresented: $importing,
            message: "This replaces your lists, rules, modes, and settings.",
            onError: { model.message = $0 },
            onImport: { model.importSettings($0) }
        )
        .sheet(isPresented: $confirmingAdvancedMode) {
            AdvancedModeSheet(isURLFilter: model.isURLFilterOnly) { model.setAdvancedMode(true) }
        }
    }

    private func toggleRow(_ title: LocalizedStringKey, _ detail: LocalizedStringKey, _ keyPath: KeyPath<Settings, Bool>, _ set: @escaping (Bool) -> Void) -> some View {
        MacToggleRow(title, detail: detail, isOn: Binding(get: { model.settings[keyPath: keyPath] }, set: set))
    }
}

/// Vertically centers the switch beside multi-line labels in macOS grouped Forms.
private struct MacToggleRow: View {
    let title: LocalizedStringKey
    let detail: LocalizedStringKey
    @Binding var isOn: Bool

    init(_ title: LocalizedStringKey, detail: LocalizedStringKey, isOn: Binding<Bool>) {
        self.title = title
        self.detail = detail
        self._isOn = isOn
    }

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: 12)
            Toggle(title, isOn: $isOn)
                .labelsHidden()
                .toggleStyle(.switch)
        }
    }
}

private struct SettingsFile: FileDocument {
    static let readableContentTypes: [UTType] = [.json]
    var data: Data
    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws { data = configuration.file.regularFileContents ?? Data() }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}
