//
//  SettingsTab.swift
//  wDNS (iOS)
//
//  Blocking preferences, Local DNS notifications and advanced settings.
//

import SwiftUI
import UniformTypeIdentifiers
import UserNotifications

struct SettingsScreen: View {
    @Environment(IOSModel.self) private var model

    var body: some View {
        Form {
            Section {
                if Plan.hasFree {
                    NavigationLink { BlockingScreen() } label: {
                        LabeledContent("Blocking", value: model.isLocalOnly ? String(localized: "Free") : Plan.shared.isAllowed ? String(localized: "Paid") : "")
                    }
                }
                Picker("Pause Delay", selection: Binding(get: { model.settings.pauseDelay }, set: { model.setPauseDelay($0) })) {
                    Text("None").tag(0); Text("15 Seconds").tag(15); Text("1 Minute").tag(60); Text("5 Minutes").tag(300)
                }
            } footer: {
                Text("Waits before pausing blocking, giving you time to cancel.")
            }

            if model.isLocalOnly { LocalDNSAlertsSection() }
            if model.state == .off { SetupAgainSection() }

            if Plan.shared.productID != nil || (Plan.isRequired && !Plan.hasFree) {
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
                            method: model.settings.filterMethod,
                            dns: model.isEverywhereActive ? "wDNS Everywhere" : (model.isLocalOnly ? model.settings.resolver.name : nil),
                            dnsIsEverywhere: model.isEverywhereActive || (model.isLocalOnly && model.settings.resolver.isEverywhere)
                        )
                    }
                    .readableIPadContentWidth().navigationTitle("How wDNS Works").navigationBarTitleDisplayMode(.inline)
                }
                if !Plan.hasFree { NavigationLink(FreeAndWhy.title) { Form { FreeAndWhy() }.readableIPadContentWidth().navigationTitle(FreeAndWhy.title).navigationBarTitleDisplayMode(.inline) } }
                NavigationLink("Credits & Licenses") { Form { CreditsSections() }.readableIPadContentWidth().navigationTitle("Credits & Licenses") }
                NavigationLink("Advanced") { AdvancedSettingsScreen() }
            }
        }
        .readableIPadContentWidth()
        .navigationTitle("Settings")
    }
}

private struct LocalDNSAlertsSection: View {
    @Environment(IOSModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var requesting = false
    @State private var denied = false

    var body: some View {
        Section {
            Toggle("Notify Me If Blocking Stops", isOn: Binding(
                get: { model.settings.localDNSAlerts && !denied },
                set: { enabled in
                    if !enabled {
                        model.update { $0.localDNSAlerts = false }
                        LocalDNSAlert.clear()
                        return
                    }
                    requesting = true
                    Task {
                        defer { requesting = false }
                        let center = UNUserNotificationCenter.current()
                        if (try? await center.requestAuthorization(options: [.alert, .sound])) == true {
                            denied = false
                            model.update { $0.localDNSAlerts = true }
                        } else {
                            denied = true
                            model.messageOpensSettings = true
                            model.message = String(localized: "Allow notifications for wDNS in Settings.")
                        }
                    }
                }
            )).disabled(requesting)
        }
        .task(id: scenePhase) {
            guard scenePhase == .active else { return }
            denied = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus == .denied
        }
    }
}

private struct AdvancedSettingsScreen: View {
    @Environment(IOSModel.self) private var model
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
            }
            if !model.isLocalOnly {
                Section {
                    Toggle("Block If wDNS Is Down", isOn: Binding(get: { model.settings.failClosed }, set: { on in Task { await model.setFailClosed(on) } }))
                } footer: {
                    Text("Blocks possible matches when wDNS can’t be reached.")
                }
            }
            Section {
                NavigationLink("Diagnostics & Logs") {
                    DiagnosticsLogsView(
                        report: { model.diagnostics() },
                        logs: { ProviderLog.tail(100) },
                        onCopy: { UIPasteboard.general.string = $0 },
                        onClearLogs: { ProviderLog.clear() }
                    )
                    .readableIPadContentWidth()
                }
                ShareLink(item: SettingsExport(), preview: SharePreview("wDNS Settings")) { Text("Export Settings…") }
                Button("Import Settings…") { importing = true }
            }
        }
        .readableIPadContentWidth()
        .navigationTitle("Advanced").navigationBarTitleDisplayMode(.inline)
        .settingsImporter(
            isPresented: $importing,
            message: "This replaces your lists, rules, modes, and settings.",
            onError: { model.message = $0 },
            onImport: { data in Task { await model.importSettings(data) } }
        )
        .sheet(isPresented: $confirmingAdvancedMode) {
            AdvancedModeSheet(isURLFilter: !model.isLocalOnly) { model.setAdvancedMode(true) }
        }
    }
}

private struct SettingsExport: Transferable {
    static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .json) { _ in
            let encoder = JSONEncoder(); encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            return (try? encoder.encode(Settings.load())) ?? Data()
        }
        .suggestedFileName("wDNS Settings.json")
    }
}
