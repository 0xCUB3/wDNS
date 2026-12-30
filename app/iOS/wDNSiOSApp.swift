//
//  wDNSiOSApp.swift
//  wDNS (iOS)
//
//  The three tabs, app lifecycle and presentations shared across tabs.
//

import SwiftUI

private enum AppTab: Hashable { case home, filters, settings }

private struct ImportedReport: Identifiable {
    let id = UUID()
    let url: URL
}

@main
struct WDNSiOSApp: App {
    @State private var model = IOSModel()
    @State private var selectedTab: AppTab = .home
    @State private var needsRefreshOnActive = true
    @State private var sharedReport: ImportedReport?
    @Environment(\.scenePhase) private var scenePhase
    /// Setup goes on after the filter turns on, to show it working.
    @State private var settingUp = false

    init() {
        BackgroundUpdate.register()
    }

    var body: some Scene {
        WindowGroup {
            TabView(selection: $selectedTab) {
                Tab("Home", systemImage: "shield.fill", value: AppTab.home) {
                    NavigationStack { HomeScreen(openFilters: { selectedTab = .filters }) }
                }
                Tab("Filters", systemImage: "line.3.horizontal.decrease.circle", value: AppTab.filters) {
                    NavigationStack { FiltersScreen() }
                }
                Tab("Settings", systemImage: "gear", value: AppTab.settings) {
                    NavigationStack { SettingsScreen() }
                }
            }
            .environment(model)
            .onChange(of: scenePhase) { _, phase in
                switch phase {
                case .active:
                    if needsRefreshOnActive {
                        needsRefreshOnActive = false
                        Task { await model.refresh() }
                    }
                case .background:
                    needsRefreshOnActive = true
                    BackgroundUpdate.schedule()
                default: break
                }
            }
            #if DEBUG
            .task { await developmentHooks() }
            #endif
            .fullScreenCover(isPresented: Binding(get: { !Setup.shared.dismissed && (settingUp || model.phase == .off) }, set: { if !$0 { dismissSetup() } })) {
                SetupScreen(started: $settingUp, finish: dismissSetup)
                    .environment(model)
            }
            .onChange(of: model.phase == .off, initial: true) { _, off in if !off { Setup.shared.turnedOn() } }
            .sheet(isPresented: $model.showingPlan) {
                PlanView(useFree: model.isLocalOnly || !Plan.hasFree ? nil : {
                    model.showingPlan = false
                    Task { await model.useLocalDNS() }
                }, notNow: { model.showingPlan = false })
            }
            .sheet(item: $sharedReport) { item in
                NavigationStack {
                    AppReportScreen(initialURL: item.url)
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) {
                                Button("Done") { sharedReport = nil }
                            }
                        }
                }
                .environment(model)
            }
            .onOpenURL { url in
                guard url.isFileURL else { return }
                selectedTab = .filters
                sharedReport = ImportedReport(url: url)
            }
            .alert(
                "wDNS",
                isPresented: Binding(get: { model.message != nil }, set: { if !$0 { model.message = nil; model.messageOpensSettings = false } }),
                actions: {
                    if model.messageOpensSettings {
                        Button("Open Settings") {
                            model.message = nil
                            model.messageOpensSettings = false
                            if let url = URL(string: UIApplication.openSettingsURLString) {
                                UIApplication.shared.open(url)
                            }
                        }
                    }
                    Button("OK", role: .cancel) { model.message = nil; model.messageOpensSettings = false }
                },
                message: { Text(model.message ?? "") }
            )
        }
    }

    private func dismissSetup() {
        settingUp = false
        Setup.shared.dismiss(isOff: model.phase == .off)
    }

    #if DEBUG
    private func developmentHooks() async {
        let args = ProcessInfo.processInfo.arguments
        func value(_ flag: String) -> String? {
            args.firstIndex(of: flag).flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil }
        }
        let hosts = { (s: String) in s.split(separator: ",").map(String.init) }
        if let lists = value("-wdns-lists") {
            model.setLists(lists == "-" ? [] : hosts(lists))
        }
        if let allow = value("-wdns-allow") {
            model.setAllowed(allow == "-" ? [] : hosts(allow))
        }
        if let block = value("-wdns-block") { model.block(hosts(block).joined(separator: "\n")) }
        if let list = value("-wdns-add-list") { model.addList(list) }
        if let list = value("-wdns-selftest") {
            await model.selfTest(hosts(list))
        }
        if args.contains("-wdns-background") {
            _ = await BackgroundUpdate.runIfNeeded()
        }
        if args.contains("-wdns-reset") {
            do { try await model.resetCache() } catch { model.message = "PIR refresh: \(error.localizedDescription)" }
        }
        if let list = value("-wdns-check") {
            await model.selfTest(hosts(list), build: false)
        }
    }
    #endif
}
