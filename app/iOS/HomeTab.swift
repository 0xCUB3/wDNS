//
//  HomeTab.swift
//  wDNS (iOS)
//
//  Protection status, filter statistics and actions on Home.
//

import SwiftUI

struct HomeScreen: View {
    @Environment(IOSModel.self) private var model
    var openFilters: () -> Void
    @State private var showingRelayHelp = false
    @State private var showingCapacity = false
    @Environment(\.scenePhase) private var scenePhase

    private var domainCount: Int {
        model.isLocalOnly ? (model.localRecord?.domains ?? 0) : (model.lastBuild?.domains ?? 0)
    }

    private var pauseExtraNote: String? {
        var parts: [String] = []
        if model.isEverywhereActive && model.everywhereVerified { parts.append(String(localized: "wDNS Everywhere keeps blocking.")) }
        if model.pauseNotificationDenied { parts.append(String(localized: "Open wDNS to resume when done.")) }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    var body: some View {
        let state = model.state
        List {
            Section {
                VStack(spacing: 8) {
                    if state.isWorking {
                        ProgressView().controlSize(.large).frame(height: 40)
                    } else {
                        Image(systemName: state.symbol)
                            .font(.system(size: 38, weight: .semibold))
                            .foregroundStyle(state.tone.color)
                            .accessibilityHidden(true)
                    }

                    VStack(spacing: 4) {
                        Text(state.title).font(.title2.weight(.bold)).multilineTextAlignment(.center)
                        StateDetailText(
                            state: state,
                            pausingAt: model.pendingPause?.startsAt,
                            pausedUntil: Date(timeIntervalSince1970: TimeInterval(model.settings.pausedUntil)),
                            pauseNote: String(localized: "when you open wDNS"),
                            pauseExtraNote: pauseExtraNote,
                            protectedNote: model.updateNote
                        )
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                    }

                    if !state.isWorking {
                        HStack(spacing: 8) {
                            if let action = state.action {
                                Button(action.title) { run(action) }
                                    .glassButtonStyleCompat(prominent: true)
                                    .tint(state.tone == .gray ? Color.accentColor : state.tone.color)
                            }
                            if state.canPause {
                                Menu("Pause") {
                                    Button("5 Minutes") { Task { await model.requestPause(seconds: 300) } }
                                    Button("1 Hour") { Task { await model.requestPause(seconds: 3600) } }
                                    Button("Until Tomorrow") { Task { await model.pauseUntilTomorrow() } }
                                }
                                .glassButtonStyleCompat()
                            }
                            if model.phase != .off {
                                Button("Turn Off", role: .destructive) { Task { await model.turnOff() } }
                                    .glassButtonStyleCompat()
                            }
                        }
                        .buttonBorderShape(.capsule)
                        .controlSize(.small)
                        .padding(.top, 6)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
            }
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))

            if model.phase != .off {
                Section {
                    let capacity = model.prefilterCapacity
                    let prefilterBits = model.isLocalOnly ? nil : (capacity?.neededBits ?? model.prefilter?.bitCount)
                    StatsCardsView {
                        Button { showingCapacity = true } label: {
                            StatCard(
                                title: model.blocksPaths ? "Rules" : "Domains",
                                value: domainCount > 0 ? domainCount.formatted() : "–",
                                icon: "line.3.horizontal.decrease.circle",
                                tint: model.phase == .on ? Tone.green.color : .secondary,
                                warningColor: FilterCapacityView.warningColor(for: prefilterBits)
                            )
                        }
                        .buttonStyle(.borderless)
                        .tint(.primary)
                        Button(action: openFilters) {
                            StatCard(
                                title: "Lists",
                                value: model.activeListCount.formatted(),
                                icon: "list.bullet",
                                tint: .accentColor
                            )
                        }
                        .buttonStyle(.borderless)
                        .tint(.primary)
                    }
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 0, trailing: 0))
                .sheet(isPresented: $showingCapacity) {
                    let capacity = model.prefilterCapacity
                    FilterCapacityView(
                        rulesCount: domainCount,
                        listsCount: model.activeListCount,
                        bitCount: model.isLocalOnly ? nil : model.prefilter?.bitCount,
                        neededBitCount: model.isLocalOnly ? nil : capacity?.neededBits,
                        isEstimated: capacity?.estimated ?? false,
                        databaseVersion: model.isLocalOnly ? nil : model.prefilter?.databaseVersion,
                        isLocalDNS: model.isLocalOnly,
                        onClose: { showingCapacity = false }
                    )
                }
            }

            if state == .protected { SiteTestSection(source: model.liveTest) }
            if model.phase != .off {
                HelpSection(source: model.liveTest, everywhereActive: model.isEverywhereActive, isAllowed: model.isAllowed) { model.allowNow($0) }
            }

            if !model.settings.modes.isEmpty || model.phase != .off {
                ModesSection()
            }
        }
        .listStyle(.insetGrouped)
        .readableIPadContentWidth()
        .toolbar(.hidden, for: .navigationBar)
        .refreshable { await model.refresh() }
        .alert("Another App Is in the Way", isPresented: $showingRelayHelp) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(SharedCopy.relayConflict)
        }
        .task(id: scenePhase == .active && !model.isLocalOnly && (model.phase == .waitingForSystem || model.isSyncingUpdate)) {
            if scenePhase == .active { await model.watchDelivery() }
        }
    }

    private func run(_ action: ProtectionState.Action) {
        switch action {
        case .turnOn:
            if Setup.shared.openIfSkipped(choseMethod: model.isLocalOnly) { return }
            Task { await model.apply(allowInstall: true, reusePrepared: true) }
        case .applyChanges: Task { await model.applyChanges() }
        case .fix: Task { await model.fix() }
        case .resume: Task { await model.resume() }
        case .cancelPause: model.cancelPendingPause()
        case .explainConflict: showingRelayHelp = true
        case .useStandard: Task { await model.useLocalDNS() }
        case .seePlans: model.showingPlan = true
        case .chooseLists: openFilters()
        // The Mac's.
        case .openSystemSettings, .useNetworkDNS: break
        }
    }
}
