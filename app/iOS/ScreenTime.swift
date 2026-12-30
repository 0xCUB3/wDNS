//
//  ScreenTime.swift
//  wDNS (iOS)
//
//  Blocking whole apps, through Screen Time: the one way an iPhone app can
//  stop another app (build plan §1, damian). Blocked apps show Screen
//  Time's shield instead of opening. It doesn't cut their network: iOS
//  doesn't let an app do that on an iPhone that isn't managed.
//

import FamilyControls
import ManagedSettings
import Observation
import os
import SwiftUI

/// Screen Time access, asked for once: blocked apps and modes need it.
@MainActor
enum ScreenTimeAccess {
    private static let log = Logger(subsystem: Bundles.app, category: "screentime")

    static var approved: Bool { AuthorizationCenter.shared.authorizationStatus == .approved }

    /// Asks when access hasn't been given. Nil once it's granted; otherwise
    /// the message to show.
    static func request() async -> String? {
        guard !approved else { return nil }
        do {
            try await AuthorizationCenter.shared.requestAuthorization(for: .individual)
        } catch {
            log.error("authorization: \(String(describing: error), privacy: .public)")
        }
        return approved ? nil : String(localized: "Allow wDNS to use Screen Time, in the Settings app, to block apps and modes.")
    }
}

@MainActor
@Observable
final class ScreenTime {
    private(set) var authorized = ScreenTimeAccess.approved
    var selection: FamilyActivitySelection = ScreenTime.saved.load() ?? FamilyActivitySelection() {
        didSet { Self.saved.save(selection); apply() }
    }
    var message: String?

    @ObservationIgnored private let store = ManagedSettingsStore(named: .init("wdns"))
    private static let saved = Saved<FamilyActivitySelection>("screenTimeSelection")

    var count: Int { selection.applicationTokens.count + selection.categoryTokens.count + selection.webDomainTokens.count }

    /// Screen Time asks for Face ID or the passcode once.
    func authorize() async {
        message = await ScreenTimeAccess.request()
        authorized = ScreenTimeAccess.approved
        if authorized { apply() }
    }

    /// The shields match the selection; an empty one lifts them.
    func refreshAuthorization() {
        authorized = ScreenTimeAccess.approved
    }

    func apply() {
        guard authorized else { return }
        store.shield.applications = selection.applicationTokens.isEmpty ? nil : selection.applicationTokens
        store.shield.applicationCategories = selection.categoryTokens.isEmpty ? nil : .specific(selection.categoryTokens)
        store.shield.webDomains = selection.webDomainTokens.isEmpty ? nil : selection.webDomainTokens
    }
}

struct BlockedAppsScreen: View {
    @State private var screenTime = ScreenTime()
    @State private var picking = false
    @State private var confirmUnblock = false

    var body: some View {
        Form {
            if screenTime.authorized {
                Section {
                    Button(screenTime.count == 0 ? "Choose Apps to Block" : "Change Blocked Apps") { picking = true }
                    if screenTime.count > 0 {
                        Button("Unblock All", role: .destructive) { confirmUnblock = true }
                    }
                } footer: {
                    Text("\(summary) Stops the app from opening, not its network connections.")
                }
            } else {
                Section {
                    Button("Allow Screen Time Access") { Task { await screenTime.authorize() } }
                } footer: {
                    Text("wDNS never sees which apps you use.")
                }
            }
        }
        .readableIPadContentWidth()
        .navigationTitle("Blocked Apps")
        .familyActivityPicker(isPresented: $picking, selection: $screenTime.selection)
        .alert("Unblock All Apps?", isPresented: $confirmUnblock) {
            Button("Unblock All", role: .destructive) { screenTime.selection = FamilyActivitySelection() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Sites blocked in Filters stay blocked.")
        }
        .alert("wDNS", isPresented: Binding(get: { screenTime.message != nil }, set: { if !$0 { screenTime.message = nil } })) {
        } message: {
            Text(screenTime.message ?? "")
        }
        .onAppear {
            screenTime.refreshAuthorization()
            screenTime.apply()
        }
    }

    private var summary: String {
        let s = screenTime.selection
        var parts: [String] = []
        if !s.applicationTokens.isEmpty { parts.append(String(AttributedString(localized: "^[\(s.applicationTokens.count) app](inflect: true)").characters)) }
        if !s.categoryTokens.isEmpty { parts.append(String(AttributedString(localized: "^[\(s.categoryTokens.count) category](inflect: true)").characters)) }
        if !s.webDomainTokens.isEmpty { parts.append(String(AttributedString(localized: "^[\(s.webDomainTokens.count) website](inflect: true)").characters)) }
        return parts.isEmpty ? String(localized: "No apps blocked.") : String(localized: "Blocked: \(parts.formatted(.list(type: .and))).")
    }
}
