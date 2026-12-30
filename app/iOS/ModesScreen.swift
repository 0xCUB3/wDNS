//
//  ModesScreen.swift
//  wDNS (iOS)
//
//  Modes on the iPhone: sites blocked in Safari and apps' web pages, and
//  apps shielded with Screen Time, by hand, with a Focus, or from
//  Shortcuts.
//

import FamilyControls
import SwiftUI

/// The toggles, on Home. Tapping any mode opens its editor.
struct ModesSection: View {
    @Environment(IOSModel.self) private var model
    @State private var editing: Mode?

    var body: some View {
        Section {
            ForEach(model.settings.modes) { mode in
                if mode.endsAt(after: .now) != nil {
                    TimelineView(.everyMinute) { context in
                        ModeRow(mode: mode, now: context.date) { editing = mode }
                    }
                } else {
                    ModeRow(mode: mode, now: .now) { editing = mode }
                }
            }
            Menu(model.settings.modes.isEmpty ? "Add Focus Mode" : "Add Mode") {
                ForEach(Mode.suggestions.filter { s in !model.settings.modes.contains { $0.name == s.name } }) { s in
                    Button { editing = s } label: { Label(s.name, systemImage: s.symbol) }
                }
                Button("Custom Mode") { editing = Mode(name: "") }
            }
            .sheet(item: $editing) { mode in
                NavigationStack { ModeEditor(mode: mode) }.environment(model)
            }
        } header: {
            SectionHeaderText("Focus Modes")
        } footer: {
            if model.settings.modes.isEmpty {
                Text("Block distractions on a timer or with a Focus.")
            }
        }
    }
}

private struct ModeRow: View {
    @Environment(IOSModel.self) private var model
    let mode: Mode
    let now: Date
    let edit: () -> Void

    var body: some View {
        let on = mode.isOn(at: now)
        HStack(spacing: 12) {
            Button(action: edit) {
                HStack(spacing: 12) {
                    IconBadge(systemName: mode.symbol, tint: .accentColor, isOn: on)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(mode.name)
                            .font(.body.weight(.medium))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if on, let detail {
                            Text(detail).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if on {
                Button("Turn Off") { model.turnMode(mode.id, on: false) }.buttonStyle(.borderless)
            } else {
                Menu("Turn On") {
                    Button("For 30 Minutes") { turnOn(1800) }
                    Button("For 1 Hour") { turnOn(3600) }
                    Button("For 2 Hours") { turnOn(7200) }
                    Button("Until I Turn It Off") { turnOn(nil) }
                }
            }
        }
    }

    private var detail: String? {
        if mode.focus { return String(localized: "On with your Focus") }
        return mode.endsAt(after: now).map { String(localized: "On until \($0.formatted(date: .omitted, time: .shortened))") }
    }

    private func turnOn(_ seconds: TimeInterval?) {
        Task { await model.turnModeOn(mode.id, for: seconds) }
    }
}

private struct ModeEditor: View {
    @Environment(IOSModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State var mode: Mode
    @State private var domainsText = ""
    @State private var apps = FamilyActivitySelection()
    @State private var picking = false
    @State private var authorized = ScreenTimeAccess.approved
    /// Why Screen Time access wasn't given, shown under the apps.
    @State private var notice: String?
    @State private var confirmRemove = false

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $mode.name, prompt: Text("Work"))
            }
            Section {
                TextEditor(text: $domainsText)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .frame(minHeight: 120)
            } header: {
                Text("Sites")
            } footer: {
                Text("One per line. Blocks web pages only. To block an app, choose it below.")
            }
            Section {
                if authorized {
                    let count = apps.applicationTokens.count + apps.categoryTokens.count + apps.webDomainTokens.count
                    Button(count == 0 ? "Choose apps" : "Change apps") { picking = true }
                    if count > 0 {
                        Text("\(count) selected").foregroundStyle(.secondary)
                    }
                } else {
                    Button("Allow Screen Time access") {
                        Task {
                            notice = await ScreenTimeAccess.request()
                            authorized = ScreenTimeAccess.approved
                        }
                    }
                }
            } header: {
                Text("Apps")
            } footer: {
                Text(notice ?? String(localized: "These won’t open while the mode is on."))
            }
            if model.settings.modes.contains(where: { $0.id == mode.id }) {
                Section {
                    Button("Remove Mode", role: .destructive) { confirmRemove = true }
                } footer: {
                    Text("Automate it in Settings → Focus → Add Filter.")
                }
            } else {
                Section {} footer: {
                    Text("Automate it in Settings → Focus → Add Filter.")
                }
            }
        }
        .navigationTitle(mode.name.isEmpty ? String(localized: "New mode") : mode.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Done") { save() }.disabled(mode.name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .alert("Remove This Mode?", isPresented: $confirmRemove) {
            Button("Remove Mode", role: .destructive) {
                model.removeMode(mode.id)
                dismiss()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Its sites and apps stop being blocked.")
        }
        .familyActivityPicker(isPresented: $picking, selection: $apps)
        .onAppear {
            authorized = ScreenTimeAccess.approved
            domainsText = mode.domains.joined(separator: "\n")
            apps = model.modes.selection(for: mode.id)
        }
    }

    private func save() {
        mode.name = mode.name.trimmingCharacters(in: .whitespaces)
        let parsed = DomainText.parse(domainsText)
        let skipped = parsed.skipped + parsed.allowed.count // a mode only blocks
        mode.domains = parsed.domains.reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
        if skipped > 0 {
            model.message = String(AttributedString(localized: "Left out ^[\(skipped) invalid domain](inflect: true).").characters)
        }
        model.modes.setSelection(apps, for: mode.id)
        model.saveMode(mode)
        dismiss()
    }
}
