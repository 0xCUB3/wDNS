//
//  ModesView.swift
//  wDNS
//
//  Modes: named sets of domains and apps to block for a while, on by hand,
//  on a schedule, or with a Focus.
//

import SwiftUI

/// The Modes section on Home.
struct ModesSection: View {
    @Environment(AppModel.self) private var model
    @State private var editing: Mode?

    var body: some View {
        Section {
            ForEach(model.settings.modes) { mode in
                ModeRow(mode: mode) { editing = mode }
            }
            Menu(model.settings.modes.isEmpty ? "Add Focus Mode" : "Add Mode") {
                ForEach(Mode.suggestions.filter { s in !model.settings.modes.contains { $0.name == s.name } }) { suggestion in
                    Button {
                        editing = suggestion
                    } label: {
                        Label(suggestion.name, systemImage: suggestion.symbol)
                    }
                }
                Divider()
                Button("Custom Mode") { editing = Mode(name: "") }
            }
            .fixedSize()
            .sheet(item: $editing) { mode in
                ModeEditor(mode: mode).environment(model)
            }
        } header: {
            SectionHeaderText("Focus Modes")
        } footer: {
            if model.settings.modes.isEmpty {
                Note("Block distractions on a timer or with a Focus.")
            }
        }
    }
}

struct ModeRow: View {
    @Environment(AppModel.self) private var model
    let mode: Mode
    var edit: (() -> Void)? = nil

    var body: some View {
        let on = mode.isOn()
        HStack(spacing: 10) {
            Button {
                edit?()
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: mode.symbol)
                        .foregroundStyle(on ? Color.accentColor : .secondary)
                        .frame(width: 20)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(mode.name).foregroundStyle(.primary)
                        Text(detail(on: on)).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(edit == nil)
            if on {
                Button("Turn Off") { model.turnMode(mode.id, on: false) }
            } else {
                Menu("Turn On") {
                    Button("For 30 Minutes") { model.turnMode(mode.id, on: true, for: 1800) }
                    Button("For 1 Hour") { model.turnMode(mode.id, on: true, for: 3600) }
                    Button("For 2 Hours") { model.turnMode(mode.id, on: true, for: 7200) }
                    Button("Until I Turn It Off") { model.turnMode(mode.id, on: true) }
                }
                .fixedSize()
            }
        }
    }

    private func detail(on: Bool) -> String {
        var parts: [String] = []
        let blocks = mode.domains.count + mode.apps.count
        parts.append(blocks == 1 ? String(localized: "1 domain or app") : String(localized: "\(blocks) domains and apps"))
        if on, mode.focus {
            parts.append(String(localized: "on with your Focus"))
        } else if on, let end = mode.endsAt() {
            parts.append(String(localized: "on until \(end.formatted(date: .omitted, time: .shortened))"))
        } else if let schedule = mode.schedule {
            parts.append(schedule.summary)
        }
        return parts.joined(separator: " · ")
    }
}

/// Name, what to block, and when. Saves on Done.
private struct ModeEditor: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State var mode: Mode
    @State private var domainsText = ""
    @State private var confirmingRemove = false

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("Name", text: $mode.name, prompt: Text("Work"))
                }
                Section {
                    TextEditor(text: $domainsText)
                        .font(.body.monospaced())
                        .frame(minHeight: 110)
                } header: {
                    Text("Sites")
                } footer: {
                    Note(model.isURLFilterOnly
                         ? "One per line. Covers subdomains. Can take until tomorrow."
                         : "One per line. Each covers its subdomains too.")
                }
                Section {
                    Toggle("On a schedule", isOn: Binding(
                        get: { mode.schedule != nil },
                        set: { mode.schedule = $0 ? Schedule() : nil }
                    ))
                    if let schedule = mode.schedule {
                        ScheduleEditor(schedule: Binding(get: { schedule }, set: { mode.schedule = $0 }))
                    }
                } header: {
                    Text("When")
                } footer: {
                    Note("Or turn it on by hand, with a Focus, or from Shortcuts.")
                }
                if !model.isURLFilterOnly {
                    Section {
                        ForEach(mode.apps, id: \.self) { app in
                            HStack {
                                AppIcon(identifier: app)
                                Text(AppModel.appName(app))
                                Spacer()
                                RemoveButton(label: "Remove app") { mode.apps.removeAll { $0 == app } }
                            }
                        }
                        AddAppMenu(
                            existing: mode.apps,
                            onAdd: addApp,
                            onChoose: { url in
                                if let id = SigningIdentifier.of(url: url) { addApp(id) }
                            }
                        )
                    } header: {
                        Text("Apps")
                    } footer: {
                        Note("These apps can't reach the internet while the mode is on.")
                    }
                }
                if model.settings.modes.contains(where: { $0.id == mode.id }) {
                    Section {
                        Button("Remove Mode", role: .destructive) {
                            confirmingRemove = true
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .confirmationDialog("Remove \(mode.name)?", isPresented: $confirmingRemove) {
                Button("Remove Mode", role: .destructive) {
                    model.removeMode(mode.id)
                    dismiss()
                }
                Button("Cancel", role: .cancel) {}
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Done") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(mode.name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            .padding()
        }
        .frame(width: 480, height: 720)
        .onAppear { domainsText = mode.domains.joined(separator: "\n") }
    }

    private func addApp(_ id: String) {
        if !mode.apps.contains(id) { mode.apps.append(id) }
    }

    private func save() {
        mode.name = mode.name.trimmingCharacters(in: .whitespaces)
        let parsed = DomainText.parse(domainsText)
        let skipped = parsed.skipped + parsed.allowed.count // a mode only blocks
        mode.domains = parsed.domains.reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
        if skipped > 0 {
            model.message = skipped == 1
                ? String(localized: "Left out 1 entry that isn't a domain.")
                : String(localized: "Left out \(skipped) entries that aren't domains.")
        }
        model.saveMode(mode)
        dismiss()
    }
}

/// Days of the week and a start and end time.
private struct ScheduleEditor: View {
    @Binding var schedule: Schedule

    var body: some View {
        let symbols = Calendar.current.shortWeekdaySymbols
        let names = Calendar.current.weekdaySymbols
        let first = Calendar.current.firstWeekday - 1
        HStack(spacing: 4) {
            ForEach(0..<7, id: \.self) { i in
                let day = (first + i) % 7
                let on = schedule.days & (1 << day) != 0
                Button(symbols[day]) { schedule.days ^= 1 << day }
                    .buttonStyle(.borderedProminent)
                    .tint(on ? .accentColor : .secondary.opacity(0.3))
                    .accessibilityLabel(Text(names[day]))
                    .accessibilityValue(Text(on ? "On" : "Off"))
                    .help(Text(names[day]))
            }
        }
        DatePicker("From", selection: time(\.start), displayedComponents: .hourAndMinute)
        DatePicker("Until", selection: time(\.end), displayedComponents: .hourAndMinute)
        if schedule.end <= schedule.start {
            Note("Runs past midnight into the next day.")
        }
    }

    private func time(_ keyPath: WritableKeyPath<Schedule, UInt16>) -> Binding<Date> {
        Binding(
            get: { Calendar.current.date(bySettingHour: Int(schedule[keyPath: keyPath]) / 60, minute: Int(schedule[keyPath: keyPath]) % 60, second: 0, of: .now) ?? .now },
            set: {
                let c = Calendar.current.dateComponents([.hour, .minute], from: $0)
                schedule[keyPath: keyPath] = UInt16((c.hour ?? 0) * 60 + (c.minute ?? 0))
            }
        )
    }
}
