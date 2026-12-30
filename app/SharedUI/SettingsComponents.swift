//
//  SettingsComponents.swift
//  wDNS
//
//  Blocking options, setup, sync and advanced settings.
//

import SwiftUI
import UniformTypeIdentifiers

/// In Settings while wDNS is off.
struct SetupAgainSection: View {
    var body: some View {
        Section {
            Button("Run Setup Again") { Setup.shared.open() }
        } footer: {
            Text("Your lists and rules stay the same.")
        }
    }
}

/// The free version and the paid version in Settings as plain native rows.
/// The only place outside setup that brings up the price.
struct LevelRows: View {
    /// Nil when neither is running, after a plan ended.
    let enhanced: Bool?
    var pick: (_ enhanced: Bool) -> Void
    @State private var price: String?

    var body: some View {
        row(
            "Block Ad Sites",
            detail: "Free. Blocks known ad and tracker sites on your device.",
            price: nil,
            on: enhanced == false
        ) { pick(false) }
        row(
            "Block More Ads",
            detail: "Also blocks ads inside websites and works with Private Relay and most VPNs.",
            price: price,
            on: enhanced == true
        ) { pick(true) }
            .task(id: Plan.shared.needsPurchase) { price = Plan.shared.needsPurchase ? await PlanTerms.upFront() : nil }
    }

    private func row(_ title: LocalizedStringKey, detail: LocalizedStringKey, price: String?, on: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.headline)
                    Text(detail).font(.footnote).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if let price { Text(price).font(.footnote).foregroundStyle(.secondary) }
                }
                Spacer(minLength: 0)
                Image(systemName: on ? "checkmark.circle.fill" : "circle").font(.title3)
                    .foregroundStyle(on ? AnyShapeStyle(Color.accentColor) : AnyShapeStyle(.tertiary))
                    .accessibilityHidden(true)
            }
            .padding(.vertical, 4).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(on ? .isSelected : [])
    }
}

struct CloudSyncSection: View {
    var body: some View {
        Section {
            Toggle("Sync with iCloud", isOn: Bindable(CloudSync.shared).isOn)
            if let error = CloudSync.shared.lastError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        } footer: {
            Text("Lists, rules, and Focus Modes. Turn it on for each device.")
        }
    }
}

struct EverywhereSection: View {
    var stage: Settings.EverywhereStage = .hidden
    var isOn: Bool = false
    var onToggle: ((Bool) -> Void)? = nil

    var body: some View {
        Section {
            if stage == .hidden {
                Link("wDNS Everywhere (Alpha)", destination: EverywhereLinks.overview)
            } else {
                NavigationLink {
                    EverywhereSettingsView(isOn: Binding(get: { isOn }, set: { onToggle?($0) }))
                } label: {
                    LabeledContent("wDNS Everywhere (Alpha)", value: stage == .active ? String(localized: "On") : "")
                }
            }
        } footer: {
            Text("For TVs, consoles, and routers.")
        }
    }
}

struct EverywhereSettingsView: View {
    @Binding var isOn: Bool

    var body: some View {
        Form {
            Section {
                Toggle("Use with wDNS Everywhere", isOn: $isOn)
            } footer: {
                Text("Skips whole-site lists in this app so sites aren’t blocked twice. Your other devices keep their lists.")
            }

            Section {
                Link("Open wDNS Everywhere", destination: EverywhereLinks.portal)
            }
        }
        #if os(macOS)
        .formStyle(.grouped)
        #endif
        .readableIPadContentWidth()
        .navigationTitle(Text(verbatim: "wDNS Everywhere"))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

struct EverywhereListsRow: View {
    var body: some View {
        Link(destination: EverywhereLinks.portal) {
            HStack(spacing: 10) {
                IconBadge(systemName: "globe", tint: .accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Whole-Site Lists").font(.body.weight(.medium)).foregroundStyle(.primary)
                    Text("Managed in wDNS Everywhere.").font(.caption).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                Image(systemName: "arrow.up.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.tertiary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct SettingsImporterModifier: ViewModifier {
    @Binding var isPresented: Bool
    let message: LocalizedStringKey
    let onError: (String) -> Void
    let onImport: (Data) -> Void
    @State private var importData: Data?

    func body(content: Content) -> some View {
        content
            .fileImporter(isPresented: $isPresented, allowedContentTypes: [.json]) { result in
                do {
                    let url = try result.get()
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    importData = try Data(contentsOf: url)
                } catch {
                    onError(String(localized: "wDNS couldn't read that file."))
                }
            }
            .alert("Import These Settings?", isPresented: Binding(get: { importData != nil }, set: { if !$0 { importData = nil } })) {
                Button("Import and Apply", role: .destructive) { if let importData { onImport(importData) }; importData = nil }
                Button("Cancel", role: .cancel) { importData = nil }
            } message: {
                Text(message)
            }
    }
}

extension View {
    func settingsImporter(
        isPresented: Binding<Bool>,
        message: LocalizedStringKey,
        onError: @escaping (String) -> Void,
        onImport: @escaping (Data) -> Void
    ) -> some View {
        modifier(SettingsImporterModifier(isPresented: isPresented, message: message, onError: onError, onImport: onImport))
    }
}

/// Shared native Form sheet for unlocking Advanced Mode (custom filter list URLs).
/// Distinct from Local DNS mode; includes a quick 1-question check in URL Filter mode so users see the limits first.
struct AdvancedModeSheet: View {
    var isURLFilter: Bool = true
    let onEnable: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var selectedAnswer: Int? = nil

    private let correctAnswer = 1
    private let answers: [LocalizedStringKey] = [
        "Immediately",
        "After the next nightly update",
        "Only after restarting the device",
    ]

    private var passed: Bool { !isURLFilter || selectedAnswer == correctAnswer }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Label {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(isURLFilter ? "Domain & Path Rules Only" : "Domain Rules Only")
                            Text(isURLFilter
                                 ? "Skips cosmetic, regex, ?query, and $third-party rules."
                                 : "Skips cosmetic and path rules.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    } icon: {
                        Image(systemName: "text.line.first.and.arrowtriangle.forward")
                    }
                    if isURLFilter {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("New Lists Start Tomorrow")
                                Text("They load in the nightly update. 20 MB at most.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "clock.arrow.circlepath")
                        }
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("There’s a Size Limit")
                                Text("Tap Rules on Home to see yours.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "gauge.with.dots.needle.67percent")
                        }
                    } else {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Direct Download")
                                Text("New lists work right away.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "arrow.down.circle")
                        }
                    }
                } header: {
                    Text("Good to Know")
                }

                if isURLFilter {
                    Section {
                        ForEach(answers.indices, id: \.self) { index in
                            Button {
                                selectedAnswer = index
                            } label: {
                                HStack {
                                    Text(answers[index]).foregroundStyle(.primary)
                                    Spacer()
                                    if selectedAnswer == index {
                                        Image(systemName: index == correctAnswer ? "checkmark" : "xmark")
                                            .fontWeight(.semibold)
                                            .foregroundStyle(index == correctAnswer ? Color.accentColor : Color.orange)
                                    }
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    } header: {
                        Text("When Does a New List Start Working?")
                    } footer: {
                        if let selectedAnswer, selectedAnswer != correctAnswer {
                            Text("Not quite. New lists start working after the next nightly update.")
                                .foregroundStyle(.orange)
                        } else if selectedAnswer == nil {
                            Text("Pick the right answer to enable.")
                        }
                    }
                }
            }
            #if !os(iOS)
            .formStyle(.grouped)
            #endif
            .navigationTitle("Custom & Specialist Lists")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    #if os(iOS)
                    if #available(iOS 26.0, *) {
                        Button(role: .close) { dismiss() }
                    } else {
                        Button("Cancel") { dismiss() }
                    }
                    #else
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    #endif
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Enable") {
                        onEnable()
                        dismiss()
                    }
                    .disabled(!passed)
                }
            }
        }
        #if os(iOS)
        .presentationDetents([.large])
        .presentationDragIndicator(.visible)
        #else
        .frame(width: 440, height: 470)
        #endif
    }
}
