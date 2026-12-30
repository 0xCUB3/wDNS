//
//  RuleListScreen.swift
//  wDNS (iOS)
//
//  Editing site rules and reviewing conflicts and inactive path rules.
//

import SwiftUI

struct RuleListScreen: View {
    enum Kind { case blocked, allowed }

    @Environment(IOSModel.self) private var model
    let kind: Kind
    @State private var search = ""
    @State private var adding = false
    @State private var newRule = ""

    private var allItems: [String] {
        let raw = kind == .blocked ? model.settings.blocked : model.settings.allowed
        return raw.filter { model.blocksPaths || !$0.contains("/") }.sorted()
    }

    private var filtered: [String] {
        let q = search.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return q.isEmpty ? allItems : allItems.filter { $0.contains(q) }
    }

    private var title: String {
        kind == .blocked ? String(localized: "Blocked Sites") : String(localized: "Allowed Sites")
    }

    var body: some View {
        let conflicts: [String] = (kind == .allowed && !model.isLocalOnly) ? (model.lastBuild?.conflicts ?? []) : []
        Group {
            if allItems.isEmpty && conflicts.isEmpty {
                ContentUnavailableView(
                    kind == .blocked ? "No Blocked Sites" : "No Allowed Sites",
                    systemImage: kind == .blocked ? "nosign" : "checkmark.circle",
                    description: Text("Tap + to add a site.")
                )
            } else {
                Form {
                    if !filtered.isEmpty {
                        Section {
                            ForEach(filtered, id: \.self) { entry in
                                HStack {
                                    if entry.contains("/") {
                                        Image(systemName: "link").font(.caption).foregroundStyle(.secondary)
                                    }
                                    Text(entry)
                                    Spacer()
                                    if kind == .blocked && model.isWaiting(entry) {
                                        Text("From tomorrow").font(.caption).foregroundStyle(.orange)
                                    }
                                }
                            }
                            .onDelete { offsets in
                                let items = offsets.map { filtered[$0] }
                                if kind == .blocked { model.removeBlocked(items) } else { model.removeAllowed(items) }
                            }
                        }
                    }

                    if !conflicts.isEmpty {
                        Section {
                            ForEach(conflicts, id: \.self) { line in
                                ConflictRow(line: line)
                            }
                        } header: {
                            SectionHeaderText("Still Blocked")
                        } footer: {
                            Text("A list blocks the main site. Allow that instead.")
                        }
                    }
                }
                .readableIPadContentWidth()
            }
        }
        .navigationTitle(title)
        .modifier(ConditionalSearchable(active: allItems.count > 8, text: $search))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { adding = true } label: { Image(systemName: "plus") }
                    .accessibilityLabel(Text("Add Site"))
            }
            ApplyButton()
        }
        .alert(kind == .blocked ? "Block a Site" : "Allow a Site", isPresented: $adding) {
            TextField(model.blocksPaths ? "example.com or example.com/ads" : "example.com", text: $newRule)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
            Button("Cancel", role: .cancel) { newRule = "" }
            Button(kind == .blocked ? "Block" : "Allow") {
                let ok = kind == .blocked ? model.block(newRule) : model.allow(newRule)
                if ok {
                    newRule = ""
                    model.applyIfOn()
                }
            }
        } message: {
            if kind == .blocked { Text(model.isLocalOnly ? "Covers subdomains." : "Covers subdomains. Can take until tomorrow.") }
        }
    }
}

private struct ConditionalSearchable: ViewModifier {
    let active: Bool
    @Binding var text: String
    func body(content: Content) -> some View {
        if active { content.searchable(text: $text, prompt: "Filter sites") } else { content }
    }
}

private struct ConflictRow: View {
    @Environment(IOSModel.self) private var model
    let line: String

    private var parsed: (entry: String, parent: String)? {
        guard let range = line.range(of: " (blocked by "), line.hasSuffix(")") else { return nil }
        return (String(line[..<range.lowerBound]), String(line[range.upperBound..<line.index(before: line.endIndex)]))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(line)
            if let parsed {
                HStack(spacing: 12) {
                    Button("Allow \(parsed.parent)") { _ = model.allow(parsed.parent) }
                    Button("Remove Allow", role: .destructive) { model.removeAllowed([parsed.entry]) }
                }
                .font(.footnote).buttonStyle(.borderless)
            }
        }
    }
}

struct DormantPathRulesScreen: View {
    @Environment(IOSModel.self) private var model
    private var blockedPaths: [String] { model.settings.blocked.filter { $0.contains("/") }.sorted() }
    private var allowedPaths: [String] { model.settings.allowed.filter { $0.contains("/") }.sorted() }

    var body: some View {
        Form {
            if !blockedPaths.isEmpty {
                Section {
                    ForEach(blockedPaths, id: \.self) { Text($0) }.onDelete { model.removeBlocked($0.map { blockedPaths[$0] }) }
                } header: { SectionHeaderText("Blocked Paths") }
            }
            if !allowedPaths.isEmpty {
                Section {
                    ForEach(allowedPaths, id: \.self) { Text($0) }.onDelete { model.removeAllowed($0.map { allowedPaths[$0] }) }
                } header: { SectionHeaderText("Allowed Paths") }
            }
        }
        .readableIPadContentWidth().navigationTitle("Needs the Paid Version").navigationBarTitleDisplayMode(.inline)
    }
}
