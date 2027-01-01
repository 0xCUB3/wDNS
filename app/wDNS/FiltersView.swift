//
//  FiltersView.swift
//  wDNS
//
//  Merged Lists + Rules tab for macOS: featured lists (with "More Lists…" sheet),
//  one merged rules list, apps, modes, and a collapsible Names on Your Network.
//

import SwiftUI
import UniformTypeIdentifiers

struct FiltersView: View {
    @Environment(AppModel.self) private var model
    @State private var showMoreLists = false
    @State private var text = ""
    @State private var checkResult: String?
    @State private var checking = false
    @State private var ruleNotice: String?
    @State private var importing = false
    @State private var importList = DomainList.blocked
    @State private var exporting = false
    @State private var exportDocument = TextExportDocument(text: "")
    @State private var exportName = ""

    private var featuredLists: [CatalogList] {
        Catalog.featuredLists(
            includePaths: model.usesURLFilter,
            selected: model.activeLists,
            includeDNS: !model.isEverywhereActive
        )
    }

    var body: some View {
        Form {
            Section {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(summary).font(.body.weight(.medium))
                        Text(updated).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if model.working != nil { ProgressView().controlSize(.small) }
                    Button("Update Now") { Task { await model.updateLists() } }.disabled(!model.canUpdateLists)
                }
            }

            Section {
                if let capacity = model.prefilterCapacity, capacity.isNearLimit {
                    PrefilterBudgetRow(capacity: capacity)
                }
                RecommendedListsButton(lists: featuredLists, selected: model.activeLists) { model.updateAndApply($0) }
                ForEach(featuredLists) { MacListRow(list: $0) }
                if model.isEverywhereActive {
                    EverywhereListsRow()
                }
                Button("All Lists") { showMoreLists = true }
            } header: {
                SectionHeaderText("Lists")
            }

            Section {
                HStack {
                    TextField("Site", text: $text, prompt: Text(verbatim: model.isURLFilterOnly ? "example.com or example.com/ads" : "example.com"), axis: .vertical)
                        .lineLimit(1...4).onSubmit { check() }
                        .onChange(of: text) { _, _ in checkResult = nil }
                    Button("Check") { check() }.disabled(text.isEmpty || checking)
                    Button("Block") { add(to: .blocked) }.disabled(text.isEmpty)
                    Button("Allow") { add(to: .allowed) }.disabled(text.isEmpty)
                }
                if checking { ProgressView().controlSize(.small) }
                else if let checkResult { Text(checkResult).font(.callout).foregroundStyle(.secondary).textSelection(.enabled) }
                if let ruleNotice { Text(ruleNotice).font(.callout).foregroundStyle(.secondary).textSelection(.enabled) }
                MergedRulesList()
            } header: {
                HStack {
                    SectionHeaderText("Your Rules")
                    Spacer()
                    Menu("Import / Export") {
                        Button("Import Blocked…") { importList = .blocked; importing = true }
                        Button("Import Allowed…") { importList = .allowed; importing = true }
                        Divider()
                        ForEach(DomainList.allCases) { list in
                            Menu("Export \(list.title)") {
                                Button("As Hosts File") { export(list, hosts: true) }
                                Button("As Plain List") { export(list, hosts: false) }
                            }
                        }
                    }
                    .fixedSize()
                }
            } footer: {
                Note(model.isURLFilterOnly
                     ? "Covers subdomains. Can take until tomorrow."
                     : "Covers subdomains.")
            }

            Section {
                if model.isURLFilterOnly {
                    HStack {
                        Text("Off while Work with VPNs is on.")
                            .font(.callout).foregroundStyle(.secondary)
                        Spacer()
                        Button("Open Settings") { model.screen = .settings }
                    }
                } else {
                    ForEach(model.settings.apps) { MacAppRow(rule: $0) }
                    AddAppMenu(existing: model.settings.apps.map(\.app), onAdd: model.addApp(identifier:), onChoose: model.addApp(at:))
                }
            } header: {
                SectionHeaderText("Apps")
            } footer: {
                if !model.isURLFilterOnly {
                    Note("Exclude skips blocking. Block Internet cuts the app off.")
                }
            }

            if !model.isURLFilterOnly {
                NetworkNamesSection()
            }
        }
        .sheet(isPresented: $showMoreLists) { MoreListsSheet().environment(model) }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.plainText, .text, .data]) { result in
            guard case .success(let url) = result else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let contents = try? String(contentsOf: url, encoding: .utf8) else {
                model.message = String(localized: "That file isn't text."); return
            }
            let r = model.add(domainsIn: contents, to: importList.keyPath)
            ruleNotice = Self.confirmation(added: r.added, skipped: r.skipped, list: importList)
        }
        .fileExporter(isPresented: $exporting, document: exportDocument, contentType: .plainText, defaultFilename: exportName) { result in
            if case .failure(let error) = result { model.message = error.localizedDescription }
        }
    }

    private var summary: String {
        let on = model.settings.listCount(in: model.activeLists, count: model.ruleCount)
        let label = on == 1 ? String(localized: "1 list") : String(localized: "\(on) lists")
        if model.isURLFilterOnly {
            return model.urlFilterCount > 0 ? String(localized: "\(label) · \(model.urlFilterCount.formatted()) rules") : label
        }
        guard let domains = model.status?.blockedDomains, domains > 0 else { return label }
        return String(localized: "\(label) · \(domains.formatted()) domains")
    }

    private var updated: String {
        if let working = model.working { return working }
        if model.isURLFilterOnly {
            guard let date = model.urlFilterUpdated else { return String(localized: "Updates automatically") }
            return String(localized: "Updated \(date.formatted(.relative(presentation: .named)))")
        }
        guard let oldest = model.settings.dnsListIDs().compactMap({ model.listInfo[$0]?.updated }).min() else {
            return String(localized: "Updates automatically")
        }
        return String(localized: "Updated \(oldest.formatted(.relative(presentation: .named)))")
    }

    private func add(to list: DomainList) {
        if DomainText.isSeveral(text) {
            let r = model.add(domainsIn: text, to: list.keyPath)
            ruleNotice = Self.confirmation(added: r.added, skipped: r.skipped, list: list)
            if r.skipped == 0 { text = "" }
        } else if model.add(domain: text, to: list.keyPath) {
            ruleNotice = nil; text = ""
        }
    }

    private func check() {
        let input = text
        guard !checking, !input.isEmpty else { return }
        checking = true
        Task {
            let result = await model.check(domain: input.trimmingCharacters(in: .whitespacesAndNewlines))
            if text == input { checkResult = result }
            checking = false
        }
    }

    private func export(_ list: DomainList, hosts: Bool) {
        let domains = model.settings[keyPath: list.keyPath].sorted()
        exportDocument = TextExportDocument(text: hosts ? DomainText.exportHosts(domains) : DomainText.exportPlain(domains))
        exportName = list.exportName; exporting = true
    }

    static func confirmation(added: Int, skipped: Int, list: DomainList) -> String {
        let kind = list == .blocked ? String(localized: "blocked") : String(localized: "allowed")
        let base = added == 0 ? String(localized: "No new \(kind) domains.")
            : String(AttributedString(localized: "Added ^[\(added) \(kind) domain](inflect: true).").characters)
        guard skipped > 0 else { return base }
        return String(base.dropLast()) + "; " + String(AttributedString(localized: "^[\(skipped) line](inflect: true) skipped.").characters)
    }
}

private struct MergedRulesList: View {
    @Environment(AppModel.self) private var model
    private enum Kind { case blocked, allowed, temporary(Date) }
    private struct Entry: Identifiable { let id: String; let domain: String; let kind: Kind }

    private var entries: [Entry] {
        (model.temporaryAllows.map { Entry(id: "t:\($0.domain)", domain: $0.domain, kind: .temporary($0.until)) }
            + model.settings.blocked.map { Entry(id: "b:\($0)", domain: $0, kind: .blocked) }
            + model.settings.allowed.map { Entry(id: "a:\($0)", domain: $0, kind: .allowed) })
            .sorted { $0.domain.localizedCaseInsensitiveCompare($1.domain) == .orderedAscending }
    }

    var body: some View {
        let items = entries
        let waiting = model.isURLFilterOnly ? Set((Prefilter.load()?.waiting ?? []).map(ListLookup.key)) : []
        if items.isEmpty {
            Text("No custom rules yet.").foregroundStyle(.secondary)
        } else {
            ForEach(items) { item in
                HStack {
                    Text(item.domain).textSelection(.enabled)
                    Spacer()
                    switch item.kind {
                    case .blocked:
                        if !waiting.isEmpty && waiting.contains(ListLookup.key(item.domain)) {
                            Text("From tomorrow").font(.caption).foregroundStyle(.secondary)
                        } else {
                            Text("Blocked").font(.caption).foregroundStyle(.orange)
                        }
                        RemoveButton(label: "Remove rule") { model.remove(domain: item.domain, from: \.blocked) }
                    case .allowed:
                        Text("Allowed").font(.caption).foregroundStyle(.secondary)
                        RemoveButton(label: "Remove rule") { model.remove(domain: item.domain, from: \.allowed) }
                    case .temporary(let until):
                        Text("Until \(until.formatted(date: .omitted, time: .shortened))").font(.caption).foregroundStyle(.secondary)
                        Button("Always Allow") { model.endTemporaryAllow(item.domain); model.allow(item.domain) }.buttonStyle(.borderless).font(.caption)
                        RemoveButton(label: "Stop allowing") { model.endTemporaryAllow(item.domain) }
                    }
                }
            }
        }
    }
}

private struct MoreListsSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var newURL = ""

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("All Lists").font(.title3.weight(.semibold))
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 20).padding(.vertical, 14)

            Form {
                if let capacity = model.prefilterCapacity, capacity.isNearLimit {
                    Section {
                        PrefilterBudgetRow(capacity: capacity)
                    }
                }
                if model.isEverywhereActive {
                    Section {
                        EverywhereListsRow()
                    }
                }
                ForEach(Catalog.sections(includePaths: model.usesURLFilter, advancedMode: model.settings.advancedMode, selected: model.activeLists, includeDNS: !model.isEverywhereActive)) { section in
                    Section {
                        ForEach(section.items) { item in
                            switch item {
                            case .tier(let tierGroup):
                                let tierLists = tierGroup.memberIDs.compactMap { id in Catalog.iosLists.first { $0.id == id } }
                                TierGroupPickerRow(
                                    group: tierGroup,
                                    lists: tierLists,
                                    selected: model.settings.selectedLists,
                                    ruleCount: model.ruleCount,
                                    listInfo: { model.listInfo[$0] },
                                    showPrefilterBits: model.isURLFilterOnly,
                                    showRowBitCost: model.prefilterCapacity?.isNearLimit == true
                                ) { model.selectTier($0, in: tierGroup) }
                            case .list(let list):
                                MacListRow(list: list)
                            }
                        }
                    } header: { SectionHeaderText(LocalizedStringKey(section.title)) }
                }
                if model.settings.advancedMode || !model.settings.customLists.isEmpty {
                    Section {
                        ForEach(model.settings.customLists) { list in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(list.url.host() ?? list.url.absoluteString).font(.body.weight(.medium))
                                    Text(list.status(count: model.ruleCount(list.id), published: model.isURLFilterOnly, sizeLimited: model.isURLFilterOnly))
                                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                    if model.prefilterCapacity?.isNearLimit == true, let n = model.ruleCount(list.id), n > 0 {
                                        Text("~\(PrefilterCapacity.compactBits(PrefilterCapacity.bits(forRules: n))) prefilter bits")
                                            .font(.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                    Text(list.url.absoluteString).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                                }
                                Spacer()
                                if model.downloading == list.id { ProgressView().controlSize(.small) }
                                RemoveButton(label: "Remove list") { model.removeList(list.id) }
                            }
                        }
                        if model.settings.advancedMode {
                            HStack {
                                TextField("Add a list", text: $newURL, prompt: Text(verbatim: "https://example.com/hosts.txt")).onSubmit(addList)
                                Button("Add", action: addList).disabled(newURL.isEmpty)
                            }
                        }
                    } header: {
                        SectionHeaderText("Added by You")
                    } footer: {
                        Note(model.filterMethod.sendsAdditions
                             ? "\(SharedCopy.listsSent) \(SharedCopy.supportedListFormats)"
                             : "\(SharedCopy.supportedListFormats)")
                    }
                }
            }
            .formStyle(.grouped)
        }
        .frame(width: 500, height: 560)
    }

    private func addList() { model.addList(url: newURL); newURL = "" }
}

private struct MacListRow: View {
    @Environment(AppModel.self) private var model
    let list: CatalogList

    var body: some View {
        CatalogListRow(
            list: list,
            selected: model.settings.selectedLists,
            isOn: Binding(get: { model.isSelected(list.id) }, set: { model.setSelected(list.id, $0) }),
            ruleCount: model.ruleCount(list.id),
            info: model.listInfo[list.id],
            isBusy: model.downloading == list.id,
            showPrefilterBits: model.isURLFilterOnly,
            showRowBitCost: model.prefilterCapacity?.isNearLimit == true
        )
    }
}

private struct MacAppRow: View {
    @Environment(AppModel.self) private var model
    let rule: AppRule
    @State private var text = ""
    @State private var expanded = false

    var body: some View {
        HStack(spacing: 10) {
            AppIcon(identifier: rule.app, size: 24)
            Text(rule.name).font(.body.weight(.medium))
            Spacer()
            Picker("Mode for \(rule.name)", selection: Binding(get: { rule.mode }, set: { model.setMode($0, for: rule.app) })) {
                Text("Default").tag(AppMode.standard)
                Text("Exclude").tag(AppMode.alwaysAllow)
                Text("Block Internet").tag(AppMode.blockInternet)
            }
            .labelsHidden().fixedSize()
        }
        DisclosureGroup(isExpanded: $expanded) {
            ForEach(rule.allow, id: \.self) { domainRow($0, kind: "Allowed") }
            ForEach(rule.block, id: \.self) { domainRow($0, kind: "Blocked") }
            HStack {
                TextField("Domain for \(rule.name)", text: $text, prompt: Text(verbatim: "example.com"))
                Button("Block") { model.addAppDomain(text, app: rule.app, block: true); text = "" }.disabled(text.isEmpty)
                Button("Allow") { model.addAppDomain(text, app: rule.app, block: false); text = "" }.disabled(text.isEmpty)
            }
            HStack {
                Spacer()
                Button("Remove \(rule.name)", role: .destructive) { model.removeApp(rule.app) }.buttonStyle(.borderless)
            }
        } label: {
            let n = rule.allow.count + rule.block.count
            Text(n == 0 ? String(localized: "Domains for \(rule.name)") : String(localized: "Domains for \(rule.name): \(n)")).font(.callout)
        }
    }

    private func domainRow(_ domain: String, kind: LocalizedStringKey) -> some View {
        HStack {
            Text(domain).textSelection(.enabled)
            Text(kind).font(.caption).foregroundStyle(.secondary)
            Spacer()
            RemoveButton(label: "Remove rule") { model.removeAppDomain(domain, app: rule.app) }
        }
    }
}

private struct NetworkNamesSection: View {
    @Environment(AppModel.self) private var model
    @State private var name = ""
    @State private var address = ""
    @State private var expanded = false

    var body: some View {
        Section {
            DisclosureGroup(
                model.settings.rewrites.isEmpty
                    ? String(localized: "Names on Your Network")
                    : String(localized: "Names on Your Network (\(model.settings.rewrites.count))"),
                isExpanded: $expanded
            ) {
                ForEach(model.settings.rewrites) { rewrite in
                    HStack {
                        Text(rewrite.name).textSelection(.enabled)
                        Image(systemName: "arrow.right").foregroundStyle(.secondary)
                        Text(rewrite.address).monospacedDigit().textSelection(.enabled)
                        Spacer()
                        RemoveButton(label: "Remove name") { model.removeRewrite(rewrite) }
                    }
                }
                HStack {
                    TextField("Name", text: $name, prompt: Text(verbatim: "nas.home"))
                    TextField("Address", text: $address, prompt: Text(verbatim: "192.168.1.5"))
                    Button("Add") {
                        if model.addRewrite(name: name, address: address) { name = ""; address = "" }
                    }
                    .disabled(name.isEmpty || address.isEmpty)
                }
            }
        }
    }
}

enum DomainList: CaseIterable, Identifiable {
    case blocked, allowed
    var id: Self { self }
    var keyPath: WritableKeyPath<Settings, [String]> { self == .blocked ? \.blocked : \.allowed }
    var title: String { self == .blocked ? String(localized: "Blocked Domains") : String(localized: "Allowed Domains") }
    var exportName: String { title }
}

private struct TextExportDocument: FileDocument {
    static let readableContentTypes: [UTType] = [.plainText]
    var text: String
    init(text: String) { self.text = text }
    init(configuration: ReadConfiguration) throws { text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self) }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: Data(text.utf8)) }
}

struct AddAppMenu: View {
    @Environment(AppModel.self) private var model
    let existing: [String]
    let onAdd: (String) -> Void
    let onChoose: (URL) -> Void
    @State private var choosing = false
    @State private var recent: [(id: String, name: String)] = []

    var body: some View {
        let running = NSWorkspace.shared.runningApplications
            .filter { $0.activationPolicy == .regular }
            .compactMap { app -> (id: String, name: String)? in
                guard let id = app.bundleIdentifier, id != Bundle.main.bundleIdentifier, !existing.contains(id) else { return nil }
                return (id, app.localizedName ?? AppModel.appName(id))
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        let runningIDs = Set(running.map(\.id))
        let recentApps = recent.filter { !runningIDs.contains($0.id) && !existing.contains($0.id) }
        Menu("Add App") {
            if !running.isEmpty { Section("Running Apps") { ForEach(running, id: \.id) { app in Button(app.name) { onAdd(app.id) } } } }
            if !recentApps.isEmpty { Section("Recently Active") { ForEach(recentApps, id: \.id) { app in Button(app.name) { onAdd(app.id) } } } }
            Divider()
            Button("Choose App…") { choosing = true }
        }
        .fixedSize()
        .task(id: existing) { recent = await model.recentApps() }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.applicationBundle]) { result in
            guard case .success(let url) = result else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            onChoose(url)
        }
    }
}
