//
//  FiltersTab.swift
//  wDNS (iOS)
//
//  Site checks and entry points for lists, rules and app blocking.
//

import SwiftUI

struct FiltersScreen: View {
    @Environment(IOSModel.self) private var model
    @State private var query = ""
    @State private var checking = false
    @State private var checkResult: (site: String, verdict: SiteVerdict)?

    private var trimmedQuery: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var featuredLists: [CatalogList] {
        Catalog.featuredLists(
            includePaths: model.blocksPaths,
            selected: model.activeLists,
            includeDNS: !model.isEverywhereActive
        )
    }

    private var activeBlockedCount: Int {
        model.isLocalOnly
            ? model.settings.blocked.filter { !$0.contains("/") }.count
            : model.settings.blocked.count
    }

    private var activeAllowedCount: Int {
        model.isLocalOnly
            ? model.settings.allowed.filter { !$0.contains("/") }.count
            : model.settings.allowed.count
    }

    private var dormantPathRuleCount: Int {
        guard model.isLocalOnly else { return 0 }
        return model.settings.blocked.filter { $0.contains("/") }.count
            + model.settings.allowed.filter { $0.contains("/") }.count
    }

    private var conflictCount: Int {
        model.isLocalOnly ? 0 : (model.lastBuild?.conflicts?.count ?? 0)
    }

    var body: some View {
        Form {
            if !trimmedQuery.isEmpty {
                Section {
                    if DomainText.isSeveral(trimmedQuery) {
                        HStack {
                            Text("Multiple sites").font(.callout).foregroundStyle(.secondary)
                            Spacer()
                            Button("Block All") { addAndApply(block: true, input: trimmedQuery) }.buttonStyle(.borderless)
                            Button("Allow All") { addAndApply(block: false, input: trimmedQuery) }.buttonStyle(.borderless)
                        }
                    } else {
                        let key = model.blocksPaths ? DomainText.sanitizeURLKey(trimmedQuery) : DomainText.sanitize(trimmedQuery)
                        let strippedPath = !model.blocksPaths && key != nil && trimmedQuery.contains("/")
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(strippedPath ? (key ?? trimmedQuery) : trimmedQuery).font(.body.weight(.medium))
                                if checking {
                                    Text("Checking…").font(.caption).foregroundStyle(.secondary)
                                } else if let r = checkResult, r.site == trimmedQuery {
                                    Text(r.verdict.text).font(.caption).foregroundStyle(.secondary)
                                } else if strippedPath {
                                    Text("The free version blocks whole sites, not parts of them.").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            if checking {
                                ProgressView()
                            } else {
                                if checkResult?.site != trimmedQuery {
                                    Button("Check", action: checkSite).buttonStyle(.borderless)
                                }
                                if let key {
                                    let blockLabel = strippedPath ? String(localized: "Block Site") : String(localized: "Block")
                                    let allowLabel = strippedPath ? String(localized: "Allow Site") : String(localized: "Allow")
                                    if checkResult?.site == trimmedQuery, checkResult?.verdict.kind == .blocked {
                                        Button(allowLabel) { addAndApply(block: false, input: key) }.buttonStyle(.borderless)
                                    } else if checkResult?.site == trimmedQuery, checkResult?.verdict.kind == .allowed {
                                        Button(blockLabel) { addAndApply(block: true, input: key) }.buttonStyle(.borderless)
                                    } else {
                                        Button(blockLabel) { addAndApply(block: true, input: key) }.buttonStyle(.borderless)
                                        Button(allowLabel) { addAndApply(block: false, input: key) }.buttonStyle(.borderless)
                                    }
                                }
                            }
                        }
                    }
                } header: {
                    SectionHeaderText("Site")
                }
            }

            Section {
                if let capacity = model.prefilterCapacity, capacity.isNearLimit {
                    PrefilterBudgetRow(capacity: capacity)
                }
                RecommendedListsButton(lists: featuredLists, selected: model.activeLists) { change in
                    model.update(change)
                    if !model.isPaused, model.phase == .changesPending { Task { await model.apply() } }
                }
                .disabled(model.working != nil)
                ForEach(featuredLists) { list in
                    ListRowToggle(list: list, featured: true)
                }
                if model.isEverywhereActive {
                    EverywhereListsRow()
                }
                NavigationLink { AllListsScreen() } label: {
                    LabeledContent("All Lists") { Text("\(model.activeListCount) On").foregroundStyle(.secondary) }
                }
            } header: {
                SectionHeaderText("Lists")
            }

            Section {
                NavigationLink { RuleListScreen(kind: .blocked) } label: {
                    LabeledContent("Blocked Sites") { Text(activeBlockedCount.formatted()).monospacedDigit().foregroundStyle(.secondary) }
                }
                NavigationLink { RuleListScreen(kind: .allowed) } label: {
                    LabeledContent("Allowed Sites") {
                        HStack(spacing: 6) {
                            if conflictCount > 0 { Circle().fill(.orange).frame(width: 7, height: 7) }
                            Text(activeAllowedCount.formatted()).monospacedDigit().foregroundStyle(.secondary)
                        }
                    }
                }
                if dormantPathRuleCount > 0 {
                    NavigationLink { DormantPathRulesScreen() } label: {
                        LabeledContent("Needs the Paid Version") {
                            Text(String(AttributedString(localized: "^[\(dormantPathRuleCount) path rule](inflect: true)").characters)).foregroundStyle(.secondary)
                        }
                    }
                }
            } header: {
                SectionHeaderText("Your Rules")
            } footer: {
                Text(model.isLocalOnly
                     ? "Covers subdomains."
                     : "Covers subdomains. Can take until tomorrow.")
            }

            Section {
                NavigationLink("Blocked Apps") { BlockedAppsScreen() }
                if !model.isLocalOnly {
                    NavigationLink("Troubleshoot an App") { AppReportScreen() }
                }
            } header: {
                SectionHeaderText("Apps")
            } footer: {
                if model.isLocalOnly {
                    Text("Keeps apps from opening, with Screen Time.")
                }
            }
        }
        .readableIPadContentWidth()
        .navigationTitle("Filters")
        .searchable(
            text: $query,
            placement: .navigationBarDrawer(displayMode: .always),
            prompt: model.blocksPaths ? "Check or add a site or path" : "Check or add a site"
        )
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .onSubmit(of: .search) { checkSite() }
        .onChange(of: query) { _, _ in
            if checkResult?.site != trimmedQuery { checkResult = nil }
        }
        .toolbar { ApplyButton() }
        .refreshable { await model.refresh() }
    }

    private func checkSite() {
        let q = trimmedQuery
        guard !checking, !q.isEmpty, !DomainText.isSeveral(q) else { return }
        checking = true
        Task {
            defer { checking = false }
            let v = await model.verdict(for: q)
            guard q == trimmedQuery else { return }
            checkResult = (q, v)
            AccessibilityNotification.Announcement("\(q): \(v.text)").post()
        }
    }

    private func addAndApply(block: Bool, input: String) {
        guard block ? model.block(input) : model.allow(input) else { return }
        query = ""; checkResult = nil
        // Never silently turn wDNS on or end a pause when adding a rule.
        model.applyIfOn()
    }
}

private struct ListRowToggle: View {
    @Environment(IOSModel.self) private var model
    let list: CatalogList
    var featured = false

    var body: some View {
        CatalogListRow(
            list: list,
            selected: model.settings.selectedLists,
            isOn: Binding(get: { model.isSelected(list.id) }, set: { model.setSelected(list.id, $0) }),
            ruleCount: model.ruleCount(list.id),
            showIcon: featured,
            showPrefilterBits: !model.isLocalOnly,
            showRowBitCost: model.prefilterCapacity?.isNearLimit == true
        )
    }
}

private struct AllListsScreen: View {
    @Environment(IOSModel.self) private var model
    @State private var addingList = false
    @State private var listURL = ""

    var body: some View {
        let sections = Catalog.sections(
            includePaths: model.blocksPaths,
            advancedMode: model.settings.advancedMode,
            selected: model.activeLists,
            includeDNS: !model.isEverywhereActive
        )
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
            ForEach(sections) { section in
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
                                showPrefilterBits: !model.isLocalOnly,
                                showRowBitCost: model.prefilterCapacity?.isNearLimit == true
                            ) { model.selectTier($0, in: tierGroup) }
                        case .list(let list):
                            ListRowToggle(list: list)
                        }
                    }
                } header: {
                    SectionHeaderText(LocalizedStringKey(section.title))
                }
            }

            if model.settings.advancedMode || !model.settings.customLists.isEmpty {
                Section {
                    ForEach(model.settings.customLists) { list in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(list.url.host() ?? list.url.absoluteString).font(.body.weight(.medium))
                            Text(list.status(count: model.ruleCount(list.id), published: model.blocksPaths, sizeLimited: !model.isLocalOnly))
                                .font(.caption).foregroundStyle(.secondary)
                            if model.prefilterCapacity?.isNearLimit == true, let n = model.ruleCount(list.id), n > 0 {
                                Text("~\(PrefilterCapacity.compactBits(PrefilterCapacity.bits(forRules: n))) prefilter bits")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            Text(list.url.absoluteString)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                    .onDelete { offsets in
                        let ids = offsets.map { model.settings.customLists[$0].id }
                        model.removeLists(ids)
                    }
                    if model.settings.advancedMode {
                        Button("Add List…") { addingList = true }
                    }
                } header: {
                    SectionHeaderText("Added by You")
                } footer: {
                    Text(model.isLocalOnly
                         ? String(localized: "\(SharedCopy.supportedListFormats)")
                         : "\(SharedCopy.listsSent) \(SharedCopy.supportedListFormats)")
                }
            }
        }
        .readableIPadContentWidth()
        .navigationTitle("All Lists")
        .toolbar { ApplyButton() }
        .alert("Add Filter List", isPresented: $addingList) {
            TextField("https://example.com/hosts.txt", text: $listURL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
            Button("Cancel", role: .cancel) { listURL = "" }
            Button("Add") {
                if model.addList(listURL) { listURL = "" }
            }
        } message: {
            Text("Enter an https:// URL. \(SharedCopy.supportedListFormats)")
        }
    }
}

struct ApplyButton: ToolbarContent {
    @Environment(IOSModel.self) private var model
    var body: some ToolbarContent {
        if model.working != nil {
            ToolbarItem(placement: .confirmationAction) { ProgressView() }
        } else if model.state == .changesPending {
            ToolbarItem(placement: .confirmationAction) { Button("Apply Changes") { Task { await model.applyChanges() } } }
        }
    }
}
