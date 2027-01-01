//
//  ListUI.swift
//  wDNS
//
//  List selection, tier choices and catalog details.
//

import SwiftUI

struct RecommendedListsButton: View {
    let lists: [CatalogList]
    let selected: [String]
    let apply: ((inout Settings) -> Void) -> Void

    var body: some View {
        let next = Catalog.recommendedSelection(selected, from: lists)
        let replaced = lists.filter { selected.contains($0.id) && !next.contains($0.id) }
        if next != selected {
            Button {
                apply { $0.selectedLists = Catalog.recommendedSelection($0.selectedLists, from: lists) }
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Use Recommended Lists")
                    if !replaced.isEmpty {
                        Text("Replaces \(replaced.map(\.name).formatted()) with Multi Pro.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .buttonStyle(.borderless)
        }
    }
}

struct CatalogListRow: View {
    let list: CatalogList
    let selected: [String]
    let isOn: Binding<Bool>
    var ruleCount: Int? = nil
    var info: ListInfo? = nil
    var showIcon = true
    var isBusy = false
    var showPrefilterBits = false
    var showRowBitCost = false

    var body: some View {
        let isURLList = Catalog.urlLists.contains(where: { $0.id == list.id })
        HStack(alignment: .center, spacing: 10) {
            if showIcon {
                IconBadge(
                    systemName: list.isAllowlist ? "checkmark.shield.fill"
                        : (isURLList ? "link" : "shield.lefthalf.filled"),
                    tint: list.isAllowlist ? Tone.green.color : .accentColor,
                    isOn: isOn.wrappedValue
                )
            }
            FilterListDetails(
                list: list,
                selected: selected,
                ruleCount: ruleCount,
                info: info,
                showPrefilterBits: showPrefilterBits,
                showRowBitCost: showRowBitCost
            )
            if isBusy { ProgressView().controlSize(.small) }
            #if os(iOS)
            Toggle(list.displayName, isOn: isOn).labelsHidden().fixedSize()
            #else
            Toggle(list.displayName, isOn: isOn).labelsHidden().toggleStyle(.switch)
            #endif
        }
    }
}

struct FilterListDetails: View {
    let list: CatalogList
    var selected: [String] = []
    var ruleCount: Int? = nil
    var info: ListInfo? = nil
    var showPrefilterBits = false
    var showRowBitCost = false
    @State private var showingInfo = false

    private var activeOverlap: String? {
        selected.contains(list.id) ? Catalog.overlapNote(list.id, selected: selected) : nil
    }

    private var rowBitCost: Int? {
        guard showRowBitCost, selected.contains(list.id), !list.isAllowlist,
              let n = ruleCount, n > 0 else { return nil }
        return PrefilterCapacity.bits(forRules: n)
    }

    private var subtitle: String {
        if selected.contains(list.id), let warning = list.overrideWarning {
            return warning
        }
        if list.id == "url-paths" || list.id.hasPrefix("hagezi-") {
            return list.maintainer + " · " + list.shortDescription
        }
        return list.shortDescription
    }

    var body: some View {
        Button {
            showingInfo = true
        } label: {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(list.displayName).font(.body.weight(.medium))
                        Image(systemName: "info.circle")
                            .font(.footnote)
                            .foregroundStyle(.tertiary)
                            .accessibilityHidden(true)
                    }
                    Text(subtitle).font(.caption).foregroundStyle(.secondary)
                    if let rowBitCost {
                        Text("~\(PrefilterCapacity.compactBits(rowBitCost)) prefilter bits")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    if let activeOverlap {
                        Text(activeOverlap).font(.caption).foregroundStyle(.orange)
                    }
                }
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityHint("Show list details")
        .help(list.recommended ? Text("Recommended by wDNS") : Text("Show list details"))
        .sheet(isPresented: $showingInfo) {
            CatalogListInfoSheet(
                list: list,
                ruleCount: ruleCount,
                info: info,
                overlapNote: Catalog.guidance(list.id, selected: selected),
                showPrefilterBits: showPrefilterBits
            )
        }
    }
}

private struct CatalogListInfoSheet: View {
    let list: CatalogList
    var ruleCount: Int? = nil
    var info: ListInfo? = nil
    var overlapNote: String? = nil
    var showPrefilterBits = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(list.details).font(.callout)
                    if let overlapNote {
                        Text(overlapNote).font(.callout).foregroundStyle(.secondary)
                    }
                }
                Section {
                    LabeledContent("List", value: list.name)
                    LabeledContent("Maintainer", value: list.maintainer)
                    if let n = ruleCount ?? info.map({ Int($0.domains) }) {
                        LabeledContent("Rules", value: n.formatted()).monospacedDigit()
                        if showPrefilterBits && !list.isAllowlist && n > 0 {
                            LabeledContent("Prefilter Bits", value: "~\(PrefilterCapacity.bits(forRules: n).formatted())")
                                .monospacedDigit()
                        }
                    }
                    // The license comes with the list, so its full text has to be here:
                    // not every maintainer is on the Credits page.
                    NavigationLink {
                        LicenseText(title: list.maintainer, license: list.license)
                    } label: {
                        LabeledContent("License", value: list.license)
                    }
                    LabeledContent("Updates", value: list.cadenceLabel)
                    if let info {
                        LabeledContent("Updated", value: info.updated.formatted(.relative(presentation: .named)))
                    }
                }
                Section {
                    #if os(iOS)
                    Link(destination: list.homepage) {
                        Label("Website", systemImage: "safari")
                    }
                    Link(destination: list.url) {
                        Label("View List", systemImage: "doc.text")
                    }
                    #else
                    HStack(spacing: 10) {
                        Link(destination: list.homepage) {
                            Label("Website", systemImage: "safari").frame(maxWidth: .infinity)
                        }
                        .glassButtonStyleCompat()
                        Link(destination: list.url) {
                            Label("View List", systemImage: "doc.text").frame(maxWidth: .infinity)
                        }
                        .glassButtonStyleCompat()
                    }
                    #endif
                }
            }
            #if os(iOS)
            .navigationTitle(list.displayName)
            .navigationBarTitleDisplayMode(.inline)
            #else
            .formStyle(.grouped)
            #endif
            .toolbar {
                #if !os(iOS)
                ToolbarItem(placement: .navigation) {
                    HStack(spacing: 6) {
                        Text(list.displayName).font(.headline)
                        if list.recommended {
                            ModeBadge(label: String(localized: "Recommended"), tone: .gray)
                        }
                    }
                }
                #endif
                #if os(iOS)
                ToolbarItem(placement: .cancellationAction) {
                    SheetCloseButton { dismiss() }
                }
                #else
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
                #endif
            }
        }
        #if os(iOS)
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        #else
        .frame(minWidth: 380, idealWidth: 420, minHeight: 300, idealHeight: 370)
        #endif
    }
}

/// Shared single-select dropdown for mutually exclusive list tiers (Ads & Trackers, Gambling, oisd).
struct TierGroupPickerRow: View {
    let group: Catalog.TierGroup
    let lists: [CatalogList]
    let selected: [String]
    var ruleCount: (String) -> Int? = { _ in nil }
    var listInfo: (String) -> ListInfo? = { _ in nil }
    var showPrefilterBits = false
    var showRowBitCost = false
    let onSelect: (String?) -> Void
    @State private var showingInfo = false

    private var activeID: String? { Catalog.selectedTier(in: group, selected: selected) }
    private var activeList: CatalogList? { activeID.flatMap { id in lists.first { $0.id == id } } }
    private var infoList: CatalogList? { activeList ?? lists.first(where: \.recommended) ?? lists.first }
    private var activeOverlap: String? { activeID.flatMap { Catalog.overlapNote($0, selected: selected) } }

    private var rowBitCost: Int? {
        guard showRowBitCost, let activeList, !activeList.isAllowlist,
              let n = ruleCount(activeList.id), n > 0 else { return nil }
        return PrefilterCapacity.bits(forRules: n)
    }

    private var subtitle: String {
        activeList?.overrideWarning ?? (group.maintainer + " · " + group.shortDescription)
    }

    var body: some View {
        HStack(spacing: 10) {
            Button {
                showingInfo = true
            } label: {
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 5) {
                            Text(group.name).font(.body.weight(.medium))
                            Image(systemName: "info.circle")
                                .font(.footnote)
                                .foregroundStyle(.tertiary)
                                .accessibilityHidden(true)
                        }
                        Text(subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        if let rowBitCost {
                            Text("~\(PrefilterCapacity.compactBits(rowBitCost)) prefilter bits")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        if let activeOverlap {
                            Text(activeOverlap)
                                .font(.caption)
                                .foregroundStyle(.orange)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .multilineTextAlignment(.leading)
                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("Show list details")

            Picker(group.name, selection: Binding(get: { activeID }, set: { onSelect($0) })) {
                Text("Off").tag(String?.none)
                ForEach(lists) { list in
                    Text(list.localizedFlavor).tag(Optional(list.id))
                }
            }
            .labelsHidden()
            .pickerStyle(.menu)
            .fixedSize()
        }
        .sheet(isPresented: $showingInfo) {
            if let infoList {
                CatalogListInfoSheet(
                    list: infoList,
                    ruleCount: ruleCount(infoList.id),
                    info: listInfo(infoList.id),
                    overlapNote: Catalog.guidance(infoList.id, selected: selected),
                    showPrefilterBits: showPrefilterBits
                )
            }
        }
    }
}
