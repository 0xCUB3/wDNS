//
//  DiagnosticsView.swift
//  wDNS
//
//  Filter capacity, diagnostic reports and provider logs.
//

import SwiftUI

/// Shared filter capacity popover/sheet showing Bloom prefilter
/// usage against Apple's 7.5 MB (60M bit) NEURLFilter cap, or local DNS stats.
struct FilterCapacityView: View {
    static let maxPrefilterBits = PrefilterCapacity.maxBits

    let rulesCount: Int
    let listsCount: Int
    let bitCount: Int?
    var neededBitCount: Int? = nil
    var isEstimated = false
    let databaseVersion: String?
    let isLocalDNS: Bool
    var onClose: (() -> Void)? = nil

    static func warningColor(for bitCount: Int?) -> Color? {
        guard let bitCount, bitCount > 0 else { return nil }
        let fraction = Double(bitCount) / Double(maxPrefilterBits)
        if fraction >= 0.98 { return .red }
        if fraction >= 0.85 { return .orange }
        return nil
    }

    private var displayedBits: Int? {
        neededBitCount ?? bitCount
    }

    private var overLimitBits: Int {
        displayedBits.map(PrefilterCapacity.overLimitBits(neededBits:)) ?? 0
    }

    private var rawFraction: Double {
        guard let displayedBits, displayedBits > 0 else { return 0 }
        return Double(displayedBits) / Double(Self.maxPrefilterBits)
    }

    private var capacityFraction: Double {
        min(rawFraction, 1.0)
    }

    private var barColor: Color {
        Self.warningColor(for: displayedBits) ?? .accentColor
    }

    private static func formatMB(bits: Int) -> String {
        let mb = Double((bits + 7) / 8) / 1_000_000.0
        return mb < 0.1 && bits > 0 ? String(format: "%.2f MB", mb) : String(format: "%.1f MB", mb)
    }

    @ViewBuilder private func capacityHeader(bits: Int) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    Text((isEstimated ? "~" : "") + Self.formatMB(bits: bits))
                        .font(.title3.weight(.semibold).monospacedDigit())
                    Text("/ 7.5 MB")
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                Text(rawFraction.formatted(.percent.precision(.fractionLength(0))))
                    .font(.subheadline.weight(.medium).monospacedDigit())
                    .foregroundStyle(Self.warningColor(for: bits) ?? .secondary)
            }
            ProgressView(value: capacityFraction)
                .tint(barColor)
        }
    }

    @ViewBuilder private var capacityRows: some View {
        row(isLocalDNS ? "Active Domains" : "Active Rules", value: rulesCount > 0 ? rulesCount.formatted() : "–")
        row("Enabled Lists", value: listsCount.formatted())
        if let displayedBits {
            let formatted = isEstimated ? "~\(displayedBits.formatted())" : displayedBits.formatted()
            row("Prefilter Bits", value: "\(formatted) / \(Self.maxPrefilterBits.formatted())")
        }
        if overLimitBits > 0 {
            let amount = isEstimated ? "~\(overLimitBits.formatted())" : overLimitBits.formatted()
            row("Over Limit", value: String(localized: "\(amount) bits"), valueColor: .red)
        }
        if let databaseVersion, !databaseVersion.isEmpty {
            row("Database", value: databaseVersion)
        }
    }

    var body: some View {
        #if os(iOS)
        NavigationStack {
            Form {
                Section {
                    if let displayedBits { capacityHeader(bits: displayedBits).padding(.vertical, 2) }
                    capacityRows
                } footer: {
                    Text(footerCopy)
                }
            }
            .navigationTitle("Filter Capacity")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if let onClose {
                    ToolbarItem(placement: .cancellationAction) {
                        SheetCloseButton(action: onClose)
                    }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        #else
        VStack(alignment: .leading, spacing: 14) {
            Text("Filter Capacity").font(.headline)
            VStack(alignment: .leading, spacing: 10) {
                if let displayedBits {
                    capacityHeader(bits: displayedBits)
                    Divider()
                }
                VStack(spacing: 8) { capacityRows }
            }
            .padding(14)
            .background(Color.groupFill, in: RoundedRectangle(cornerRadius: DesignRadius.card, style: .continuous))

            Text(footerCopy)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .frame(width: 310)
        #endif
    }

    @ViewBuilder private func row(_ title: LocalizedStringKey, value: String, valueColor: Color? = nil) -> some View {
        #if os(iOS)
        LabeledContent(title) {
            Text(value)
                .monospacedDigit()
                .foregroundStyle(valueColor ?? .secondary)
        }
        #else
        HStack {
            Text(title).font(.subheadline)
            Spacer()
            Text(value).font(.caption.monospacedDigit()).foregroundStyle(valueColor ?? .secondary)
        }
        #endif
    }

    private var footerCopy: LocalizedStringKey {
        if overLimitBits > 0 {
            return "Over Apple’s 60,000,000-bit prefilter limit. Turn off a large list in Filters to fit."
        }
        if displayedBits != nil {
            return "Best under 1.5 million rules. Past that, your device asks wDNS more often."
        }
        #if os(iOS)
        return "Too many large lists can make wDNS restart."
        #else
        return "No rule limit."
        #endif
    }
}

/// Inline capacity warning shown in Filters and All Lists once selected lists
/// approach or exceed Apple's 60M-bit NEURLFilter prefilter limit.
struct PrefilterBudgetRow: View {
    let capacity: PrefilterCapacity.Snapshot

    private var tint: Color { capacity.isOverLimit ? .red : .orange }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(capacity.isOverLimit ? "Prefilter Limit" : "Prefilter Capacity")
                    .font(.subheadline.weight(.medium))
                Spacer(minLength: 8)
                if capacity.isOverLimit {
                    let amount = capacity.estimated ? "~\(capacity.overLimitBits.formatted())" : capacity.overLimitBits.formatted()
                    Text("\(amount) bits over")
                        .font(.subheadline.weight(.semibold).monospacedDigit())
                        .foregroundStyle(.red)
                } else {
                    Text(capacity.fraction.formatted(.percent.precision(.fractionLength(0))))
                        .font(.subheadline.weight(.medium).monospacedDigit())
                        .foregroundStyle(.orange)
                }
            }
            ProgressView(value: min(capacity.fraction, 1.0))
                .tint(tint)
            if capacity.isOverLimit {
                Text(capacity.estimated
                     ? "Estimate before removing duplicates. Turn off a large list below to fit under 60,000,000 bits."
                     : "Turn off a large list below to fit under 60,000,000 bits.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                let count = capacity.estimated ? "~\(capacity.neededBits.formatted())" : capacity.neededBits.formatted()
                let limit = PrefilterCapacity.maxBits.formatted()
                Text("\(count) / \(limit) bits")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }
}

struct DiagnosticsLogsView: View {
    let report: () -> String
    let logs: () -> [String]
    let onCopy: (String) -> Void
    let onClearLogs: () -> Void
    @State private var reportText = ""
    @State private var logLines: [String] = []
    @State private var copied = false

    private func reload() {
        reportText = report()
        logLines = Array(logs().reversed())
    }

    var body: some View {
        Form {
            Section {
                Text("These logs are for troubleshooting only. They stay on your device, never include browsing history, and may be requested when reporting an issue.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            Section {
                Text(reportText)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } header: {
                SectionHeaderText("Diagnostics")
            }

            Section {
                if logLines.isEmpty {
                    Text("No log entries yet.")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(logLines.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
                }
            } header: {
                SectionHeaderText("Recent Logs")
            }

            if !logLines.isEmpty {
                Section {
                    Button("Clear Logs", role: .destructive) {
                        onClearLogs()
                        reload()
                    }
                }
            }
        }
        #if os(macOS)
        .formStyle(.grouped)
        #endif
        .navigationTitle("Diagnostics & Logs")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button(copied ? "Copied" : "Copy") {
                    let full = logLines.isEmpty
                        ? report()
                        : report() + "\n\nRecent logs:\n" + logLines.joined(separator: "\n")
                    onCopy(full)
                    copied = true
                }
            }
        }
        .onAppear { reload() }
        .refreshable { reload() }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }
}
