//
//  Pictures.swift
//  wDNS
//
//  Interactive Free vs Paid explainer, How wDNS Works, and OS permission guides.
//

import SwiftUI

/// Shows what Off, Free, and Paid block in one quiet grouped card using
/// plain-English labels and readable example addresses.
struct VersionExplainer: View {
    enum Level: Int, CaseIterable, Hashable {
        case off, free, paid
    }

    var interactive = true
    var showVPNRow = true
    var inCard = true
    @State private var level: Level
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(initial: Level? = nil, interactive: Bool = true, showVPNRow: Bool = true, inCard: Bool = true) {
        self.interactive = interactive
        self.showVPNRow = showVPNRow
        self.inCard = inCard
        let start = initial ?? (Plan.hasFree ? .free : .paid)
        _level = State(initialValue: Plan.hasFree ? start : (start == .free ? .paid : start))
    }

    private var choices: [Level] { Plan.hasFree ? [.off, .free, .paid] : [.off, .paid] }

    var body: some View {
        VStack(spacing: 12) {
            if interactive {
                Picker("Version", selection: Binding(
                    get: { level },
                    set: { next in
                        if reduceMotion { level = next } else { withAnimation(.snappy(duration: 0.22)) { level = next } }
                    }
                )) {
                    ForEach(choices, id: \.self) { item in
                        Text(label(for: item)).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                Text(leadText)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 4)
            }

            if inCard {
                rows
                    .background(Color.cardFill, in: RoundedRectangle(cornerRadius: DesignRadius.card, style: .continuous))
            } else {
                rows
            }
        }
    }

    private var rows: some View {
        VStack(spacing: 0) {
            explainerRow(
                title: "Ad and tracker sites",
                status: level == .off ? String(localized: "Loads") : String(localized: "Blocked"),
                statusTone: level == .off ? .orange : .green
            ) {
                HStack(spacing: 5) {
                    Text(verbatim: "ads.example")
                        .font(.footnote.monospaced())
                        .strikethrough(level != .off, color: Tone.green.color)
                        .foregroundStyle(level != .off ? .secondary : .primary)
                        .environment(\.layoutDirection, .leftToRight)
                    Text("in Safari and many apps")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }

            Divider().padding(.leading, inCard ? 16 : 0)

            explainerRow(
                title: "Ads inside websites",
                status: level == .paid ? String(localized: "Blocked") : (level == .off ? String(localized: "Loads") : String(localized: "Still there")),
                statusTone: level == .paid ? .green : .orange
            ) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 0) {
                        Text(verbatim: "site.example")
                            .font(.footnote.monospaced())
                            .foregroundStyle(.primary)
                        Text(verbatim: "/ads")
                            .font(.footnote.monospaced().weight(level == .paid ? .semibold : .regular))
                            .strikethrough(level == .paid, color: Tone.green.color)
                            .foregroundStyle(level == .paid ? Tone.green.color : .secondary)
                            .opacity(level == .free ? 0.38 : 1)
                            .padding(.horizontal, level == .paid ? 4 : 1)
                            .background(level == .paid ? Tone.green.color.opacity(0.14) : Color.clear, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                    }
                    .environment(\.layoutDirection, .leftToRight)
                    Text(siteAdNote)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }

            Divider().padding(.leading, inCard ? 16 : 0)

            explainerRow(
                title: "Video and feed ads",
                status: level == .off ? String(localized: "Plays") : String(localized: "Still there"),
                statusTone: .gray
            ) {
                Text("Built into the video or feed itself")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            if showVPNRow {
                Divider().padding(.leading, inCard ? 16 : 0)
                HStack(spacing: 10) {
                    Text("Private Relay and most VPNs")
                        .font(.subheadline.weight(.semibold))
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 8)
                    ModeBadge(label: vpnLabel, tone: level == .paid ? .green : .gray)
                }
                .padding(.horizontal, inCard ? 16 : 0)
                .padding(.vertical, 12)
                .accessibilityElement(children: .combine)
            }
        }
    }

    private func explainerRow<Detail: View>(
        title: LocalizedStringKey,
        status: String,
        statusTone: Tone,
        @ViewBuilder detail: () -> Detail
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 10) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                ModeBadge(label: status, tone: statusTone)
            }
            detail()
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, inCard ? 16 : 0)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private func label(for item: Level) -> LocalizedStringKey {
        switch item {
        case .off: "Off"
        case .free: "Free"
        case .paid: "Paid"
        }
    }

    private var leadText: LocalizedStringKey {
        switch level {
        case .off:
            Plan.hasFree ? "See what each version blocks before you pick." : "See what wDNS blocks before you turn it on."
        case .free:
            "The free version only sees the site’s name, so it blocks known ad sites."
        case .paid:
            Plan.hasFree
                ? "The paid version sees the full address, so it can block an ad without blocking the site."
                : "wDNS sees the full address, so it can block an ad without blocking the site."
        }
    }

    private var siteAdNote: LocalizedStringKey {
        switch level {
        case .off: "Served on the site itself"
        case .free: "Same site as the page"
        case .paid: "Only /ads is blocked"
        }
    }

    private var vpnLabel: String {
        switch level {
        case .off: Plan.hasFree ? String(localized: "Paid") : String(localized: "Included")
        case .free: String(localized: "Not with Free")
        case .paid: String(localized: "Works together")
        }
    }
}

/// How wDNS works with the filtering method in use: what's blocked and what that tells wDNS.
struct HowItWorks: View {
    var method: FilterMethod
    /// Who answers lookups that aren't blocked; nil when wDNS doesn't handle DNS.
    var dns: String?
    /// True when the chosen DNS provider is wDNS Everywhere (`d.wdns.app`).
    var dnsIsEverywhere = false

    var body: some View {
        Section {
            VersionExplainer(initial: method.asksServer ? .paid : .free, interactive: false, showVPNRow: false, inCard: false)
        } header: { SectionHeaderText("What’s Blocked") }
        Section {
            if method.sendsAdditions { IconRow("plus", "Sites and lists you add. We don’t save who sent them.") }
            if method.asksServer { IconRow("lock.fill", "Private checks we can’t read") }
            if dnsIsEverywhere, let dns {
                IconRow("globe", "Site lookups go to \(dns).")
            } else if !method.asksServer {
                IconRow("checkmark", "Nothing", tone: .green)
            }
        } header: { SectionHeaderText("What You Send to wDNS") } footer: {
            if let dns, !dnsIsEverywhere { Text("Site lookups go to \(dns).") }
        }
    }
}

#if os(iOS)
/// iOS's prompt, with the button to tap.
struct AllowPicture: View {
    @ScaledMetric private var height: CGFloat = 44

    var body: some View {
        VStack(spacing: 16) {
            VStack(spacing: 8) {
                RoundedRectangle(cornerRadius: 11, style: .continuous).fill(Color.accentColor).frame(width: 46, height: 46)
                    .overlay { Image(systemName: "shield.fill").font(.system(size: 24)).foregroundStyle(.white) }
                Text(verbatim: "wDNS").font(.headline)
            }
            HStack(spacing: 10) {
                button("Don’t Allow").foregroundStyle(.secondary).background(.primary.opacity(0.07), in: Capsule())
                button("Allow").fontWeight(.semibold).foregroundStyle(.white).background(Color.accentColor, in: Capsule())
                    .padding(4).overlay { Capsule().strokeBorder(Color.accentColor.opacity(0.35), lineWidth: 2) }
            }
        }
        .padding(18).frame(maxWidth: 290)
        .background(Color.cardFill, in: RoundedRectangle(cornerRadius: 30, style: .continuous))
        .accessibilityHidden(true)
    }

    private func button(_ title: LocalizedStringKey) -> some View {
        Text(title).font(.subheadline).lineLimit(1).minimumScaleFactor(0.6).padding(.horizontal, 10)
            .frame(maxWidth: .infinity, minHeight: height)
    }
}
#else
/// The two places to click in System Settings.
struct ExtensionPicture: View {
    var body: some View {
        VStack(spacing: 0) {
            row(1, Text("Network Extensions")) {
                Image(systemName: "info.circle").font(.title2).foregroundStyle(Color.accentColor)
            }
            Divider()
            row(2, Text(verbatim: "wDNS")) {
                Capsule().fill(Color.accentColor).frame(width: 38, height: 22)
                    .overlay(alignment: .trailing) { Circle().fill(.white).padding(2) }
            }
        }
        .background(Color.groupFill, in: RoundedRectangle(cornerRadius: DesignRadius.card, style: .continuous))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("Click ⓘ next to Network Extensions"))
    }

    private func row(_ number: Int, _ name: Text, @ViewBuilder control: () -> some View) -> some View {
        HStack(spacing: 12) {
            Text(number.formatted()).font(.callout.weight(.semibold)).foregroundStyle(Color.accentColor)
                .frame(width: 24, height: 24).background(Color.accentColor.opacity(0.14), in: Circle())
            name.font(.body)
            Spacer()
            control()
        }
        .padding(14)
    }
}
#endif
