//
//  DesignSystem.swift
//  wDNS
//
//  Shared colors, layout, protection status and stat cards.
//

import SwiftUI

#if os(iOS)
import UIKit
#endif

enum EverywhereLinks {
    static let overview = URL(string: "https://wdns.app/everywhere")!
    static let portal = URL(string: "https://my.wdns.app")!
}

enum SharedCopy {
    static let listsSent = String(localized: "New lists go to wDNS and start tomorrow. It doesn’t save who sent them.")
    static let supportedListFormats = String(localized: "Works with hosts, plain domain, dnsmasq, AdGuard, and uBlock lists.")
    static let relayConflict = String(localized: "Another DNS app, VPN, or your router is blocking Apple’s privacy relay, which wDNS needs. Turn it off in Settings → General → VPN & Device Management.")
}

extension Color {
    /// A card on a page of its own, as in grouped lists.
    static var cardFill: Color {
        #if os(iOS)
        Color(uiColor: .secondarySystemGroupedBackground)
        #else
        groupFill
        #endif
    }

    static var groupFill: Color {
        #if os(iOS)
        Color(uiColor: .tertiarySystemFill)
        #else
        Color.primary.opacity(0.05)
        #endif
    }
}

enum Tone: Equatable {
    case green, orange, red, gray, accent
    var color: Color {
        switch self {
        case .green: Color(red: 0.16, green: 0.78, blue: 0.42) // #29C76B
        case .orange: .orange
        case .red: .red
        case .gray: .secondary
        case .accent: .accentColor
        }
    }
}

/// How each state looks, on both platforms and in the menu bar.
extension ProtectionState {
    var tone: Tone {
        switch self {
        case .working: .accent
        case .off, .needsPlan: .gray
        case .protected: .green
        default: .orange
        }
    }

    var symbol: String {
        switch self {
        case .working: "shield.fill"
        case .needsPlan, .pausingSoon, .paused, .offOnNetwork, .off: "shield.slash.fill"
        case .changesPending: "shield.lefthalf.filled"
        case .needsApproval, .conflict, .notBlocking: "exclamationmark.shield.fill"
        case .protected: "checkmark.shield.fill"
        }
    }
}

enum DesignRadius {
    #if os(iOS)
    static let card: CGFloat = 20
    #else
    static let card: CGFloat = 14
    #endif
}

enum Haptics {
    static func success() {
        #if os(iOS)
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        #endif
    }
}

struct SectionHeaderText: View {
    let title: LocalizedStringKey
    init(_ title: LocalizedStringKey) { self.title = title }
    var body: some View { Text(title).font(.headline).foregroundStyle(.primary).textCase(nil) }
}

extension View {
    @ViewBuilder func formHeaderBleed() -> some View {
        #if os(macOS)
        padding(.horizontal, -10)
        #else
        self
        #endif
    }

    @ViewBuilder func readableIPadContentWidth(maxWidth: CGFloat = 720) -> some View {
        #if os(iOS)
        modifier(ReadableIPadWidthModifier(maxWidth: maxWidth))
        #else
        self
        #endif
    }

    /// Native Liquid Glass buttons on iOS 26+; bordered styles elsewhere.
    @ViewBuilder func glassButtonStyleCompat(prominent: Bool = false) -> some View {
        #if os(iOS)
        if #available(iOS 26.0, *) {
            if prominent { buttonStyle(.glassProminent) } else { buttonStyle(.glass) }
        } else if prominent {
            buttonStyle(.borderedProminent)
        } else {
            buttonStyle(.bordered)
        }
        #else
        if prominent { buttonStyle(.borderedProminent) } else { buttonStyle(.bordered) }
        #endif
    }
}

#if os(iOS)
private struct ReadableIPadWidthModifier: ViewModifier {
    let maxWidth: CGFloat
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var width: CGFloat = 0
    func body(content: Content) -> some View {
        if sizeClass == .regular {
            let margin = width > maxWidth + 40 ? ((width - maxWidth) / 2).rounded(.down) : 20
            content
                .contentMargins(.horizontal, margin, for: .scrollContent)
                .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
        } else {
            content
        }
    }
}
#endif

struct StatusHeader<Subtitle: View, Trailing: View>: View {
    let symbol: String
    let tone: Tone
    var working = false
    let title: String
    @ViewBuilder var subtitle: () -> Subtitle
    @ViewBuilder var trailing: () -> Trailing

    var body: some View {
        HStack(spacing: 14) {
            IconBadge(systemName: symbol, tint: tone.color, isOn: tone != .gray, size: 42)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.headline)
                subtitle().font(.subheadline).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            if working { ProgressView().controlSize(.small) }
            trailing()
        }
        .padding(.vertical, 4)
    }
}

struct ModeBadge: View {
    let label: String
    var tone: Tone = .gray
    var body: some View {
        Text(label).font(.caption2.weight(.medium)).foregroundStyle(tone.color)
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(tone.color.opacity(0.14), in: Capsule())
    }
}

struct IconBadge: View {
    let systemName: String
    let tint: Color
    var isOn = true
    #if os(iOS)
    var size: CGFloat = 30
    #else
    var size: CGFloat = 26
    #endif
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let fill: Color = isOn
            ? tint.opacity(colorScheme == .dark ? 0.22 : 0.12)
            : Color.primary.opacity(colorScheme == .dark ? 0.08 : 0.06)
        RoundedRectangle(cornerRadius: size * 0.25, style: .continuous)
            .fill(fill).frame(width: size, height: size)
            .overlay {
                Image(systemName: systemName)
                    .font(.system(size: size * 0.5, weight: .semibold))
                    .foregroundStyle(isOn ? tint : .secondary)
            }
            .accessibilityHidden(true)
    }
}

struct StatsCardsView<Content: View>: View {
    @ViewBuilder var content: () -> Content
    var body: some View { HStack(spacing: 12) { content() }.fixedSize(horizontal: false, vertical: true) }
}

struct StatCard: View {
    let title: LocalizedStringKey
    let value: String
    let icon: String
    var tint: Color = .primary
    var warningColor: Color? = nil

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: icon).font(.title3).foregroundStyle(tint).symbolRenderingMode(.hierarchical).frame(width: 26)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    if let warningColor {
                        (Text(title) + Text(" ") + Text(Image(systemName: "exclamationmark.triangle.fill")).foregroundStyle(warningColor))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else {
                        Text(title).font(.subheadline).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                Text(value)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.primary)
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
            }
            Spacer(minLength: 0)
        }
        .foregroundStyle(.primary)
        .padding(.vertical, 12).padding(.horizontal, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        #if os(iOS)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: DesignRadius.card, style: .continuous))
        #else
        .background(Color.groupFill, in: RoundedRectangle(cornerRadius: DesignRadius.card, style: .continuous))
        #endif
        .contentShape(RoundedRectangle(cornerRadius: DesignRadius.card, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

/// The subtitle under a protection state's title, shared by iOS and macOS.
struct StateDetailText: View {
    let state: ProtectionState
    var pausingAt: Date? = nil
    var pausedUntil: Date = .distantPast
    var pauseNote: String? = nil
    var pauseExtraNote: String? = nil
    var protectedNote: String? = nil

    var body: some View {
        if let pausingAt, state == .pausingSoon {
            TimelineView(.periodic(from: .now, by: 1)) { _ in
                Text("Pausing in \(max(0, Int(pausingAt.timeIntervalSinceNow.rounded(.up)))) s").monospacedDigit()
            }
        } else if state == .paused {
            VStack(spacing: 2) {
                PauseCountdown(until: pausedUntil, detail: pauseNote).monospacedDigit()
                if let pauseExtraNote { Text(pauseExtraNote) }
            }
        } else if state == .protected {
            TimelineView(.periodic(from: .now, by: 60)) { _ in
                if let protectedNote, !protectedNote.isEmpty { Text(protectedNote).monospacedDigit() }
            }
        } else if let reason = state.reason {
            Text(reason)
        }
    }
}

#if os(iOS)
struct SheetCloseButton: View {
    let action: () -> Void
    var body: some View {
        if #available(iOS 26.0, *) {
            Button(role: .close, action: action)
        } else {
            Button(action: action) { Image(systemName: "xmark") }.accessibilityLabel("Close")
        }
    }
}
#endif

/// An icon and a few words, for what would otherwise be a paragraph.
struct IconRow: View {
    let symbol: String
    let text: Text
    var tone = Tone.accent

    init(symbol: String, text: Text, tone: Tone = .accent) { self.symbol = symbol; self.text = text; self.tone = tone }
    init(_ symbol: String, _ text: LocalizedStringKey, tone: Tone = .accent) { self.init(symbol: symbol, text: Text(text), tone: tone) }

    var body: some View {
        HStack(spacing: 12) {
            IconBadge(systemName: symbol, tint: tone.color)
            text.font(.subheadline).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
    }
}
