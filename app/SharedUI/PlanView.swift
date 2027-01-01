//
//  PlanView.swift
//  wDNS
//
//  What the plan is, what it costs and how to go without it.
//

import StoreKit
import SwiftUI

@available(iOS 26.0, macOS 26.0, *)
struct PlanView: View {
    /// Goes on without the plan; nil where the free version isn't on offer.
    var useFree: (() -> Void)?
    var notNow: (() -> Void)?

    @State private var products: [Product] = []
    @State private var chosen = Plan.ID.monthly
    @State private var family = false
    @State private var hasTrial = false
    @State private var problem: String?
    @State private var busy = false
    @Environment(\.purchase) private var purchase

    private var product: Product? { products.first { $0.id == chosen } }
    /// The monthly and yearly price of the one that's picked.
    private var pair: [Product] { products.filter { (family ? Plan.ID.family : Plan.ID.single).contains($0.id) } }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text(verbatim: "wDNS+").font(.largeTitle.weight(.bold))
                if products.isEmpty {
                    if problem == nil { ProgressView().frame(maxWidth: .infinity, minHeight: 120) }
                } else {
                    VStack(alignment: .leading, spacing: 12) {
                        // Hidden if the App Store has no family plan to sell.
                        if products.contains(where: { Plan.ID.family.contains($0.id) }) { Picker("Plan", selection: $family) {
                            Text("Just Me").tag(false)
                            Text("Family").tag(true)
                        }
                        .pickerStyle(.segmented).labelsHidden()
                        .onChange(of: family) { _, family in
                            // Keeps monthly or yearly.
                            let ids = family ? [Plan.ID.monthly: Plan.ID.familyMonthly, Plan.ID.yearly: Plan.ID.familyYearly]
                                : [Plan.ID.familyMonthly: Plan.ID.monthly, Plan.ID.familyYearly: Plan.ID.yearly]
                            chosen = ids[chosen] ?? chosen
                        } }
                        VStack(spacing: 0) {
                            ForEach(pair) { item in
                                if item.id != pair.first?.id { Divider().padding(.leading, 16) }
                                row(item)
                            }
                        }
                        .background(Color.cardFill, in: RoundedRectangle(cornerRadius: DesignRadius.card, style: .continuous))
                        Label(family ? "Up to 6 people with Family Sharing" : "All your iPhones, iPads, and Macs",
                              systemImage: family ? "person.2.fill" : "laptopcomputer.and.iphone")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                VersionExplainer(initial: .paid, interactive: false, showVPNRow: true, inCard: true)
            }
            .fixedSize(horizontal: false, vertical: true)
            .padding(24).frame(maxWidth: 480, alignment: .leading).frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .safeAreaInset(edge: .bottom) { buying }
        #if os(iOS)
        .background(Color(uiColor: .systemGroupedBackground))
        #endif
        .task { await load() }
    }

    private var yearlySavings: Int? {
        guard let monthly = pair.first(where: { !$0.isYearly }), let yearly = pair.first(where: \.isYearly),
              monthly.price > 0 else { return nil }
        let full = monthly.price * 12
        let pct = Int((NSDecimalNumber(decimal: (full - yearly.price) / full * 100).doubleValue).rounded())
        return pct >= 5 ? pct : nil
    }

    private func row(_ item: Product) -> some View {
        Button { chosen = item.id } label: {
            HStack {
                Text(item.isYearly ? "Yearly" : "Monthly")
                if item.isYearly, let savings = yearlySavings { ModeBadge(label: String(localized: "Save \(savings)%"), tone: .green) }
                Spacer()
                Text(item.displayPrice).foregroundStyle(.secondary).monospacedDigit()
                Image(systemName: chosen == item.id ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(chosen == item.id ? AnyShapeStyle(Color.accentColor) : AnyShapeStyle(.tertiary))
            }
            .padding(16).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(chosen == item.id ? .isSelected : [])
    }

    private var buying: some View {
        VStack(spacing: 12) {
            if let problem {
                Text(problem).foregroundStyle(Tone.orange.color)
                if products.isEmpty { Button("Try Again") { Task { await load() } } }
            }
            if let product { Text(PlanTerms.text(product, hasTrial: hasTrial)).foregroundStyle(.secondary) }
            Button { Task { await buy() } } label: {
                Text(hasTrial && product?.subscription?.introductoryOffer != nil ? "Start Free Trial" : "Subscribe").fontWeight(.semibold).frame(maxWidth: .infinity)
            }
            .glassButtonStyleCompat(prominent: true).controlSize(.large).disabled(product == nil || busy)
            if useFree != nil || notNow != nil {
                HStack(spacing: 20) {
                    if let useFree { Button("Use Free Version", action: useFree) }
                    if let notNow { Button("Not Now", action: notNow).keyboardShortcut(.cancelAction) }
                }
                .font(.subheadline).buttonStyle(.plain).foregroundStyle(Color.accentColor)
            }
            HStack(spacing: 20) {
                Button("Restore") { Task { await restore() } }.disabled(busy)
                Link("Terms", destination: URL(string: "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")!)
                Link("Privacy", destination: URL(string: "https://wdns.app/privacy")!)
            }
            .buttonStyle(.plain).foregroundStyle(.secondary)
        }
        .font(.footnote).multilineTextAlignment(.center)
        .padding(.horizontal, 24).padding(.vertical, 12).frame(maxWidth: 480).frame(maxWidth: .infinity)
        .background(.bar)
    }

    // MARK: The App Store

    private func load() async {
        problem = nil
        let found = (try? await Product.products(for: Plan.ID.single + Plan.ID.family)) ?? []
        hasTrial = await found.first?.subscription?.isEligibleForIntroOffer ?? false
        products = found.sorted { $0.price < $1.price }
        if found.isEmpty { problem = String(localized: "Can’t reach the App Store right now.") }
    }

    private func buy() async {
        guard let product, !busy else { return }
        busy = true; problem = nil
        defer { busy = false }
        do {
            switch try await purchase(product) {
            case .success(.verified(let transaction)): await transaction.finish()
            case .success(.unverified): problem = String(localized: "The App Store couldn’t confirm that purchase.")
            case .pending: problem = String(localized: "Waiting for approval. This continues by itself once it’s approved.")
            case .userCancelled: break
            @unknown default: break
            }
        } catch { problem = error.localizedDescription }
        await Plan.shared.refreshAndTell()
    }

    private func restore() async {
        busy = true; problem = nil
        defer { busy = false }
        try? await AppStore.sync()
        await Plan.shared.refreshAndTell()
        if !Plan.shared.hasVerifiedEntitlement { problem = String(localized: "There’s no plan on this Apple Account.") }
    }
}

extension Plan {
    static func name(_ id: String) -> String {
        switch id {
        case ID.yearly: String(localized: "Yearly")
        case ID.familyMonthly: String(localized: "Family, Monthly")
        case ID.familyYearly: String(localized: "Family, Yearly")
        case ID.lifetime: String(localized: "Lifetime")
        default: String(localized: "Monthly")
        }
    }
}

private extension Product {
    var isYearly: Bool { subscription?.subscriptionPeriod.unit == .year }
}

/// What will be charged and when, from the App Store's own numbers.
enum PlanTerms {
    /// `short` leaves the renewal terms for the page where it's bought.
    static func text(_ item: Product, hasTrial: Bool, short: Bool = false) -> String {
        let price = item.isYearly
            ? String(localized: "\(item.displayPrice) a year")
            : String(localized: "\(item.displayPrice) a month")
        guard hasTrial, let trial = item.subscription?.introductoryOffer?.period else {
            if short { return "\(price)." }
            return String(localized: "\(price). Renews until you cancel.")
        }
        let length = trial.unit == .day ? days(trial.value) : trial.formatted(item.subscriptionPeriodFormatStyle)
        if short { return String(localized: "\(length) free, then \(price).") }
        return String(localized: "\(length) free, then \(price). Renews until you cancel. To avoid a charge, cancel at least a day before the trial ends.")
    }

    /// "3 days". The system knows each language's plurals. It follows the language
    /// the app is shown in, which isn't always the region's.
    static func days(_ count: Int, language: String = Bundle.main.preferredLocalizations.first ?? "en") -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.locale = Locale(identifier: language)
        let formatter = DateComponentsFormatter()
        formatter.calendar = calendar
        formatter.unitsStyle = .full
        formatter.allowedUnits = [.day]
        return formatter.string(from: DateComponents(day: count)) ?? "\(count)"
    }

    /// For setup's first screen; nil when the App Store can't be reached.
    static func upFront() async -> String? {
        guard let found = try? await Product.products(for: [Plan.ID.monthly, Plan.ID.yearly]),
              let monthly = found.first(where: { $0.id == Plan.ID.monthly }) else { return nil }
        let hasTrial = await monthly.subscription?.isEligibleForIntroOffer ?? false
        guard hasTrial, let trial = monthly.subscription?.introductoryOffer?.period, trial.unit == .day,
              let yearly = found.first(where: { $0.id == Plan.ID.yearly }) else { return text(monthly, hasTrial: hasTrial, short: true) }
        return String(localized: "\(days(trial.value)) free, then \(String(localized: "\(monthly.displayPrice) a month")) or \(String(localized: "\(yearly.displayPrice) a year")).")
    }

    /// "$0.99" and "a month", for a column's heading. Some languages put the
    /// month first, so it's what's left of the phrase without the price.
    struct Monthly { let amount, period: String }

    static func monthly() async -> Monthly? {
        guard let item = try? await Product.products(for: [Plan.ID.monthly]).first else { return nil }
        let phrase = String(localized: "\(item.displayPrice) a month")
        return Monthly(amount: item.displayPrice, period: phrase.replacingOccurrences(of: item.displayPrice, with: "").trimmingCharacters(in: .whitespaces))
    }
}

/// The plan in Settings, once there is one. Without one it says nothing: picking
/// The paid version is how to get it. A build without the free version has no such choice, so it asks here.
@available(iOS 26.0, macOS 26.0, *)
struct PlanRow: View {
    var seePlans: () -> Void
    #if os(iOS)
    @State private var managing = false
    #endif

    var body: some View {
        if Plan.shared.productID == Plan.ID.lifetime {
            LabeledContent("Plan", value: Plan.name(Plan.ID.lifetime))
        } else if Plan.shared.isShared {
            LabeledContent("Plan", value: String(localized: "Shared by your family"))
        } else if let id = Plan.shared.productID {
            LabeledContent("Plan", value: Plan.name(id))
            #if os(iOS)
            Button("Manage Subscription") { managing = true }.manageSubscriptionsSheet(isPresented: $managing)
            #else
            Link("Manage Subscription", destination: URL(string: "https://apps.apple.com/account/subscriptions")!)
            #endif
        } else if !Plan.hasFree {
            Button("See Plan Options", action: seePlans)
        }
    }
}
