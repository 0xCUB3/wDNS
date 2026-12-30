//
//  Plan.swift
//  wDNS
//
//  The paid plan: Apple's URL filter, which needs our server. Local DNS and
//  everything else on the device never asks. The App Store keeps the record;
//  there are no accounts.
//

import Foundation
import Observation
import StoreKit

/// Whether the plan covers the URL filter right now.
enum PlanRule {
    /// A phone that's offline when a plan renews can't know it did, so the
    /// filter keeps going this long past the last date it saw.
    static let leeway: TimeInterval = 86_400

    /// Setup shows the filter working before it asks for anything, so it may
    /// run this long without a plan. The price is on setup's first screen.
    static let preview: TimeInterval = 15 * 60

    static func allows(required: Bool, entitled: Bool, revoked: Bool, paidUntil: Date?, previewUntil: Date? = nil, now: Date) -> Bool {
        let nowSec = Int(now.timeIntervalSince1970.rounded(.towardZero))
        let paidSec = paidUntil.map { Int($0.timeIntervalSince1970.rounded(.towardZero)) } ?? 0
        let previewSec = previewUntil.map { Int($0.timeIntervalSince1970.rounded(.towardZero)) } ?? 0
        return PlanAccessKernel().allows(
            required: required,
            entitled: entitled,
            revoked: revoked,
            hasPaidUntil: paidUntil != nil,
            paidUntil: paidSec,
            hasPreviewUntil: previewUntil != nil,
            previewUntil: previewSec,
            now: nowSec,
            leeway: Int(leeway)
        )
    }
}

@MainActor
@Observable
final class Plan {
    static let shared = Plan()

    enum ID {
        static let monthly = "skula.wDNS.plan.monthly"
        static let yearly = "skula.wDNS.plan.yearly"
        /// The same thing for up to 6 people, through Apple's Family Sharing.
        static let familyMonthly = "skula.wDNS.plan.family.monthly"
        static let familyYearly = "skula.wDNS.plan.family.yearly"
        /// Not for sale: alpha testers get it with a free offer code.
        static let lifetime = "skula.wDNS.plan.lifetime"
        static let single = [monthly, yearly]
        static let family = [familyMonthly, familyYearly]
        static let all = single + family + [lifetime]
    }

    /// Off until launch (WDNS_PLAN_REQUIRED in project.yml), so the alpha is
    /// free. Debug builds can turn it on with `-wdns-plan-required`.
    static let isRequired: Bool = {
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("-wdns-plan-required") { return true }
        #endif
        return Bundle.main.infoDictionary?["WDNSPlanRequired"] as? String == "YES"
    }()

    /// The free version blocks on the device alone. An iPhone build without it
    /// (WDNS_IPHONE_FREE in project.yml) mentions only the paid version.
    static let hasFree: Bool = Bundle.main.infoDictionary?["WDNSHasFree"] as? String != "NO"

    private(set) var isAllowed: Bool
    /// The product in effect, for Settings.
    private(set) var productID: String?
    /// Someone else in the family pays, so there's nothing here to manage.
    private(set) var isShared = false
    /// The App Store's signed copy of the transaction in effect, which shows
    /// `/submit` there's a plan. Only in memory, never saved or synced.
    @ObservationIgnored private(set) var entitlementJWS: String?

    @ObservationIgnored private let required: Bool
    @ObservationIgnored private let savedPaidUntil: Saved<Date>
    @ObservationIgnored private var updates: Task<Void, Never>?
    @ObservationIgnored private var previewExpiry: Task<Void, Never>?
    @ObservationIgnored private var onChange: @MainActor () async -> Void = {}
    /// Kept only in memory: a relaunch ends it.
    private var previewUntil: Date?
    /// A plan is needed and there's none, preview or not.
    var needsPurchase: Bool { required && productID == nil }
    /// Verified App Store entitlement (distinct from a temporary setup preview).
    var hasVerifiedEntitlement: Bool { !required || productID != nil }

    func startPreview(now: Date = .now) {
        guard required else { return }
        let until = now + PlanRule.preview
        previewUntil = until
        isAllowed = PlanRule.allows(required: required, entitled: productID != nil, revoked: false, paidUntil: paidUntil, previewUntil: until, now: now)
        previewExpiry?.cancel()
        let remaining = max(0, until.timeIntervalSinceNow)
        previewExpiry = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(remaining)) } catch { return }
            await self?.expirePreview()
        }
    }

    func endPreview() async {
        previewExpiry?.cancel()
        previewExpiry = nil
        previewUntil = nil
        await refresh()
    }

    private func expirePreview() async {
        guard let previewUntil, Date.now >= previewUntil else { return }
        self.previewUntil = nil
        previewExpiry = nil
        await refreshAndTell()
    }

    private var paidUntil: Date? {
        didSet { savedPaidUntil.save(paidUntil) }
    }

    init(required: Bool = Plan.isRequired, savedIn folder: URL = SavedFolder.url) {
        self.required = required
        savedPaidUntil = Saved("planPaidUntil", in: folder)
        let saved = savedPaidUntil.load()
        paidUntil = saved
        // Until the App Store answers, go by what it said last time.
        isAllowed = PlanRule.allows(required: required, entitled: false, revoked: false, paidUntil: saved, now: .now)
    }

    /// Follows purchases, renewals and refunds while the app runs.
    func start(onChange: @escaping @MainActor () async -> Void) {
        self.onChange = onChange
        guard required, updates == nil else { return }
        updates = Task { [weak self] in
            await self?.refreshAndTell()
            for await update in Transaction.updates {
                if case .verified(let transaction) = update { await transaction.finish() }
                await self?.refreshAndTell()
            }
        }
    }

    func refreshAndTell() async {
        await refresh()
        await onChange()
    }

    /// With more than one, Settings shows lifetime first, then the one this
    /// person pays for, so they can cancel it, then one the family shares.
    static func rank(_ id: String, shared: Bool) -> Int {
        if id == ID.lifetime { return 3 }
        if shared { return 0 }
        return ID.family.contains(id) ? 2 : 1
    }

    /// Asks the App Store's copy on this device; works offline.
    func refresh(now: Date = .now) async {
        guard required else { return }
        if let until = previewUntil, now >= until {
            previewUntil = nil
            previewExpiry?.cancel()
            previewExpiry = nil
        }
        var current: Transaction?
        var currentJWS: String?
        var observedPaidUntil = paidUntil
        for await result in Transaction.currentEntitlements {
            guard case .verified(let transaction) = result, ID.all.contains(transaction.productID) else { continue }
            // Past its date: ask Apple whether it renewed, or is giving a
            // failed payment time to go through.
            if let end = transaction.expirationDate {
                observedPaidUntil = max(observedPaidUntil ?? .distantPast, end)
                if end <= now {
                    let state = await transaction.subscriptionStatus?.state
                    guard state == .subscribed || state == .inGracePeriod else { continue }
                }
            }
            if let best = current, Self.rank(best.productID, shared: best.ownershipType == .familyShared)
                >= Self.rank(transaction.productID, shared: transaction.ownershipType == .familyShared) { continue }
            current = transaction
            currentJWS = result.jwsRepresentation
        }
        entitlementJWS = currentJWS
        var revoked = false
        if let current {
            productID = current.productID
            isShared = current.ownershipType == .familyShared
            previewExpiry?.cancel()
            previewExpiry = nil
            previewUntil = nil
            // Lifetime has no end; keep it a month past the last look.
            observedPaidUntil = current.expirationDate ?? now + 30 * 86_400
        } else {
            productID = nil
            isShared = false
            for id in ID.all {
                if case .verified(let last) = await Transaction.latest(for: id), last.revocationDate != nil { revoked = true }
            }
            // Clear cached expiry on verified revocation so relaunch cannot restore access.
            if revoked { observedPaidUntil = nil }
        }
        if observedPaidUntil != paidUntil { paidUntil = observedPaidUntil }
        isAllowed = PlanRule.allows(required: required, entitled: current != nil, revoked: revoked, paidUntil: paidUntil, previewUntil: previewUntil, now: now)
    }
}
