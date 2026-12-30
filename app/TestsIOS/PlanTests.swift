//
//  PlanTests.swift
//  wDNSPlanTests
//
//  The plan against Apple's StoreKit test server: what's sold, and what a
//  purchase, its end, a refund and a tester's lifetime unlock do.
//

import StoreKit
import StoreKitTest
import SwiftUI
import XCTest
@testable import wDNS

@MainActor
final class PlanTests: XCTestCase {
    /// One for the whole run: a second one, started while the last is going
    /// away, sometimes never tells the app about a purchase.
    private static let shared = Result { try SKTestSession(configurationFileNamed: "Plan") }
    private var session: SKTestSession!
    private let folder = FileManager.default.temporaryDirectory.appendingPathComponent("PlanTests")

    override func setUp() async throws {
        session = try Self.shared.get()
        session.resetToDefaultState()
        session.clearTransactions()
        session.disableDialogs = true
        try? FileManager.default.removeItem(at: folder)
        // Right after an install the test store can still be starting.
        for _ in 0..<60 {
            if try await Product.products(for: Plan.ID.all).count == Plan.ID.all.count { return }
            try await Task.sleep(for: .milliseconds(250))
        }
        XCTFail("the StoreKit test store never started")
    }

    /// Buys as the app does. A purchase the test server makes on its own can
    /// reach the app late, or never.
    @discardableResult
    private func buy(_ id: String) async throws -> StoreKit.Transaction {
        let found = try await Product.products(for: [id]).first
        let product = try XCTUnwrap(found)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        guard case .success(.verified(let transaction)) = try await product.purchase(confirmIn: scene) else {
            throw CancellationError()
        }
        await transaction.finish()
        return transaction
    }

    private func plan() -> Plan { Plan(required: true, savedIn: folder) }
    private let day: TimeInterval = 86_400

    /// The test server tells the app about a change a moment later, as the
    /// App Store does; the app hears through Transaction.updates.
    private func refresh(_ plan: Plan, until done: (Plan) -> Bool) async throws {
        for _ in 0..<40 {
            await plan.refresh()
            if done(plan) { return }
            try await Task.sleep(for: .milliseconds(250))
        }
        XCTFail("the App Store's change never arrived")
    }

    func testWhatIsSold() async throws {
        let products = Dictionary(uniqueKeysWithValues: try await Product.products(for: Plan.ID.all).map { ($0.id, $0) })
        XCTAssertEqual(products[Plan.ID.monthly]?.price, Decimal(string: "0.99"))
        XCTAssertEqual(products[Plan.ID.yearly]?.price, Decimal(string: "9.99"))
        XCTAssertEqual(products[Plan.ID.familyMonthly]?.price, Decimal(string: "1.79"))
        XCTAssertEqual(products[Plan.ID.familyYearly]?.price, Decimal(string: "17.99"))
        for id in Plan.ID.all {
            XCTAssertEqual(products[id]?.isFamilyShareable, Plan.ID.family.contains(id), id)
        }
        let single = try XCTUnwrap(products[Plan.ID.monthly]?.subscription), family = try XCTUnwrap(products[Plan.ID.familyMonthly]?.subscription)
        XCTAssertEqual(single.subscriptionGroupID, family.subscriptionGroupID, "never paying for both")
        XCTAssertLessThan(family.groupLevel, single.groupLevel, "moving to family is an upgrade, so it starts at once")
        for id in Plan.ID.single + Plan.ID.family {
            let trial = try XCTUnwrap(products[id]?.subscription?.introductoryOffer)
            XCTAssertEqual(trial.paymentMode, .freeTrial)
            XCTAssertEqual(trial.period.unit, .day)
            XCTAssertEqual(trial.period.value, 3)
        }
    }

    /// The trial's length, in the grammar of the language the app is shown in.
    func testTrialLengthInOtherLanguages() {
        XCTAssertEqual(PlanTerms.days(3, language: "en"), "3 days")
        XCTAssertEqual(PlanTerms.days(3, language: "de"), "3 Tage")
        XCTAssertEqual(PlanTerms.days(3, language: "ru"), "3 дня")
        XCTAssertEqual(PlanTerms.days(7, language: "ru"), "7 дней")
    }

    func testNothingBoughtMeansNoFilter() async {
        let plan = plan()
        XCTAssertFalse(plan.isAllowed)
        await plan.refresh()
        XCTAssertFalse(plan.isAllowed)
        XCTAssertNil(plan.productID)
    }

    func testSubscriptionLastsUntilItEnds() async throws {
        // Days pass in seconds, so this one really runs out.
        session.timeRate = .oneRenewalEveryTwoSeconds
        let bought = try await buy(Plan.ID.monthly)
        let plan = plan()
        await plan.refresh()
        XCTAssertTrue(plan.isAllowed)
        XCTAssertEqual(plan.productID, Plan.ID.monthly)
        XCTAssertTrue(self.plan().isAllowed, "known at launch, before the App Store answers")

        try session.disableAutoRenewForTransaction(identifier: UInt(bought.id))
        try await refresh(plan) { $0.productID == nil }
        XCTAssertTrue(plan.isAllowed, "for a day, in case this phone was offline when it renewed")
        await plan.refresh(now: .now + PlanRule.leeway + 60)
        XCTAssertFalse(plan.isAllowed)
    }

    func testRefundEndsItAtOnce() async throws {
        let bought = try await buy(Plan.ID.monthly)
        let plan = plan()
        await plan.refresh()
        XCTAssertTrue(plan.isAllowed)
        try session.refundTransaction(identifier: UInt(bought.id))
        try await refresh(plan) { !$0.isAllowed }
    }

    func testLifetimeOutlastsAndOutranksASubscription() async throws {
        try await buy(Plan.ID.monthly)
        try await buy(Plan.ID.lifetime)
        let plan = plan()
        try await refresh(plan) { $0.productID == Plan.ID.lifetime }
        await plan.refresh(now: .now + 4000 * day)
        XCTAssertTrue(plan.isAllowed)
        XCTAssertEqual(plan.productID, Plan.ID.lifetime)
    }

    func testMovingToTheFamilyPlan() async throws {
        try await buy(Plan.ID.monthly)
        try await buy(Plan.ID.familyYearly)
        let plan = plan()
        try await refresh(plan) { $0.productID == Plan.ID.familyYearly }
        XCTAssertTrue(plan.isAllowed)
        XCTAssertFalse(plan.isShared, "the one who pays can manage it")
    }

    /// The test store can't make a family, so this checks only the order.
    func testOwnPlanComesBeforeTheFamilys() {
        let order = [Plan.rank(Plan.ID.lifetime, shared: false), Plan.rank(Plan.ID.familyMonthly, shared: false),
                     Plan.rank(Plan.ID.yearly, shared: false), Plan.rank(Plan.ID.familyYearly, shared: true)]
        XCTAssertEqual(order, order.sorted(by: >))
        XCTAssertEqual(Set(order).count, order.count)
    }

    func testSetupsPreviewEndsByItself() async {
        let plan = plan(), start = Date()
        plan.startPreview(now: start)
        XCTAssertTrue(plan.isAllowed)
        XCTAssertTrue(plan.needsPurchase, "seeing it work isn't having it")
        await plan.refresh(now: start + PlanRule.preview - 1)
        XCTAssertTrue(plan.isAllowed)
        await plan.refresh(now: start + PlanRule.preview)
        XCTAssertFalse(plan.isAllowed)
        XCTAssertFalse(self.plan().isAllowed, "a relaunch ends it")
        plan.startPreview()
        await plan.endPreview()
        XCTAssertFalse(plan.isAllowed)
    }

    func testOnlyLaunchBuildsNeedAPlan() async throws {
        let info = try XCTUnwrap(Bundle.main.infoDictionary)
        let version = try XCTUnwrap(info["CFBundleShortVersionString"] as? String)
        XCTAssertEqual(info["WDNSPlanRequired"] as? String == "YES", !version.hasPrefix("0."),
                       "WDNS_PLAN_REQUIRED: off in 1.0 gives the paid version away, on in 0.x turns testers' blocking off")
        let plan = Plan(required: false, savedIn: folder)
        await plan.refresh()
        XCTAssertTrue(plan.isAllowed)
    }

    /// Paying from Local DNS used to leave Local DNS on.
    func testBuyingFromLocalDNSSwitchesToTheURLFilter() async throws {
        let before = Settings.load()
        defer { try? before.save() }
        let model = IOSModel()
        model.update { $0.localOnly = true }
        await model.planChanged()
        XCTAssertTrue(model.isLocalOnly, "a renewal with the plan's page closed changes nothing")
        model.showingPlan = true
        await model.planChanged()
        XCTAssertTrue(model.isLocalOnly, "nothing was bought")
        try await buy(Plan.ID.monthly)
        try await refresh(Plan.shared) { $0.productID == Plan.ID.monthly }
        model.showingPlan = true
        await model.planChanged()
        XCTAssertFalse(model.isLocalOnly)
        XCTAssertFalse(model.showingPlan)
    }

    /// Not an assertion: a picture of the store page to look at.
    func testPicture() async throws {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        for style in [UIUserInterfaceStyle.light, .dark] {
            let window = UIWindow(windowScene: scene)
            window.overrideUserInterfaceStyle = style
            window.rootViewController = UIHostingController(rootView: PlanView(useFree: {}, notNow: {}))
            window.makeKeyAndVisible()
            try await Task.sleep(for: .seconds(4))
            let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
            let shot = XCTAttachment(image: image)
            shot.name = style == .dark ? "plan-dark" : "plan-light"
            shot.lifetime = .keepAlways
            add(shot)
            window.isHidden = true
        }
    }
}
