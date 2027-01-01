//
//  SetupScreen.swift
//  wDNS (iOS)
//
//  First run: what it does, the button to tap in iOS's prompt, then proof it works.
//  The filter is built while the user reads, so iOS asks right away.
//

import SwiftUI

struct SetupScreen: View {
    @Environment(IOSModel.self) private var model
    @Binding var started: Bool
    var finish: () -> Void

    private enum Step: Hashable { case plan, permission, test }
    @State private var path: [Step] = []
    @State private var gate = SetupGate()
    @State private var problem: String?
    /// Set up the free version instead of the paid version.
    @State private var free = false
    @State private var passed: Bool?
    @State private var price: String?
    @State private var monthly: PlanTerms.Monthly?
    @State private var hasLocalProfile = false
    @State private var activationTask: Task<Void, Never>?

    var body: some View {
        NavigationStack(path: $path) {
            welcome.navigationDestination(for: Step.self) { step in
                switch step {
                case .plan: plan
                case .permission: permission
                case .test: test
                }
            }
        }
    }

    // MARK: Pages

    private var welcome: some View {
        SetupPage(centered: true) {
            VStack(spacing: 18) {
                Text("Block Ads Across Your Device").font(.title.weight(.bold))
                    .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                VersionExplainer()
            }
            .padding(.vertical, 8)
        } buttons: {
            Group {
                VStack(spacing: 8) {
                    primary(verbatim: "wDNS+") { begin(free: false) }
                    Text(price ?? monthly.map { String(localized: "\($0.amount) \($0.period)") } ?? String(localized: "Paid"))
                        .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                }
                if Plan.hasFree {
                    VStack(spacing: 8) {
                        other(verbatim: "wDNS") { begin(free: true) }
                        Text("Free").font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
            // Not while a filter is being built (Back from the next page).
            .disabled(model.working != nil || gate.busy)
            setUpLater
        }
        .toolbar(.hidden, for: .navigationBar)
        // Said up front, though it's asked for only after the test.
        .task {
            monthly = await PlanTerms.monthly()
            if Plan.shared.needsPurchase { price = await PlanTerms.upFront() }
        }
    }

    private func begin(free: Bool) {
        self.free = free
        gate = SetupGate()
        problem = nil
        passed = nil
        started = true
        path = [.permission]
    }

    private var plan: some View {
        PlanView(useFree: Plan.hasFree ? switchToFree : nil, notNow: stopTrying)
        .navigationBarBackButtonHidden().toolbar(.hidden, for: .navigationBar)
        .onChange(of: Plan.shared.needsPurchase) { _, needed in if !needed { finish() } }
    }

    private func stopTrying() {
        activationTask?.cancel()
        activationTask = nil
        finish()
        Task { await model.endPreview() }
    }

    /// From the end of the test, or the plan's page.
    private func switchToFree() {
        activationTask?.cancel()
        activationTask = nil
        Task {
            await model.endPreview()
            begin(free: true)
        }
    }

    private var permission: some View {
        SetupPage(centered: true) {
            VStack(spacing: 24) {
                if let trouble {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 48, weight: .semibold))
                        .foregroundStyle(Tone.orange.color)
                        .accessibilityHidden(true)
                    Text(gate.conflict ? "Another App Is in the Way" : "Couldn’t Turn On wDNS")
                        .font(.largeTitle.weight(.bold)).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                    Text(trouble)
                        .font(.body).foregroundStyle(.secondary).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                } else {
                    if free && hasLocalProfile {
                        Text(verbatim: "wDNS")
                            .font(.largeTitle.weight(.bold)).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(free ? "iOS Will Ask to Add a VPN" : "iOS Will Ask You to Allow wDNS")
                            .font(.largeTitle.weight(.bold)).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                    }
                    if !free || !hasLocalProfile { AllowPicture() }
                    // Why, what it can see, and what changes: iOS's own prompt sounds alarming.
                    VStack(alignment: .leading, spacing: 14) {
                        if free {
                            IconRow("iphone", "It’s how iOS lets wDNS check site names on your \(UIDevice.current.model).")
                            IconRow("eye.slash.fill", "There’s no VPN server. Your pages and passwords don’t go through it.")
                            IconRow("arrow.left.arrow.right", "It replaces any other VPN or Private Relay while it’s on.")
                        } else {
                            IconRow("checkmark.shield.fill", "This isn’t a VPN. It works with Private Relay and VPNs.")
                            IconRow("gearshape.fill", "If Settings opens to VPN & Device Management, there’s nothing to change. Just come back.")
                        }
                    }
                }
            }
        } buttons: {
            if gate.conflict || (problem != nil && !gate.filterReady) {
                primary("Try Again") { Task { await prepare() } }.disabled(gate.busy)
                // Goes by the site's name, so it doesn't need Apple's relay.
                if gate.conflict, Plan.hasFree { other("Use Free Version", action: switchToFree) }
            } else {
                Button {
                    activationTask?.cancel()
                    activationTask = Task { await turnOn() }
                } label: {
                    Group {
                        if gate.canAsk && model.working == nil { Text("Continue").fontWeight(.semibold) }
                        else {
                            HStack(spacing: 10) {
                                ProgressView().controlSize(.small)
                                Text(model.working ?? String(localized: "Preparing your filter…")).fontWeight(.semibold)
                                    .lineLimit(1).minimumScaleFactor(0.7)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity)
                }
                .glassButtonStyleCompat(prominent: true).controlSize(.large)
                .disabled(!gate.canAsk || model.working != nil)
            }
            setUpLater
        }
        .navigationBarTitleDisplayMode(.inline)
        // Again when it switches to the free version from here.
        .task(id: free) {
            if free { hasLocalProfile = await LocalDNS.hasProfile() }
            // Let the page finish sliding in before the heavy work.
            do { try await Task.sleep(for: .milliseconds(450)) } catch { return }
            // Its own task: going Back mustn't cancel the download.
            Task { await prepare() }
        }
    }

    private var test: some View {
        SetupPage(centered: true) {
            LiveTestView(source: model.liveTest, trying: trying, passed: $passed)
        } buttons: {
            if trying {
                // Never on to paying when the test didn't work.
                if passed != false {
                    VStack(spacing: 8) {
                        primary("Choose a Plan") { path.append(.plan) }.disabled(passed == nil)
                        if let price { Text(price).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center) }
                    }
                }
                if Plan.hasFree { other("Use Free Version", action: switchToFree) } else { other("Turn Off", action: stopTrying) }
            } else { primary("Done", action: finish) }
        }
        .navigationBarBackButtonHidden().toolbar(.hidden, for: .navigationBar)
    }

    private var trying: Bool { !free && Plan.shared.needsPurchase }

    private var trouble: String? {
        gate.conflict ? SharedCopy.relayConflict : problem
    }

    private var setUpLater: some View {
        Button("Set Up Later") {
            activationTask?.cancel()
            activationTask = nil
            finish()
        }
        .font(.body)
        .frame(maxWidth: .infinity).padding(.top, 4)
    }

    private func primary(_ title: LocalizedStringKey, action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(title).fontWeight(.semibold).frame(maxWidth: .infinity) }
            .glassButtonStyleCompat(prominent: true).controlSize(.large)
    }

    private func primary(verbatim title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(verbatim: title).fontWeight(.semibold).frame(maxWidth: .infinity) }
            .glassButtonStyleCompat(prominent: true).controlSize(.large)
    }

    /// As big as the primary one: it's a choice, not a way out.
    private func other(_ title: LocalizedStringKey, action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(title).fontWeight(.semibold).frame(maxWidth: .infinity) }
            .glassButtonStyleCompat().controlSize(.large)
    }

    private func other(verbatim title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(verbatim: title).fontWeight(.semibold).frame(maxWidth: .infinity) }
            .glassButtonStyleCompat().controlSize(.large)
    }

    // MARK: Work

    /// Builds the filter and looks for a conflict at the same time.
    private func prepare() async {
        guard !gate.busy, !gate.canAsk else { return }
        gate = SetupGate(busy: true)
        problem = nil
        // The version picked on the first page, whatever was chosen before.
        if model.isLocalOnly != free { await model.setLocalOnly(free) }
        async let conflict = RelayCheck.probe(controlHost: Server.pir?.host() ?? "pir.wdns.app")
        async let failure = model.prepareFilter()
        gate.conflict = await conflict && !model.isLocalOnly
        gate.checkedConflicts = true
        problem = await failure
        gate.filterReady = problem == nil
        gate.busy = false
    }

    private func turnOn() async {
        guard gate.canAsk else { return }
        problem = nil
        if trying { Plan.shared.startPreview() }
        let ok = await model.apply(allowInstall: true, recreate: true, reusePrepared: true)
        guard !Task.isCancelled else { return }
        if ok {
            path.append(.test)
        } else {
            // Shown here: the app's own alert can't appear over setup.
            problem = model.message ?? String(localized: "iOS couldn’t turn on the filter. Try again.")
            model.message = nil
        }
    }
}

/// One page of setup: scrolls if it must, with its buttons at the bottom.
private struct SetupPage<Content: View, Buttons: View>: View {
    var centered = false
    @ViewBuilder var content: Content
    @ViewBuilder var buttons: Buttons
    @State private var height: CGFloat = 0
    @State private var typing = false

    var body: some View {
        ScrollView {
            content.padding(.horizontal, 24).padding(.vertical, centered ? 0 : 20)
                .frame(maxWidth: 560).frame(maxWidth: .infinity)
                .frame(minHeight: centered ? height : nil)
        }
        .scrollBounceBehavior(.basedOnSize)
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height = $0 }
        .safeAreaInset(edge: .bottom) {
            // Out of the way of what's being typed.
            if !typing { VStack(spacing: 14) { buttons }.padding(.horizontal, 24).padding(.vertical, 12).frame(maxWidth: 560).frame(maxWidth: .infinity)
                .background(Color(uiColor: .systemGroupedBackground)) }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillShowNotification)) { _ in typing = true }
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { _ in typing = false }
        .background(Color(uiColor: .systemGroupedBackground))
    }
}
