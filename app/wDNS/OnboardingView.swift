//
//  OnboardingView.swift
//  wDNS
//
//  First run: what it does, the approval macOS needs, then proof it works.
//

import SwiftUI

struct OnboardingView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Binding var started: Bool
    var finish: () -> Void

    private enum Step { case welcome, turningOn, test }
    @State private var step = Step.welcome
    @State private var problem: String?
    @State private var choosingPlan = false
    @State private var askingVPN = false
    @State private var passed: Bool?
    @State private var price: String?
    @State private var monthly: PlanTerms.Monthly?
    @State private var activationTask: Task<Void, Never>?

    var body: some View {
        VStack(spacing: 20) {
            switch step {
            case .welcome: welcome
            case .turningOn: turningOn
            case .test: test
            }
        }
        .padding(28)
        .frame(width: 470)
        .animation(.snappy, value: step)
    }

    @ViewBuilder private var welcome: some View {
        Text("Fewer Ads on Your Mac").font(.title2.weight(.bold))
        if let problem {
            Label(problem, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(Tone.orange.color)
        }
        if #available(macOS 26.0, *) {
            VersionExplainer()
            VStack(spacing: 8) {
                HStack(alignment: .top, spacing: 12) {
                    VStack(spacing: 6) {
                        Button { startTurnOn(.local) } label: { Text("Block Ad Sites").frame(maxWidth: .infinity) }
                        Text("Free").font(.footnote).foregroundStyle(.secondary)
                    }
                    VStack(spacing: 6) {
                        Button { askingVPN = true } label: {
                            Text("Block More Ads").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .confirmationDialog("Do you use a VPN or Private Relay?", isPresented: $askingVPN) {
                            Button("Yes") { startTurnOn(.urlFilterOnly) }
                            Button("No") { startTurnOn(.localAndURLPaths) }
                            Button("Cancel", role: .cancel) {}
                        } message: {
                            Text("With a VPN, Activity and app rules are off.")
                        }
                        Text(price ?? monthly.map { String(localized: "\($0.amount) \($0.period)") } ?? String(localized: "Paid"))
                            .font(.footnote).foregroundStyle(.secondary)
                            .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .controlSize(.large)
            }
            .task {
                monthly = await PlanTerms.monthly()
                if Plan.shared.needsPurchase { price = await PlanTerms.upFront() }
            }
        } else {
            // The paid version needs macOS 26, so there's nothing to compare.
            VersionExplainer(initial: .free, interactive: false, showVPNRow: false)
            Button { startTurnOn(.local) } label: { Text("Block Ad Sites").frame(maxWidth: .infinity) }
                .buttonStyle(.borderedProminent).controlSize(.large)
        }
        Button("Set Up Later") { done() }.buttonStyle(.link).keyboardShortcut(.cancelAction)
    }

    @ViewBuilder private var test: some View {
        LiveTestView(source: model.liveTest, trying: trying, passed: $passed)
        if trying, #available(macOS 26.0, *) {
            HStack(spacing: 12) {
                Button { Task { await useFree() } } label: { Text("Use Free Version").frame(maxWidth: .infinity) }
                // Never on to paying when the test didn't work.
                if passed != false {
                    Button { choosingPlan = true } label: { Text("Choose a Plan").frame(maxWidth: .infinity) }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(passed == nil)
                }
            }
            .controlSize(.large)
            .sheet(isPresented: $choosingPlan) {
                PlanView(useFree: { choosingPlan = false; Task { await useFree() } }, notNow: { choosingPlan = false })
                    .frame(width: 440, height: 640)
            }
            if passed != false, let price { Text(price).font(.footnote).foregroundStyle(.secondary) }
        } else {
            Button("Done") { done() }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
        }
    }

    private var trying: Bool { model.filterMethod != .local && Plan.shared.needsPurchase }

    private func useFree() async {
        await Plan.shared.endPreview()
        await turnOn(.local)
    }

    @ViewBuilder private var turningOn: some View {
        if model.extensionState == .needsApproval {
            Text("Allow wDNS in System Settings").font(.title2.weight(.bold))
            ExtensionPicture()
            Text("Turn on wDNS, then click Done").font(.callout).foregroundStyle(.secondary)
        } else {
            ProgressView().controlSize(.large).padding(.top, 8)
            Text(model.working ?? String(localized: "Turning on…")).font(.title3.weight(.semibold))
            Text("If macOS asks to add a DNS proxy, click Allow.").font(.callout).foregroundStyle(.secondary)
        }
        HStack {
            Button("Finish Later") { done() }
            Spacer()
            if model.extensionState == .needsApproval {
                Button("Open System Settings") { NSWorkspace.shared.open(AppModel.extensionSettings) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    private func startTurnOn(_ method: FilterMethod) {
        activationTask?.cancel()
        activationTask = Task { await turnOn(method) }
    }

    private func turnOn(_ method: FilterMethod) async {
        started = true
        problem = nil
        passed = nil
        if method != .local, Plan.shared.needsPurchase { Plan.shared.startPreview() }
        // The version picked here, whatever was chosen before.
        model.setFilterMethod(method)
        if !model.isURLFilterOnly { step = .turningOn }
        await model.setEnabled(true)
        guard !Task.isCancelled else { return }
        if model.settings.enabled {
            step = .test
        } else {
            // Shown here: the window's own alert can't appear over setup.
            problem = model.message ?? String(localized: "wDNS isn’t on yet. Try again.")
            model.message = nil
            step = .welcome
        }
    }

    private func done() {
        activationTask?.cancel()
        activationTask = nil
        if step == .turningOn { model.cancelTurningOn() }
        if trying { Task { await model.endPreview() } }
        finish()
        dismiss()
    }
}
