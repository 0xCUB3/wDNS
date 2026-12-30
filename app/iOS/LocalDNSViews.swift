//
//  LocalDNSViews.swift
//  wDNS (iOS)
//

import NetworkExtension
import SwiftUI

/// The free version or the paid version, and the free version's DNS provider.
struct BlockingScreen: View {
    @Environment(IOSModel.self) private var model
    @State private var confirmingEnable = false
    @State private var enteringCustom = false
    @State private var customURL = ""

    private enum ResolverChoice: Hashable { case cloudflare, quad9, google, controlD, custom }

    private var choice: ResolverChoice {
        if enteringCustom { return .custom }
        switch model.settings.resolver {
        case .quad9: return .quad9
        case .custom(let url) where url == Resolver.google.dohURL: return .google
        case .custom(let url) where url == Resolver.controlD.dohURL: return .controlD
        case .custom: return .custom
        default: return .cloudflare
        }
    }

    private func choose(_ next: ResolverChoice) {
        enteringCustom = false
        switch next {
        case .cloudflare: Task { await model.setResolver(.cloudflare) }
        case .quad9: Task { await model.setResolver(.quad9) }
        case .google: Task { await model.setResolver(.google) }
        case .controlD: Task { await model.setResolver(.controlD) }
        case .custom:
            if let url = parsedCustomURL {
                Task { await model.setResolver(.custom(url)) }
            } else {
                enteringCustom = true
            }
        }
    }

    private var parsedCustomURL: URL? {
        let trimmed = customURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), url.scheme == "https", url.host() != nil else { return nil }
        return url
    }

    private func saveCustom() {
        guard let url = parsedCustomURL else {
            model.message = String(localized: "Enter an https:// DNS-over-HTTPS address.")
            return
        }
        enteringCustom = false
        Task { await model.setResolver(.custom(url)) }
    }

    var body: some View {
        Form {
            Section {
                LevelRows(enhanced: model.isLocalOnly ? false : Plan.shared.isAllowed ? true : nil) { enhanced in
                    Setup.shared.choseMethod()
                    if enhanced {
                        // Asked here, so Turn On never brings up the price later.
                        if !Plan.shared.isAllowed { model.showingPlan = true }
                        else if model.isLocalOnly { Task { await model.setLocalOnly(false) } }
                    } else if !model.isLocalOnly { confirmingEnable = true }
                }
                .disabled(model.working != nil || model.isPaused)
                if model.isPaused { Text("Resume or turn off wDNS before switching.") }
                if let working = model.working {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text(working).font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }

            Section {
                NavigationLink(FreeAndWhy.title) { Form { FreeAndWhy() }.readableIPadContentWidth().navigationTitle(FreeAndWhy.title).navigationBarTitleDisplayMode(.inline) }
            }

            if model.isLocalOnly {
                Section {
                    Picker("DNS Provider", selection: Binding(get: { choice }, set: choose)) {
                        Text("Cloudflare (1.1.1.1)").tag(ResolverChoice.cloudflare)
                        Text("Quad9 (9.9.9.9)").tag(ResolverChoice.quad9)
                        Text("Google (8.8.8.8)").tag(ResolverChoice.google)
                        Text("Control D").tag(ResolverChoice.controlD)
                        Divider()
                        Text("Custom DNS over HTTPS…").tag(ResolverChoice.custom)
                    }
                    if choice == .custom {
                        HStack {
                            TextField("https://dns.example/dns-query", text: $customURL)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .keyboardType(.URL)
                                .onSubmit(saveCustom)
                            Button("Use", action: saveCustom)
                                .disabled(parsedCustomURL == nil)
                        }
                    }
                    if model.phase != .off { LabeledContent("Status", value: LocalDNS.statusName(model.localVPNStatus)) }
                    if let record = model.localRecord {
                        LabeledContent("Domains") {
                            VStack(alignment: .trailing, spacing: 2) {
                                Text(record.domains.formatted()).monospacedDigit()
                                Text("Updated \(record.date.formatted(.relative(presentation: .named)))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
        .readableIPadContentWidth()
        .navigationTitle("Blocking")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            if case .custom(let url) = model.settings.resolver,
               url != Resolver.google.dohURL,
               url != Resolver.controlD.dohURL {
                customURL = url.absoluteString
            }
        }
        .alert("Use the Free Version?", isPresented: $confirmingEnable) {
            Button("Cancel", role: .cancel) {}
            Button("Switch") {
                Task { await model.setLocalOnly(true) }
            }
        } message: {
            Text("iOS will ask to add a VPN. It’s how wDNS checks site names on your \(UIDevice.current.model), and there’s no VPN server. It replaces any other VPN or Private Relay.")
        }
    }

}
