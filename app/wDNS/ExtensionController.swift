//
//  ExtensionController.swift
//  wDNS
//
//  Activation: the system extension, then the DNS proxy configuration, and
//  the content filter only once an app is set to "Block internet".
//  Uninstall removes both configurations, then deactivates.
//

import Foundation
import NetworkExtension
import SystemExtensions

@MainActor
final class ExtensionController: NSObject {
    enum State: Equatable {
        case unknown
        case activating
        /// Waiting for the user in System Settings.
        case needsApproval
        case active
        case failed(String)
    }

    enum ExtensionError: LocalizedError {
        case rebootRequired
        var errorDescription: String? {
            switch self {
            case .rebootRequired:
                String(localized: "Restart your Mac to finish activating wDNS.")
            }
        }
    }

    var onChange: ((State) -> Void)?
    private(set) var state: State = .unknown {
        didSet { onChange?(state) }
    }
    private var pending: CheckedContinuation<Void, Error>?
    /// The request `pending` waits on. A cancelled or superseded request can
    /// still report back later; it mustn't settle or relabel a newer one.
    private var current: ObjectIdentifier?

    /// Submits the activation request; returns once the extension is active.
    func activate() async throws {
        if state == .active { return }
        cancelPending()
        state = .activating
        try await submit(.activationRequest(forExtensionWithIdentifier: Bundles.network, queue: .main))
    }

    /// Aborts any pending approval wait and returns the controller to idle.
    func cancelPending() {
        if state == .activating || state == .needsApproval {
            state = .unknown
        }
        finish(.failure(CancellationError()))
    }

    /// Saved into each configuration. The system pins the extension's code
    /// signature when a configuration is saved and refuses to start an
    /// extension signed differently (a Developer ID build after a
    /// development one, a renewed certificate). A new build number makes
    /// each build's save a real change, so the pin is renewed.
    private static var build: [String: Any] {
        ["build": Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0"]
    }

    func setDNSProxy(enabled: Bool) async throws {
        let manager = NEDNSProxyManager.shared()
        try await manager.loadFromPreferences()
        if !enabled && manager.providerProtocol == nil { return }
        let proto = manager.providerProtocol ?? NEDNSProxyProviderProtocol()
        proto.providerBundleIdentifier = Bundles.network
        proto.providerConfiguration = Self.build
        manager.providerProtocol = proto
        manager.localizedDescription = "wDNS"
        manager.isEnabled = enabled
        try await manager.saveToPreferences()
    }

    func setContentFilter(enabled: Bool) async throws {
        let manager = NEFilterManager.shared()
        try await manager.loadFromPreferences()
        if !enabled && manager.providerConfiguration == nil { return }
        let config = manager.providerConfiguration ?? NEFilterProviderConfiguration()
        config.filterSockets = true
        config.filterPackets = false
        config.filterDataProviderBundleIdentifier = Bundles.network
        config.vendorConfiguration = Self.build
        manager.providerConfiguration = config
        manager.localizedDescription = "wDNS"
        manager.isEnabled = enabled
        try await manager.saveToPreferences()
    }

    func contentFilterConfigured() async -> Bool {
        let manager = NEFilterManager.shared()
        try? await manager.loadFromPreferences()
        return manager.providerConfiguration != nil
    }

    /// Removes both configurations, then deactivates the extension.
    func uninstall() async throws {
        // A configuration that fails to load mustn't skip the deactivation.
        let dns = NEDNSProxyManager.shared()
        if (try? await dns.loadFromPreferences()) != nil { try? await dns.removeFromPreferences() }
        let filter = NEFilterManager.shared()
        if (try? await filter.loadFromPreferences()) != nil, filter.providerConfiguration != nil {
            try? await filter.removeFromPreferences()
        }
        cancelPending()
        try await submit(.deactivationRequest(forExtensionWithIdentifier: Bundles.network, queue: .main))
        state = .unknown
    }

    private func submit(_ request: OSSystemExtensionRequest) async throws {
        try await withCheckedThrowingContinuation { continuation in
            pending = continuation
            current = ObjectIdentifier(request)
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        let waiting = pending
        pending = nil
        current = nil
        waiting?.resume(with: result)
    }
}

extension ExtensionController: OSSystemExtensionRequestDelegate {
    nonisolated func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    /// Runs `body` only for the request still awaited.
    nonisolated private func ifCurrent(_ request: OSSystemExtensionRequest, _ body: @MainActor () -> Void) {
        let id = ObjectIdentifier(request)
        MainActor.assumeIsolated { if id == current { body() } }
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        ifCurrent(request) { self.state = .needsApproval }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        ifCurrent(request) {
            if result == .willCompleteAfterReboot {
                self.state = .failed(ExtensionError.rebootRequired.localizedDescription)
                self.finish(.failure(ExtensionError.rebootRequired))
            } else {
                self.state = .active
                self.finish(.success(()))
            }
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        ifCurrent(request) {
            self.state = .failed(error.localizedDescription)
            self.finish(.failure(error))
        }
    }
}
