//
//  FilterDataProvider.swift
//  wDNS Network
//
//  Only for "Block internet": drops every flow of an app set to it, and
//  allows everything else.
//

import Foundation
import NetworkExtension
import os
import Security

final class FilterDataProvider: NEFilterDataProvider {
    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        _ = Engine.shared.reload()
        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        apply(settings) { error in
            if let error { log.error("filter settings: \(error.localizedDescription, privacy: .public)") }
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        let snap = Engine.shared.contentFilterSnapshot
        guard snap.enabled, snap.needsContentFilter, let token = flow.sourceAppAuditToken,
              let app = SigningIdentifier.of(auditToken: token), app != Bundles.network
        else { return .allow() }
        // mDNSResponder looks names up on behalf of apps and answers every
        // app from one cache, merging identical lookups. Dropping its lookup
        // for a blocked app failed the same name for every other app, so the
        // app's connections are blocked, not its lookups.
        if let process = flow.sourceProcessAuditToken,
           SigningIdentifier.of(auditToken: process) == "com.apple.mDNSResponder" {
            return .allow()
        }
        if Self.blocks(app, snap.blockedApps) {
            // Logged, so Recently blocked shows why the app can't connect.
            Engine.shared.record(Self.destination(of: flow), app: app, verdict: .blockApp, counts: false)
            return .drop()
        }
        let checksNames = (snap.hostnameBlocking && !Self.blocks(app, snap.alwaysAllowedApps))
            || Self.blocks(app, snap.appsWithBlockedDomains)
        guard checksNames, !Engine.shared.isPaused, let socket = flow as? NEFilterSocketFlow,
              (socket.remoteEndpoint as? NWHostEndpoint)?.port == "443"
        else { return .allow() }
        switch socket.socketProtocol {
        case IPPROTO_TCP:
            // Read the ClientHello in handleOutboundData; nothing inbound.
            return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: 2048)
        case IPPROTO_UDP:
            // QUIC (HTTP/3) encrypts its ClientHello; dropping it makes the
            // app retry over TCP, where the server name is visible.
            return .drop()
        default:
            return .allow()
        }
    }

    /// Blocks an HTTPS connection by the server name in its ClientHello.
    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        switch TLSHello.serverName(readBytes) {
        case .need(let bytes) where offset == 0 && bytes <= TLSHello.maxRecord:
            return NEFilterDataVerdict(passBytes: 0, peekBytes: bytes)
        case .name(let host):
            let app = flow.sourceAppAuditToken.flatMap(SigningIdentifier.of(auditToken:))
            guard Engine.shared.check(host, app: app).blocks else { return .allow() }
            log.info("filter: dropped \(host, privacy: .private) from \(app ?? "?", privacy: .private) by server name")
            return .drop()
        default:
            return .allow()
        }
    }

    /// The host a flow goes to, by name when the system knows it.
    static func destination(of flow: NEFilterFlow) -> String {
        if let socket = flow as? NEFilterSocketFlow {
            if let name = socket.remoteHostname, !name.isEmpty { return name }
            if let endpoint = socket.remoteEndpoint as? NWHostEndpoint { return endpoint.hostname }
        }
        return flow.url?.host() ?? String(localized: "a connection")
    }

    static func blocks(_ identifier: String, _ apps: Set<String>) -> Bool {
        apps.contains { AppRule.covers($0, identifier: identifier) }
    }
}

/// The code signing identifier of the process an audit token names.
