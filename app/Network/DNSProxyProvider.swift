//
//  DNSProxyProvider.swift
//  wDNS Network
//
//  Answers blocked names itself and forwards the rest. Every query type,
//  over UDP and TCP, IPv4 and IPv6 alike: the proxy sees DNS messages, not
//  addresses.
//

import Foundation
import NetworkExtension
import os
import SystemConfiguration

final class DNSProxyProvider: NEDNSProxyProvider {
    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        _ = Engine.shared.reload()
        log.info("DNS proxy started")
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        log.info("DNS proxy stopped: \(reason.rawValue)")
        Engine.shared.lookups.save()
        Engine.shared.connections.save()
        completionHandler()
    }

    override func wake() {
        super.wake()
        seen.withLock { $0.at = .distantPast }
        Engine.shared.resetConnections()
    }

    /// Cached default resolver and search domains (refreshed at most every 5 s
    /// instead of calling configd on every read callback).
    private var resolvers: SystemResolvers {
        if let cached = seen.withLock({ s -> SystemResolvers? in
            Date().timeIntervalSince(s.at) < 5 ? s.value : nil
        }) {
            return cached
        }
        let dns = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any]
        let fresh = SystemResolvers(
            defaults: dns?["ServerAddresses"] as? [String] ?? [],
            searchDomains: (dns?["SearchDomains"] as? [String] ?? []) + [dns?["DomainName"] as? String].compactMap { $0 }
        )
        let changed = seen.withLock { s -> Bool in
            let diff = s.value != fresh
            s.value = fresh
            s.at = .now
            return diff
        }
        if changed { log.info("system resolvers updated (\(fresh.defaults.count) defaults)") }
        return fresh
    }
    private let store = SCDynamicStoreCreate(nil, "wDNS" as CFString, nil, nil)
    private let seen = OSAllocatedUnfairLock<(value: SystemResolvers?, at: Date)>(initialState: (nil, .distantPast))
    private let pendingQueries = OSAllocatedUnfairLock<Int>(initialState: 0)
    private static let maxPendingQueries = 512

    private func tryAcquireQuerySlot() -> Bool {
        pendingQueries.withLock { count in
            guard count < Self.maxPendingQueries else { return false }
            count += 1
            return true
        }
    }

    private func releaseQuerySlot() {
        pendingQueries.withLock { count in
            count = max(0, count - 1)
        }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let app = flow.metaData.sourceAppSigningIdentifier
        // Our own upstream lookups (a custom DoH host) go to the system, or they would loop.
        if app == Bundles.network { return false }
        let requester = app.isEmpty ? nil : app
        if let udp = flow as? NEAppProxyUDPFlow {
            udp.open(withLocalEndpoint: nil) { [weak self] error in
                guard error == nil, let self else {
                    udp.closeReadWithError(error)
                    udp.closeWriteWithError(error)
                    return
                }
                self.readDatagrams(udp, app: requester)
            }
            return true
        }
        if let tcp = flow as? NEAppProxyTCPFlow {
            tcp.open(withLocalEndpoint: nil) { [weak self] error in
                guard error == nil, let self else {
                    tcp.closeReadWithError(error)
                    tcp.closeWriteWithError(error)
                    return
                }
                self.readStream(tcp, app: requester, buffer: StreamBuffer(), session: TCPFlowSession(flow: tcp))
            }
            return true
        }
        return false
    }

    private func readDatagrams(_ flow: NEAppProxyUDPFlow, app: String?) {
        flow.readDatagrams { [weak self] datagrams, endpoints, error in
            guard let self, error == nil, let datagrams, let endpoints, !datagrams.isEmpty else {
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }
            let resolvers = self.resolvers
            for (datagram, endpoint) in zip(datagrams, endpoints) {
                guard self.tryAcquireQuerySlot() else {
                    if let sf = DNSMessage.servfail(datagram) {
                        flow.writeDatagrams([sf], sentBy: [endpoint]) { _ in }
                    }
                    continue
                }
                Task { [weak self] in
                    defer { self?.releaseQuerySlot() }
                    let destination = (endpoint as? NWHostEndpoint)?.hostname
                    guard let answer = await Engine.shared.answer(datagram, app: app, resolvers: resolvers, destination: destination) else { return }
                    flow.writeDatagrams([answer], sentBy: [endpoint]) { _ in }
                }
            }
            self.readDatagrams(flow, app: app)
        }
    }

    /// DNS over TCP: each message has a two-byte length before it (RFC 1035 4.2.2).
    private func readStream(_ flow: NEAppProxyTCPFlow, app: String?, buffer: StreamBuffer, session: TCPFlowSession) {
        flow.readData { [weak self] data, error in
            guard let self, error == nil, let data, !data.isEmpty else {
                session.finishRead(error: error)
                return
            }
            let resolvers = self.resolvers
            let destination = (flow.remoteEndpoint as? NWHostEndpoint)?.hostname
            for message in buffer.append(data) {
                guard self.tryAcquireQuerySlot() else {
                    session.startQuery()
                    session.finishQuery(answer: DNSMessage.servfail(message))
                    continue
                }
                session.startQuery()
                Task { [weak self] in
                    defer { self?.releaseQuerySlot() }
                    let answer = await Engine.shared.answer(message, app: app, resolvers: resolvers, destination: destination)
                    session.finishQuery(answer: answer)
                }
            }
            self.readStream(flow, app: app, buffer: buffer, session: session)
        }
    }
}

/// Serializes writes on one NEAppProxyTCPFlow and defers closing the write side
/// until in-flight queries finish (so a client half-close doesn't drop replies).
private final class TCPFlowSession: @unchecked Sendable {
    private struct State {
        var pendingQueries = 0
        var readClosed = false
        var writeClosed = false
        var writing = false
        var queue: [Data] = []
    }

    private let flow: NEAppProxyTCPFlow
    private let state = OSAllocatedUnfairLock(initialState: State())

    init(flow: NEAppProxyTCPFlow) { self.flow = flow }

    func startQuery() {
        state.withLock { $0.pendingQueries += 1 }
    }

    func finishQuery(answer: Data?) {
        var framed: Data?
        if let answer, answer.count <= Int(UInt16.max) {
            var data = Data([UInt8(answer.count >> 8), UInt8(answer.count & 0xff)])
            data.append(answer)
            framed = data
        }
        enum Action { case none, write(Data), closeWrite }
        let action: Action = state.withLock { s in
            s.pendingQueries -= 1
            if let framed, !s.writeClosed {
                if !s.writing {
                    s.writing = true
                    return .write(framed)
                }
                s.queue.append(framed)
                return .none
            }
            if s.readClosed && s.pendingQueries == 0 && !s.writing && s.queue.isEmpty && !s.writeClosed {
                s.writeClosed = true
                return .closeWrite
            }
            return .none
        }
        switch action {
        case .none: break
        case .write(let data): write(data)
        case .closeWrite: flow.closeWriteWithError(nil)
        }
    }

    func finishRead(error: Error?) {
        flow.closeReadWithError(nil)
        let shouldCloseWrite: Bool = state.withLock { s in
            s.readClosed = true
            guard !s.writeClosed else { return false }
            if error != nil || (s.pendingQueries == 0 && !s.writing && s.queue.isEmpty) {
                s.writeClosed = true
                s.queue.removeAll()
                return true
            }
            return false
        }
        if shouldCloseWrite { flow.closeWriteWithError(nil) }
    }

    private func write(_ data: Data) {
        flow.write(data) { [self] error in
            enum Next { case none, write(Data), closeWrite }
            let next: Next = state.withLock { s in
                if error != nil {
                    s.writing = false
                    s.queue.removeAll()
                    if !s.writeClosed {
                        s.writeClosed = true
                        return .closeWrite
                    }
                    return .none
                }
                if !s.queue.isEmpty {
                    return .write(s.queue.removeFirst())
                }
                s.writing = false
                if s.readClosed && s.pendingQueries == 0 && !s.writeClosed {
                    s.writeClosed = true
                    return .closeWrite
                }
                return .none
            }
            switch next {
            case .none: break
            case .write(let more): write(more)
            case .closeWrite: flow.closeWriteWithError(nil)
            }
        }
    }
}

/// Splits a TCP stream into length-prefixed DNS messages.
final class StreamBuffer: @unchecked Sendable {
    static let maxBytes = 65_537
    private var bytes = [UInt8]()
    private var offset = 0

    func append(_ data: Data) -> [Data] {
        // Guard against unbounded single-chunk abuse while permitting coalesced complete frames.
        guard data.count <= Self.maxBytes * 4 else {
            bytes.removeAll()
            offset = 0
            return []
        }
        bytes.append(contentsOf: data)
        var messages = [Data]()
        while bytes.count - offset >= 2 {
            let length = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
            let end = offset + 2 + length
            guard bytes.count >= end else { break }
            if length > 0 { messages.append(Data(bytes[offset + 2..<end])) }
            offset = end
        }
        if offset == bytes.count {
            bytes.removeAll(keepingCapacity: bytes.count <= 4096)
            offset = 0
        } else if offset > 0 {
            bytes.removeFirst(offset)
            offset = 0
        }
        // Enforce single-message limit only on any remaining unparsed partial frame.
        if bytes.count > Self.maxBytes {
            bytes.removeAll()
            offset = 0
        }
        return messages
    }
}
