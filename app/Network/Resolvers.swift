//
//  Resolvers.swift
//  wDNS Network
//
//  DNS over HTTPS (RFC 8484), DNS over TLS (RFC 7858) and plain DNS.
//

import Foundation
import Network
import os

struct ResolverError: LocalizedError {
    let errorDescription: String?
}

/// HTTP/2 POSTs of the raw DNS message. URLSession negotiates HTTP/2 over TLS.
final class DoHResolver: @unchecked Sendable {
    private struct State {
        var endpoint: URL?
        var session: URLSession = DoHResolver.makeSession()
    }
    private let lock = OSAllocatedUnfairLock<State>(initialState: State())

    private static func makeSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 2.5
        config.waitsForConnectivity = false
        config.httpMaximumConnectionsPerHost = 4
        config.urlCache = nil
        return URLSession(configuration: config)
    }

    var endpoint: URL? {
        get { lock.withLock { $0.endpoint } }
        set { lock.withLock { $0.endpoint = newValue } }
    }

    func reset() {
        let old = lock.withLock { s -> URLSession in
            let prev = s.session
            s.session = Self.makeSession()
            return prev
        }
        old.finishTasksAndInvalidate()
    }

    func resolve(_ query: Data) async throws -> Data {
        let (endpoint, session) = lock.withLock { ($0.endpoint, $0.session) }
        guard let endpoint, query.count >= 12 else { throw ResolverError(errorDescription: "no DoH endpoint") }
        // RFC 8484 4.1: ID 0 keeps responses cacheable; the original goes back on the answer.
        let body = DoHWire.zeroID(query)
        do {
            return try await send(body, query: query, to: endpoint, using: session)
        } catch {
            guard !Task.isCancelled, let backup = DoHWire.secondary(for: endpoint) else { throw error }
            return try await send(body, query: query, to: backup, using: session)
        }
    }

    private func send(_ body: Data, query: Data, to endpoint: URL, using session: URLSession) async throws -> Data {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        request.httpBody = body
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200,
              DoHWire.accepts(data, query: query, from: endpoint) else {
            throw ResolverError(errorDescription: "DoH answered \((response as? HTTPURLResponse)?.statusCode ?? 0)")
        }
        return DoHWire.restoreID(data, from: query)
    }
}

/// Plain DNS over UDP with multi-server failover and automatic TCP retry on TC=1.
enum PlainResolver {
    static func resolve(_ query: Data, servers: [String], port: UInt16 = 53) async -> Data? {
        guard let port = NWEndpoint.Port(rawValue: port) else { return nil }
        for server in servers {
            if let data = await udpOnce(query, host: server, port: port) {
                // Retry over TCP if truncated (TC bit set in byte 2, bit 1).
                if data.count >= 12, data[data.startIndex + 2] & 0x02 != 0,
                   let tcp = await tcpOnce(query, host: server, port: port) {
                    return tcp
                }
                return data
            }
        }
        return nil
    }

    private static func udpOnce(_ query: Data, host: String, port: NWEndpoint.Port) async -> Data? {
        let connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: .udp)
        return await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
            let once = OSAllocatedUnfairLock(initialState: false)
            let finish: @Sendable (Data?) -> Void = { data in
                guard once.withLock({ let f = !$0; $0 = true; return f }) else { return }
                connection.cancel()
                continuation.resume(returning: data)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: query, completion: .contentProcessed { if $0 != nil { finish(nil) } })
                    connection.receiveMessage { data, _, _, _ in finish(data) }
                case .failed, .cancelled: finish(nil)
                default: break
                }
            }
            connection.start(queue: .global())
            DispatchQueue.global().asyncAfter(deadline: .now() + 2.0) { finish(nil) }
        }
    }

    private static func tcpOnce(_ query: Data, host: String, port: NWEndpoint.Port) async -> Data? {
        let connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: .tcp)
        let framed = Data([UInt8(query.count >> 8), UInt8(query.count & 0xff)]) + query
        return await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
            let once = OSAllocatedUnfairLock(initialState: false)
            let finish: @Sendable (Data?) -> Void = { data in
                guard once.withLock({ let f = !$0; $0 = true; return f }) else { return }
                connection.cancel()
                continuation.resume(returning: data)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: framed, completion: .contentProcessed { if $0 != nil { finish(nil) } })
                    connection.receive(minimumIncompleteLength: 2, maximumLength: 2) { header, _, _, error in
                        guard let header, header.count == 2, error == nil else { return finish(nil) }
                        let len = Int(header[header.startIndex]) << 8 | Int(header[header.startIndex + 1])
                        guard len >= 12, len <= 65_535 else { return finish(nil) }
                        connection.receive(minimumIncompleteLength: len, maximumLength: len) { body, _, _, _ in
                            finish(body?.count == len ? body : nil)
                        }
                    }
                case .failed, .cancelled: finish(nil)
                default: break
                }
            }
            connection.start(queue: .global())
            DispatchQueue.global().asyncAfter(deadline: .now() + 2.5) { finish(nil) }
        }
    }
}

/// DNS over TLS (RFC 7858): keeps a persistent, pipelined TLS connection open
/// (closed after 30 s idle) with ID-matched concurrent responses, avoiding a
/// full TCP + TLS handshake on every query.
final class DoTResolver: @unchecked Sendable {
    private struct Pool {
        var server: ServerAddress?
        var conn: NWConnection?
        var nextID: UInt16 = 1
        var pending: [UInt16: (conn: NWConnection, origID: (UInt8, UInt8), finish: @Sendable (Result<Data, Error>) -> Void)] = [:]
        var lastUsed: Date = .distantPast
    }
    private let lock = OSAllocatedUnfairLock(initialState: Pool())
    private let queue = DispatchQueue(label: "wDNS.dot")

    var server: ServerAddress? {
        get { lock.withLock { $0.server } }
        set {
            guard lock.withLock({ let diff = $0.server != newValue; $0.server = newValue; return diff }) else { return }
            reset("DNS over TLS server changed")
        }
    }

    func reset(_ reason: String = "DNS over TLS reset") {
        let old = lock.withLock { p -> ([NWConnection], [@Sendable (Result<Data, Error>) -> Void]) in
            var conns = p.pending.values.map(\.conn)
            if let c = p.conn { conns.append(c); p.conn = nil }
            let f = p.pending.values.map(\.finish); p.pending.removeAll()
            return (conns, f)
        }
        old.0.forEach { $0.cancel() }
        let err = ResolverError(errorDescription: reason)
        for f in old.1 { f(.failure(err)) }
    }

    func resolve(_ query: Data) async throws -> Data {
        do { return try await sendOnce(query) }
        catch {
            guard !Task.isCancelled else { throw error }
            return try await sendOnce(query)
        }
    }

    private func sendOnce(_ query: Data) async throws -> Data {
        guard query.count >= 12 else { throw ResolverError(errorDescription: "short query") }
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            let once = OSAllocatedUnfairLock(initialState: false)
            let finish: @Sendable (Result<Data, Error>) -> Void = { result in
                guard once.withLock({ let f = !$0; $0 = true; return f }) else { return }
                continuation.resume(with: result)
            }
            let prep: Result<(NWConnection, UInt16, Data, Bool), Error> = lock.withLock { p in
                guard let server = p.server, let port = NWEndpoint.Port(rawValue: server.port) else {
                    return .failure(ResolverError(errorDescription: "no DNS over TLS server"))
                }
                if Date().timeIntervalSince(p.lastUsed) > 25, let stale = p.conn {
                    stale.cancel()
                    p.conn = nil
                }
                var started = false
                let conn: NWConnection
                if let existing = p.conn {
                    conn = existing
                } else {
                    conn = NWConnection(host: NWEndpoint.Host(server.host), port: port, using: .tls)
                    p.conn = conn
                    started = true
                }
                guard p.pending.count < 512 else {
                    return .failure(ResolverError(errorDescription: "DNS over TLS busy"))
                }
                p.lastUsed = .now
                var wireID = p.nextID
                var attempts = 0
                while p.pending[wireID] != nil && attempts < 65_536 {
                    wireID &+= 1
                    attempts += 1
                }
                guard p.pending[wireID] == nil else {
                    return .failure(ResolverError(errorDescription: "DNS over TLS IDs exhausted"))
                }
                p.nextID = wireID &+ 1
                var body = query
                let orig = (body[body.startIndex], body[body.startIndex + 1])
                body[body.startIndex] = UInt8(wireID >> 8)
                body[body.startIndex + 1] = UInt8(wireID & 0xff)
                p.pending[wireID] = (conn, orig, finish)
                let framed = Data([UInt8(body.count >> 8), UInt8(body.count & 0xff)]) + body
                return .success((conn, wireID, framed, started))
            }
            switch prep {
            case .failure(let err):
                finish(.failure(err))
            case .success(let (conn, wireID, framed, started)):
                if started {
                    conn.stateUpdateHandler = { [weak self] state in
                        switch state {
                        case .ready: self?.readLoop(conn)
                        case .failed(let e): self?.failConnection(conn, error: e)
                        case .cancelled: self?.failConnection(conn, error: ResolverError(errorDescription: "DNS over TLS closed"))
                        default: break
                        }
                    }
                    conn.start(queue: queue)
                }
                conn.send(content: framed, completion: .contentProcessed { [weak self] error in
                    if let error { self?.failConnection(conn, error: error) }
                })
                queue.asyncAfter(deadline: .now() + 2.5) { [weak self] in
                    guard let self else { return }
                    let (cb, orphan) = self.lock.withLock { p -> ((@Sendable (Result<Data, Error>) -> Void)?, Bool) in
                        guard let entry = p.pending.removeValue(forKey: wireID) else { return (nil, false) }
                        if p.conn === conn { p.conn = nil }
                        return (entry.finish, !p.pending.values.contains { $0.conn === conn })
                    }
                    if orphan { conn.cancel() }
                    cb?(.failure(ResolverError(errorDescription: "DNS over TLS timed out")))
                }
            }
        }
    }

    private func readLoop(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { [weak self] header, _, _, error in
            guard let self, let header, header.count == 2, error == nil else {
                self?.failConnection(conn, error: error ?? ResolverError(errorDescription: "DNS over TLS closed"))
                return
            }
            let len = Int(header[header.startIndex]) << 8 | Int(header[header.startIndex + 1])
            guard len >= 12, len <= 65_535 else {
                self.failConnection(conn, error: ResolverError(errorDescription: "invalid DNS over TLS frame"))
                return
            }
            conn.receive(minimumIncompleteLength: len, maximumLength: len) { [weak self] body, _, _, error in
                guard let self, let body, body.count == len, error == nil else {
                    self?.failConnection(conn, error: error ?? ResolverError(errorDescription: "short DNS over TLS answer"))
                    return
                }
                let wireID = UInt16(body[body.startIndex]) << 8 | UInt16(body[body.startIndex + 1])
                let (match, orphan) = self.lock.withLock { p -> (((UInt8, UInt8), @Sendable (Result<Data, Error>) -> Void)?, Bool) in
                    if p.conn === conn { p.lastUsed = .now }
                    let m = p.pending.removeValue(forKey: wireID).map { ($0.origID, $0.finish) }
                    return (m, p.conn !== conn && !p.pending.values.contains { $0.conn === conn })
                }
                if let (orig, finish) = match {
                    var answer = body
                    answer[answer.startIndex] = orig.0
                    answer[answer.startIndex + 1] = orig.1
                    finish(.success(answer))
                }
                if orphan { conn.cancel(); return }
                self.readLoop(conn)
            }
        }
    }

    private func failConnection(_ conn: NWConnection, error: Error) {
        let callbacks = lock.withLock { p -> [@Sendable (Result<Data, Error>) -> Void] in
            if p.conn === conn { p.conn = nil }
            let ids = p.pending.compactMap { $0.value.conn === conn ? $0.key : nil }
            return ids.compactMap { p.pending.removeValue(forKey: $0)?.finish }
        }
        conn.cancel()
        for f in callbacks { f(.failure(error)) }
    }
}
