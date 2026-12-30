// The two types the vendored PIRClient expects from HummingbirdTesting,
// implemented over URLSession so it can query a remote server.

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import HTTPTypes
import NIOCore
import NIOFoundationCompat

public struct TestResponse: Sendable {
    public let status: HTTPResponse.Status
    public let body: ByteBuffer
}

public protocol TestClientProtocol: Sendable {
    func executeRequest(uri: String, method: HTTPRequest.Method, headers: HTTPFields, body: ByteBuffer?) async throws -> TestResponse
}


/// Bytes sent and received per request path, for --bench.
final class Traffic: @unchecked Sendable {
    static let shared = Traffic()
    private let lock = NSLock()
    private(set) var byPath: [String: (requests: Int, sent: Int, received: Int)] = [:]

    func add(_ path: String, sent: Int, received: Int) {
        lock.lock()
        defer { lock.unlock() }
        let old = byPath[path] ?? (0, 0, 0)
        byPath[path] = (old.requests + 1, old.sent + sent, old.received + received)
    }
}

struct URLSessionClient: TestClientProtocol {
    let base: URL
    /// Where tokens come from, if not `base`: a node autoscale.py added checks tokens and never issues them.
    var issuer: URL?

    private static let issuerPaths = ["/.well-known/private-token-issuer-directory", "/token-key-for-user-token", "/issue"]

    func executeRequest(uri: String, method: HTTPRequest.Method, headers: HTTPFields, body: ByteBuffer?) async throws -> TestResponse {
        var request = URLRequest(url: (Self.issuerPaths.contains(uri) ? issuer ?? base : base).appendingPathComponent(uri))
        request.httpMethod = method.rawValue
        for field in headers {
            request.setValue(field.value, forHTTPHeaderField: field.name.rawName)
        }
        if let body { request.httpBody = Data(buffer: body) }
        let (data, response) = try await URLSession.shared.data(for: request)
        Traffic.shared.add(uri, sent: request.httpBody?.count ?? 0, received: data.count)
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        return TestResponse(status: .init(code: code), body: ByteBuffer(data: data))
    }
}
