//
//  ProviderClient.swift
//  wDNS
//
//  XPC to the system extension.
//

import Foundation
import os

private let log = Logger(subsystem: Bundles.app, category: "provider")

final class ProviderClient: @unchecked Sendable {
    private let lock = NSLock()
    private var connection: NSXPCConnection?
    /// Whether the extension holds the settings and snapshot last sent. False
    /// after a failed send or when the extension restarts (it then runs on its
    /// stored copy, which may predate the app's latest change).
    private var delivered = false

    var isDelivered: Bool {
        lock.lock()
        defer { lock.unlock() }
        return delivered
    }

    private func setDelivered(_ value: Bool) {
        lock.lock()
        delivered = value
        lock.unlock()
    }

    private func proxy(_ failed: @escaping @Sendable (Error) -> Void) -> ProviderXPC? {
        lock.lock()
        defer { lock.unlock() }
        if connection == nil {
            let c = NSXPCConnection(machServiceName: GroupIdentifier.machService, options: [])
            c.remoteObjectInterface = NSXPCInterface(with: ProviderXPC.self)
            c.setCodeSigningRequirement(CodeRequirement.provider)
            c.interruptionHandler = { [weak self] in self?.setDelivered(false) }
            c.invalidationHandler = { [weak self] in
                self?.lock.lock()
                self?.connection = nil
                self?.delivered = false
                self?.lock.unlock()
            }
            c.resume()
            connection = c
        }
        // A connection to a replaced extension never recovers; drop it so the
        // next call connects to the new one.
        let c = connection
        return c?.remoteObjectProxyWithErrorHandler { error in
            c?.invalidate()
            failed(error)
        } as? ProviderXPC
    }

    /// Sends the current settings; replies once the extension has applied
    /// them and rebuilt its snapshot if needed.
    typealias Reply = (ok: Bool, message: String, delivered: Bool)

    func reload() async -> Reply {
        guard let settings = try? Data(contentsOf: Settings.url) else {
            setDelivered(false)
            return (false, "no settings saved", false)
        }
        let result = await call { proxy, reply in proxy.apply(settings: settings, withReply: reply) }
        setDelivered(result.delivered)
        log.info("apply: \(result.ok) \(result.message, privacy: .public)")
        return result
    }

    /// Downloads every selected list now.
    func updateLists() async -> Reply {
        await call { proxy, reply in proxy.updateLists(withReply: reply) }
    }

    private func invalidateConnection() {
        lock.lock()
        let c = connection
        connection = nil
        delivered = false
        lock.unlock()
        c?.invalidate()
    }

    private func request<T: Sendable>(
        timeout: Duration = .seconds(15),
        fallback: T,
        _ invoke: @escaping (ProviderXPC, @escaping (T) -> Void) -> Void
    ) async -> T {
        await withCheckedContinuation { continuation in
            let once = Once()
            let timer = Task { [weak self] in
                do { try await Task.sleep(for: timeout) } catch { return }
                once.run {
                    self?.invalidateConnection()
                    continuation.resume(returning: fallback)
                }
            }
            let finish: (T) -> Void = { value in
                once.run {
                    timer.cancel()
                    continuation.resume(returning: value)
                }
            }
            let proxy = proxy { error in
                let cause = error as NSError
                log.error("DNS helper: \(cause.domain, privacy: .public) \(cause.code)")
                finish(fallback)
            }
            guard let proxy else { return finish(fallback) }
            invoke(proxy, finish)
        }
    }

    private func call(
        timeout: Duration = .seconds(120),
        _ body: @escaping (ProviderXPC, @escaping (Bool, String) -> Void) -> Void
    ) async -> Reply {
        let unreachable: Reply = (false, String(localized: "Can’t reach the wDNS network extension. Check its status on Home."), false)
        return await request(timeout: timeout, fallback: unreachable) { proxy, finish in
            body(proxy) { ok, message in finish((ok, message, true)) }
        }
    }

    /// The extension's status, sending settings and snapshot first if the
    /// extension may not have them.
    func status() async -> ProviderStatus? {
        if !isDelivered {
            guard await reload().delivered else { return nil }
        }
        return await request(fallback: nil) { proxy, finish in
            proxy.status { data in
                finish(try? JSONDecoder().decode(ProviderStatus.self, from: data))
            }
        }
    }

    func lookups(since: Date) async -> [LookupEvent] {
        await request(fallback: []) { proxy, finish in
            proxy.lookups(since: since.timeIntervalSince1970) { data in
                finish((try? JSONDecoder().decode([LookupEvent].self, from: data)) ?? [])
            }
        }
    }

    func check(_ name: String) async -> DomainCheck? {
        await request(timeout: .seconds(30), fallback: nil) { proxy, finish in
            proxy.check(name: name) { data in
                finish(try? JSONDecoder().decode(DomainCheck.self, from: data))
            }
        }
    }

    func connections() async -> [AppDomain] {
        await request(fallback: []) { proxy, finish in
            proxy.connections { data in
                finish((try? JSONDecoder().decode([AppDomain].self, from: data)) ?? [])
            }
        }
    }

    func clearLog() async {
        _ = await request(fallback: false) { proxy, finish in
            proxy.clearLog { finish(true) }
        }
    }
}

/// XPC may call both the reply and the error handler; resume only once.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    func run(_ body: () -> Void) {
        lock.lock()
        let first = !done
        done = true
        lock.unlock()
        if first { body() }
    }
}
