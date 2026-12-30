//
//  IPCServer.swift
//  wDNS Network
//
//  The XPC service the app talks to. Only the signed wDNS app and its widgets may connect.
//

import Foundation

final class IPCServer: NSObject, NSXPCListenerDelegate, ProviderXPC {
    static let shared = IPCServer()
    private var listener: NSXPCListener?

    func start() {
        let listener = NSXPCListener(machServiceName: GroupIdentifier.machService)
        listener.delegate = self
        listener.resume()
        self.listener = listener
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.setCodeSigningRequirement(CodeRequirement.client)
        connection.exportedInterface = NSXPCInterface(with: ProviderXPC.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func apply(settings: Data, withReply reply: @escaping (Bool, String) -> Void) {
        Task {
            let result = await Engine.shared.apply(settings: settings)
            reply(result.ok, result.message)
        }
    }

    func updateLists(withReply reply: @escaping (Bool, String) -> Void) {
        Task {
            let result = await Engine.shared.rebuild(force: true)
            reply(result.ok, result.message)
        }
    }

    func status(withReply reply: @escaping (Data) -> Void) {
        reply((try? JSONEncoder().encode(Engine.shared.status())) ?? Data())
    }

    func lookups(since: Double, withReply reply: @escaping (Data) -> Void) {
        reply((try? JSONEncoder().encode(Engine.shared.lookups.since(since))) ?? Data())
    }

    func check(name: String, withReply reply: @escaping (Data) -> Void) {
        Task.detached {
            let result = Engine.shared.explain(name)
            reply((try? JSONEncoder().encode(result)) ?? Data())
        }
    }

    func clearLog(withReply reply: @escaping () -> Void) {
        Engine.shared.lookups.clear()
        Engine.shared.connections.clear()
        reply()
    }

    func connections(withReply reply: @escaping (Data) -> Void) {
        reply((try? JSONEncoder().encode(Engine.shared.connections.all(now: Date().timeIntervalSince1970))) ?? Data())
    }
}
