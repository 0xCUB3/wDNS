//
//  PacketTunnelProvider.swift
//  wDNS Local DNS (iOS)
//
//  Opt-in local-only DNS blocker for iOS: routes ONLY a virtual DNS server IP
//  (10.111.222.3 / fd11:2222:3333::3) into the tunnel, evaluates every DNS
//  query on-device with wdns-core's memory-mapped snapshot, and forwards
//  allowed queries directly to Cloudflare or Quad9 over DoH by IP literal
//  (avoiding any DNS recursion and never touching wDNS servers).
//

import Foundation
import NetworkExtension
import os

private let log = Logger(subsystem: Bundles.localDNS, category: "tunnel")

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let matcher = Matcher()
    private let cache = TunnelDNSCache(capacity: 256)
    private let stateLock = NSLock()
    private var resolverURL = URL(string: "https://1.1.1.1/dns-query")!
    private var running = false
    /// When the filter was last looked for. Only the read loop uses it.
    private var lastFilterAttempt = Date.distantPast

    private static let bootstrapResolverURL = URL(string: "https://1.1.1.1/dns-query")!
    private static let snapshotURL = GroupIdentifier.container.appendingPathComponent("local-snapshot.wdns")

    private lazy var dohSession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.waitsForConnectivity = false
        cfg.timeoutIntervalForRequest = 4
        cfg.timeoutIntervalForResource = 5
        cfg.httpMaximumConnectionsPerHost = 8
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: cfg)
    }()

    override func startTunnel(options: [String: NSObject]? = nil, completionHandler: @escaping (Error?) -> Void) {
        reloadConfig()
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.111.222.2")
        settings.mtu = 4096

        let ipv4 = NEIPv4Settings(addresses: ["10.111.222.1"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: "10.111.222.3", subnetMask: "255.255.255.255")]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ["fd11:2222:3333::1"], networkPrefixLengths: [128])
        ipv6.includedRoutes = [NEIPv6Route(destinationAddress: "fd11:2222:3333::3", networkPrefixLength: 128)]
        settings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: ["10.111.222.3", "fd11:2222:3333::3"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                log.error("setTunnelNetworkSettings failed: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
                return
            }
            guard let self else {
                completionHandler(nil)
                return
            }
            self.stateLock.lock()
            self.running = true
            self.stateLock.unlock()
            LocalDNSAlert.clear()
            log.info("local DNS tunnel started (\(self.matcher.blockCount) domains)")
            ProviderLog.append("local dns start, \(self.matcher.blockCount) domains")
            completionHandler(nil)
            self.readLoop()
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stateLock.lock()
        running = false
        stateLock.unlock()
        cache.clear()
        dohSession.invalidateAndCancel()
        log.info("local DNS tunnel stopped: \(reason.rawValue)")
        ProviderLog.append("local dns stop, reason \(reason.rawValue)")
        LocalDNSAlert.schedule(for: reason, completion: completionHandler)
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let cmd = String(decoding: messageData, as: UTF8.self)
        if cmd == "reload" {
            reloadConfig()
        }
        let info: [String: UInt64] = ["domains": matcher.blockCount, "generation": matcher.generation]
        completionHandler?(try? JSONSerialization.data(withJSONObject: info))
    }

    private func reloadConfig() {
        let s = Settings.load()
        var effective = s
        effective.enabled = true
        effective.pausedUntil = 0
        // Schedules are Mac-only; strip them before passing to Rust so synced Mac schedules never lock iPhone traffic.
        for i in effective.modes.indices { effective.modes[i].schedule = nil }
        matcher.use(effective)
        if FileManager.default.fileExists(atPath: Self.snapshotURL.path) {
            let result = matcher.swap(to: Self.snapshotURL)
            if case .rejected(let reason) = result {
                log.error("snapshot swap rejected: \(reason, privacy: .public)")
            }
        }
        let target = s.resolver.dohURL ?? Self.bootstrapResolverURL
        stateLock.lock()
        resolverURL = target
        stateLock.unlock()
        cache.clear()
    }

    private func isRunning() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return running
    }

    private func currentResolver() -> URL {
        stateLock.lock()
        defer { stateLock.unlock() }
        return resolverURL
    }

    private func readLoop() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, self.isRunning() else { return }
            for (packet, proto) in zip(packets, protocols) {
                self.handle(packet: packet, proto: proto)
            }
            self.readLoop()
        }
    }

    private func handle(packet: Data, proto: NSNumber) {
        guard let query = TunnelPacket.parse(packet) else {
            if let rst = TunnelPacket.tcpRST(for: packet) {
                packetFlow.writePackets([rst], withProtocols: [proto])
            }
            return
        }
        guard let q = DNSMessage.question(query.dns) else { return }
        // After a restart iOS starts the tunnel before the first unlock, when
        // the filter and settings can't be read yet.
        if matcher.generation == 0, Date.now.timeIntervalSince(lastFilterAttempt) > 5 {
            lastFilterAttempt = .now
            reloadConfig()
        }
        let upstream = currentResolver()
        // Bootstrap a hostname-based custom DoH provider via IP-literal DoH so the tunnel never deadlocks on itself.
        if let upstreamHost = upstream.host()?.lowercased(), q.name.lowercased() == upstreamHost {
            forwardDoH(query: query, proto: proto, name: q.name, verdict: .passException, to: Self.bootstrapResolverURL)
            return
        }
        switch matcher.plan(query.dns, name: q.name, app: nil) {
        case .answer(let reply, _):
            let clamped = TunnelPacket.clampUDP(query: query.dns, response: reply)
            packetFlow.writePackets([TunnelPacket.reply(to: query, dns: clamped)], withProtocols: [proto])
        case .forward(let decision):
            forwardDoH(query: query, proto: proto, name: q.name, verdict: decision.verdict, to: upstream)
        }
    }

    private func forwardDoH(query: TunnelPacket.Query, proto: NSNumber, name: String, verdict: Verdict, to endpoint: URL) {
        if let cached = cache.get(for: query.dns, upstream: endpoint) {
            let clamped = TunnelPacket.clampUDP(query: query.dns, response: cached)
            packetFlow.writePackets([TunnelPacket.reply(to: query, dns: clamped)], withProtocols: [proto])
            return
        }
        let body = DoHWire.zeroID(query.dns)
        let epoch = cache.epoch
        sendDoH(
            body: body,
            query: query,
            proto: proto,
            name: name,
            verdict: verdict,
            cacheUpstream: endpoint,
            epoch: epoch,
            endpoint: endpoint,
            canFailover: true
        )
    }

    private func sendDoH(
        body: Data,
        query: TunnelPacket.Query,
        proto: NSNumber,
        name: String,
        verdict: Verdict,
        cacheUpstream: URL,
        epoch: UInt64,
        endpoint: URL,
        canFailover: Bool
    ) {
        var req = URLRequest(url: endpoint)
        // Leave time for the second address when the first silently drops requests.
        if canFailover, DoHWire.secondary(for: endpoint) != nil { req.timeoutInterval = 2.5 }
        req.httpMethod = "POST"
        req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        req.httpBody = body
        dohSession.dataTask(with: req) { [weak self] data, response, _ in
            guard let self, self.isRunning() else { return }
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            if status == 200, let data, DoHWire.accepts(data, query: query.dns, from: endpoint) {
                let restored = DoHWire.restoreID(data, from: query.dns)
                let (reviewed, _) = self.matcher.review(
                    query.dns,
                    name: name,
                    app: nil,
                    verdict: verdict,
                    response: restored,
                    split: false
                )
                self.cache.put(reviewed, for: query.dns, upstream: cacheUpstream, expectedEpoch: epoch)
                let clamped = TunnelPacket.clampUDP(query: query.dns, response: reviewed)
                self.packetFlow.writePackets([TunnelPacket.reply(to: query, dns: clamped)], withProtocols: [proto])
                return
            }
            if canFailover, let backup = DoHWire.secondary(for: endpoint) {
                self.sendDoH(
                    body: body,
                    query: query,
                    proto: proto,
                    name: name,
                    verdict: verdict,
                    cacheUpstream: cacheUpstream,
                    epoch: epoch,
                    endpoint: backup,
                    canFailover: false
                )
                return
            }
            if let servfail = DNSMessage.servfail(query.dns) {
                let clamped = TunnelPacket.clampUDP(query: query.dns, response: servfail)
                self.packetFlow.writePackets([TunnelPacket.reply(to: query, dns: clamped)], withProtocols: [proto])
            }
        }.resume()
    }
}
