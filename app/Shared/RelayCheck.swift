//
//  RelayCheck.swift
//  wDNS
//
//  Detects when another DNS blocker or VPN (such as NextDNS's "Block Bypass
//  Methods", AdGuard, or Pi-hole) is blocking Apple's OHTTP / Private Relay
//  hosts, which prevents iOS from starting NEURLFilter.
//

import Darwin
import Foundation

enum RelayCheck {
    enum Lookup: Equatable, Sendable {
        /// Resolved to at least one real non-sinkhole IP address.
        case resolved
        /// Resolved only to an unspecified sinkhole address (0.0.0.0 or ::).
        case sinkholed
        /// Failed to resolve (NXDOMAIN, SERVFAIL, or offline).
        case failed
    }

    /// True only when a relay host is explicitly sinkholed, or fails to resolve
    /// while a control host resolves normally (preventing false alarms offline).
    static func isBlocked(relay: Lookup, control: Lookup) -> Bool {
        switch relay {
        case .sinkholed: true
        case .failed: control == .resolved
        case .resolved: false
        }
    }

    /// Probes Apple's relay hosts off the caller's executor via POSIX getaddrinfo.
    static func probe(controlHost: String = "pir.wdns.app") async -> Bool {
        await Task.detached(priority: .utility) {
            let controls = controlHost == "apple.com" ? ["apple.com"] : [controlHost, "apple.com"]
            for host in ["mask.icloud.com", "mask-h2.icloud.com"] {
                let result = resolve(host)
                switch result {
                case .resolved: continue
                case .sinkholed: return true
                case .failed:
                    let control: Lookup = controls.contains { resolve($0) == .resolved } ? .resolved : .failed
                    if isBlocked(relay: .failed, control: control) {
                        return true
                    }
                    // Offline or transient failure: no point probing further.
                    return false
                }
            }
            return false
        }.value
    }

    static func resolve(_ host: String) -> Lookup {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, nil, &hints, &result)
        guard status == 0, let head = result else { return .failed }
        defer { freeaddrinfo(head) }

        var sawAddress = false
        var cursor: UnsafeMutablePointer<addrinfo>? = head
        while let info = cursor {
            if let addr = info.pointee.ai_addr {
                if info.pointee.ai_family == AF_INET {
                    sawAddress = true
                    let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    if !isSinkholeV4(UInt32(bigEndian: sin.sin_addr.s_addr)) {
                        return .resolved
                    }
                } else if info.pointee.ai_family == AF_INET6 {
                    sawAddress = true
                    let sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                    let bytes = withUnsafeBytes(of: sin6.sin6_addr) { Array($0) }
                    if !isSinkholeV6(bytes) {
                        return .resolved
                    }
                }
            }
            cursor = info.pointee.ai_next
        }
        return sawAddress ? .sinkholed : .failed
    }

    /// True for unspecified (0.0.0.0/8) or loopback (127.0.0.0/8) sinkhole answers.
    private static func isSinkholeV4(_ hostOrder: UInt32) -> Bool {
        let firstOctet = hostOrder >> 24
        return firstOctet == 0 || firstOctet == 127
    }

    /// True for ::, ::1, IPv4-mapped ::ffff:<sinkhole>, or NAT64 64:ff9b::<sinkhole>.
    private static func isSinkholeV6(_ b: [UInt8]) -> Bool {
        guard b.count == 16 else { return true }
        // :: or ::1
        if b[0..<15].allSatisfy({ $0 == 0 }) && (b[15] == 0 || b[15] == 1) { return true }
        let tailV4 = (UInt32(b[12]) << 24) | (UInt32(b[13]) << 16) | (UInt32(b[14]) << 8) | UInt32(b[15])
        // IPv4-mapped ::ffff:0:0/96
        if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xff && b[11] == 0xff {
            return isSinkholeV4(tailV4)
        }
        // RFC 6052 well-known NAT64 prefix 64:ff9b::/96 (IPv6-only cellular DNS64)
        if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && b[4..<12].allSatisfy({ $0 == 0 }) {
            return isSinkholeV4(tailV4)
        }
        return false
    }
}
