//
//  TunnelPacket.swift
//  wDNS
//
//  Minimal IPv4/IPv6 UDP:53 packet parser, reply builder, and TCP:53 SYN RST
//  responder for the iOS local-only DNS packet tunnel. Mirrors
//  core/android/src/packet.rs so the tunnel only handles DNS packets.
//

import Foundation

enum TunnelPacket {
    private static let protoTCP: UInt8 = 6
    private static let protoUDP: UInt8 = 17
    /// Maximum DNS UDP payload inside the 4096-byte virtual tunnel MTU (IPv6 40 + UDP 8).
    static let maxUDPDNS = 4096 - 48

    struct Query: Equatable {
        var isIPv6: Bool
        var src: Data      // 4 or 16 bytes
        var dst: Data      // 4 or 16 bytes
        var sport: UInt16
        var dport: UInt16
        var dns: Data
    }

    private struct IPHeader {
        var isIPv6: Bool
        var proto: UInt8
        var src: Data
        var dst: Data
        var payloadStart: Int
        var payloadEnd: Int

        static func parse(_ packet: Data) -> IPHeader? {
            guard let first = packet.first else { return nil }
            switch first >> 4 {
            case 4:
                guard packet.count >= 20 else { return nil }
                let ihl = Int(first & 0x0f) * 4
                let total = Int(u16(packet, 2))
                guard ihl >= 20, total >= ihl, packet.count >= total, (u16(packet, 6) & 0x3fff) == 0 else { return nil }
                return IPHeader(isIPv6: false, proto: packet[9], src: packet.subdata(in: 12..<16),
                                dst: packet.subdata(in: 16..<20), payloadStart: ihl, payloadEnd: total)
            case 6:
                guard packet.count >= 40 else { return nil }
                let end = 40 + Int(u16(packet, 4))
                guard end <= packet.count else { return nil }
                return IPHeader(isIPv6: true, proto: packet[6], src: packet.subdata(in: 8..<24),
                                dst: packet.subdata(in: 24..<40), payloadStart: 40, payloadEnd: end)
            default:
                return nil
            }
        }
    }

    /// Parses a UDP DNS query to port 53 from a raw IPv4 or IPv6 packet, or nil.
    static func parse(_ packet: Data) -> Query? {
        guard let ip = IPHeader.parse(packet), ip.proto == protoUDP else { return nil }
        let avail = ip.payloadEnd - ip.payloadStart
        guard avail >= 8 else { return nil }
        let udpLen = Int(u16(packet, ip.payloadStart + 4))
        guard udpLen >= 8, udpLen <= avail, u16(packet, ip.payloadStart + 2) == 53 else { return nil }
        return Query(
            isIPv6: ip.isIPv6, src: ip.src, dst: ip.dst,
            sport: u16(packet, ip.payloadStart), dport: 53,
            dns: packet.subdata(in: (ip.payloadStart + 8)..<(ip.payloadStart + udpLen))
        )
    }

    /// Builds the IPv4 or IPv6 UDP reply packet with addresses and ports swapped.
    static func reply(to query: Query, dns: Data) -> Data {
        var udp = Data(capacity: 8 + dns.count)
        appendU16(&udp, query.dport)
        appendU16(&udp, query.sport)
        appendU16(&udp, UInt16(8 + dns.count))
        udp.append(contentsOf: [0, 0])
        udp.append(dns)
        return wrapIP(isIPv6: query.isIPv6, proto: protoUDP, src: query.dst, dst: query.src,
                      payload: &udp, checksumOffset: 6, zeroAsFFFF: true)
    }

    /// Synthesizes an immediate TCP RST+ACK for a TCP SYN to port 53 so clients
    /// don't stall waiting for DNS-over-TCP retries.
    static func tcpRST(for packet: Data) -> Data? {
        guard let ip = IPHeader.parse(packet), ip.proto == protoTCP,
              ip.payloadEnd - ip.payloadStart >= 20 else { return nil }
        let dport = u16(packet, ip.payloadStart + 2)
        // SYN set, ACK/RST not set, port 53.
        guard dport == 53, (packet[ip.payloadStart + 13] & 0x16) == 0x02 else { return nil }
        var tcp = Data(capacity: 20)
        appendU16(&tcp, dport)
        appendU16(&tcp, u16(packet, ip.payloadStart))
        appendU32(&tcp, 0)
        appendU32(&tcp, u32(packet, ip.payloadStart + 4) &+ 1)
        tcp.append(contentsOf: [0x50, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) // 20 B header, RST|ACK
        return wrapIP(isIPv6: ip.isIPv6, proto: protoTCP, src: ip.dst, dst: ip.src,
                      payload: &tcp, checksumOffset: 16)
    }

    /// Truncates an oversized UDP DNS reply with TC=1 if it exceeds the query's
    /// EDNS0 UDP payload size (when advertised) or the virtual tunnel MTU.
    static func clampUDP(query: Data, response: Data) -> Data {
        guard query.count >= 12 else { return response }
        let limit = ednsPayloadSize(in: query).map { min(maxUDPDNS, max(512, $0)) } ?? maxUDPDNS
        guard response.count > limit else { return response }
        var qEnd = 12
        if u16(query, 4) >= 1, let nameEnd = skipName(query, from: 12), nameEnd + 4 <= query.count {
            qEnd = nameEnd + 4
        }
        var out = Data(query.prefix(qEnd))
        out[2] = (query[query.startIndex + 2] & 0x01) | 0x82 // QR=1, TC=1, keep RD
        out[3] = 0x80 // RA=1, NOERROR
        out[4] = 0; out[5] = qEnd > 12 ? 1 : 0
        out[6] = 0; out[7] = 0 // ANCOUNT=0
        out[8] = 0; out[9] = 0 // NSCOUNT=0
        out[10] = 0; out[11] = 0 // ARCOUNT=0
        return out
    }

    /// Returns the EDNS0 UDP payload size advertised by an OPT record (RFC 6891 §6.1.2).
    static func ednsPayloadSize(in query: Data) -> Int? {
        guard query.count >= 12 else { return nil }
        let qd = Int(u16(query, 4))
        let skipRR = Int(u16(query, 6)) + Int(u16(query, 8))
        let ar = Int(u16(query, 10))
        guard ar > 0 else { return nil }
        var idx = 12
        for _ in 0..<qd {
            guard let end = skipName(query, from: idx), end + 4 <= query.count else { return nil }
            idx = end + 4
        }
        for _ in 0..<skipRR {
            guard let nameEnd = skipName(query, from: idx), nameEnd + 10 <= query.count else { return nil }
            let rdlen = Int(u16(query, nameEnd + 8))
            guard nameEnd + 10 + rdlen <= query.count else { return nil }
            idx = nameEnd + 10 + rdlen
        }
        for _ in 0..<ar {
            let nameStart = idx
            guard let nameEnd = skipName(query, from: idx), nameEnd + 10 <= query.count else { return nil }
            let rtype = u16(query, nameEnd)
            let rclass = u16(query, nameEnd + 2)
            let rdlen = Int(u16(query, nameEnd + 8))
            guard nameEnd + 10 + rdlen <= query.count else { return nil }
            if rtype == 41, query[query.startIndex + nameStart] == 0 {
                return Int(rclass)
            }
            idx = nameEnd + 10 + rdlen
        }
        return nil
    }

    fileprivate static func skipName(_ data: Data, from start: Int) -> Int? {
        let base = data.startIndex
        var idx = start
        while idx < data.count {
            let len = Int(data[base + idx])
            if len == 0 { return idx + 1 }
            if (len & 0xc0) == 0xc0 { return idx + 2 <= data.count ? idx + 2 : nil }
            guard (len & 0xc0) == 0 else { return nil }
            idx += 1 + len
            guard idx <= data.count else { return nil }
        }
        return nil
    }

    private static func wrapIP(
        isIPv6: Bool, proto: UInt8, src: Data, dst: Data, payload: inout Data,
        checksumOffset: Int, zeroAsFFFF: Bool = false
    ) -> Data {
        let len = payload.count
        var ip: Data
        var pseudo = Data()
        if !isIPv6 {
            let total = UInt16(20 + len)
            ip = Data([0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xff), 0x00, 0x00, 0x40, 0x00, 64, proto, 0x00, 0x00])
            ip.append(src)
            ip.append(dst)
            let ipSum = checksum([ip])
            ip[10] = UInt8(ipSum >> 8)
            ip[11] = UInt8(ipSum & 0xff)
            pseudo.append(src)
            pseudo.append(dst)
            pseudo.append(contentsOf: [0, proto])
            appendU16(&pseudo, UInt16(len))
        } else {
            ip = Data([0x60, 0x00, 0x00, 0x00])
            appendU16(&ip, UInt16(len))
            ip.append(contentsOf: [proto, 64])
            ip.append(src)
            ip.append(dst)
            pseudo.append(src)
            pseudo.append(dst)
            appendU32(&pseudo, UInt32(len))
            pseudo.append(contentsOf: [0, 0, 0, proto])
        }
        let raw = checksum([pseudo, payload])
        let sum = (zeroAsFFFF && raw == 0) ? 0xffff : raw
        payload[checksumOffset] = UInt8(sum >> 8)
        payload[checksumOffset + 1] = UInt8(sum & 0xff)
        ip.append(payload)
        return ip
    }

    fileprivate static func u16(_ d: Data, _ i: Int) -> UInt16 {
        (UInt16(d[d.startIndex + i]) << 8) | UInt16(d[d.startIndex + i + 1])
    }

    fileprivate static func u32(_ d: Data, _ i: Int) -> UInt32 {
        (UInt32(d[d.startIndex + i]) << 24) | (UInt32(d[d.startIndex + i + 1]) << 16)
            | (UInt32(d[d.startIndex + i + 2]) << 8) | UInt32(d[d.startIndex + i + 3])
    }

    private static func appendU16(_ d: inout Data, _ v: UInt16) {
        d.append(contentsOf: [UInt8(v >> 8), UInt8(v & 0xff)])
    }

    private static func appendU32(_ d: inout Data, _ v: UInt32) {
        d.append(contentsOf: [UInt8((v >> 24) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)])
    }

    private static func checksum(_ chunks: [Data]) -> UInt16 {
        var sum: UInt32 = 0
        for chunk in chunks {
            var i = chunk.startIndex
            while i + 1 < chunk.endIndex {
                sum &+= (UInt32(chunk[i]) << 8) | UInt32(chunk[i + 1])
                i += 2
            }
            if i < chunk.endIndex { sum &+= UInt32(chunk[i]) << 8 }
        }
        while (sum >> 16) != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum & 0xffff)
    }
}

/// RFC 8484 §4.1 transaction ID handling and upstream IP failover pairs.
enum DoHWire {
    /// Returns `query` with its 2-byte transaction ID zeroed for cacheable DoH requests.
    static func zeroID(_ query: Data) -> Data {
        guard query.count >= 12 else { return query }
        var body = Data(query)
        body[0] = 0; body[1] = 0
        return body
    }

    /// Copies the original 2-byte transaction ID from `query` onto `response`.
    static func restoreID(_ response: Data, from query: Data) -> Data {
        guard response.count >= 2, query.count >= 2 else { return response }
        var answer = Data(response)
        answer[0] = query[query.startIndex]; answer[1] = query[query.startIndex + 1]
        return answer
    }

    /// Validates that `response` is a DNS response (`QR=1`) whose question matches `query`.
    static func matchesQuestion(_ response: Data, query: Data) -> Bool {
        guard response.count >= 12, query.count >= 12 else { return false }
        let rb = response.startIndex
        guard (response[rb + 2] & 0x80) != 0 else { return false }
        let rqd = TunnelPacket.u16(response, 4)
        if rqd == 0 {
            // Allow error responses (FORMERR/SERVFAIL/REFUSED) with no question section.
            return (response[rb + 3] & 0x0f) != 0
        }
        guard rqd == 1,
              let qKey = TunnelDNSCache.questionTuple(in: query),
              let rKey = TunnelDNSCache.questionTuple(in: response) else { return false }
        return qKey == rKey
    }

    /// A DNS error can arrive over a healthy HTTPS connection. Retry SERVFAIL
    /// and REFUSED once on the same provider. Preserve the final DNS response,
    /// including policy refusals, without triggering system DNS fallback.
    static func accepts(_ response: Data, query: Data, from endpoint: URL) -> Bool {
        guard matchesQuestion(response, query: query) else { return false }
        let code = response[response.startIndex + 3] & 0x0f
        return (code != 2 && code != 5) || secondary(for: endpoint) == nil
    }

    /// Only the two built-in URLs have alternates. A custom port, path or
    /// query can identify a different service or a specific filtering policy.
    static func secondary(for endpoint: URL) -> URL? {
        switch endpoint.absoluteString {
        case "https://1.1.1.1/dns-query": return URL(string: "https://1.0.0.1/dns-query")
        case "https://9.9.9.9/dns-query": return URL(string: "https://149.112.112.112/dns-query")
        default: return nil
        }
    }
}

/// Bounded, lock-guarded TTL-aware DNS response cache for the iOS packet tunnel.
/// Sized to stay well inside the 50 MB packet tunnel memory limit (~50 KB typical).
final class TunnelDNSCache: @unchecked Sendable {
    struct Key: Hashable {
        var name: String
        var qtype: UInt16
        var qclass: UInt16
        var flags: UInt16
        var upstream: String
    }

    private struct Entry {
        var wire: Data
        var ttlOffsets: [Int]
        var storedAt: TimeInterval
        var expiresAt: TimeInterval
        var ttl: UInt32
        var lastAccess: UInt64
    }

    private static let maxPacketBytes = 2048
    private static let maxTTL: UInt32 = 3600

    private let capacity: Int
    private let lock = NSLock()
    private var entries: [Key: Entry] = [:]
    private var clock: UInt64 = 0
    private var _epoch: UInt64 = 0

    init(capacity: Int = 256) { self.capacity = max(1, capacity) }

    /// Incremented on `clear()` so in-flight responses from before a reload are skipped.
    var epoch: UInt64 { lock.withLock { _epoch } }
    var count: Int { lock.withLock { entries.count } }

    func clear() {
        lock.withLock {
            entries.removeAll(keepingCapacity: true)
            _epoch &+= 1
        }
    }

    func get(
        for query: Data,
        upstream: URL,
        now: TimeInterval = Date().timeIntervalSinceReferenceDate
    ) -> Data? {
        guard let key = Self.key(for: query, upstream: upstream) else { return nil }
        guard let hit = lock.withLock({ () -> (Data, [Int], UInt32)? in
            guard var entry = entries[key] else { return nil }
            let elapsed = now - entry.storedAt
            guard elapsed >= 0, now < entry.expiresAt else {
                entries.removeValue(forKey: key)
                return nil
            }
            clock &+= 1
            entry.lastAccess = clock
            entries[key] = entry
            return (entry.wire, entry.ttlOffsets, UInt32(max(1.0, floor(Double(entry.ttl) - elapsed))))
        }) else { return nil }

        var (wire, offsets, remaining) = hit
        for offset in offsets {
            wire[offset] = UInt8((remaining >> 24) & 0xff)
            wire[offset + 1] = UInt8((remaining >> 16) & 0xff)
            wire[offset + 2] = UInt8((remaining >> 8) & 0xff)
            wire[offset + 3] = UInt8(remaining & 0xff)
        }
        return DoHWire.restoreID(wire, from: query)
    }

    func put(
        _ response: Data,
        for query: Data,
        upstream: URL,
        expectedEpoch: UInt64? = nil,
        now: TimeInterval = Date().timeIntervalSinceReferenceDate
    ) {
        guard response.count >= 12, response.count <= Self.maxPacketBytes,
              let key = Self.key(for: query, upstream: upstream),
              let parsed = Self.parseCacheable(response) else { return }

        let wire = DoHWire.zeroID(response)
        lock.withLock {
            if let expectedEpoch, expectedEpoch != _epoch { return }
            if entries[key] == nil, entries.count >= capacity {
                entries = entries.filter { now < $0.value.expiresAt }
                if entries.count >= capacity,
                   let victim = entries.min(by: { $0.value.lastAccess < $1.value.lastAccess })?.key {
                    entries.removeValue(forKey: victim)
                }
            }
            clock &+= 1
            entries[key] = Entry(wire: wire, ttlOffsets: parsed.ttlOffsets, storedAt: now,
                                 expiresAt: now + Double(parsed.ttl), ttl: parsed.ttl, lastAccess: clock)
        }
    }

    struct QuestionTuple: Equatable {
        var name: String
        var qtype: UInt16
        var qclass: UInt16
    }

    static func questionTuple(in packet: Data) -> QuestionTuple? {
        guard packet.count >= 12, TunnelPacket.u16(packet, 4) == 1 else { return nil }
        let base = packet.startIndex
        var idx = 12
        var labels: [UInt8] = []
        labels.reserveCapacity(64)
        while idx < packet.count {
            let len = Int(packet[base + idx])
            idx += 1
            if len == 0 {
                guard idx + 4 <= packet.count else { return nil }
                return QuestionTuple(
                    name: String(decoding: labels, as: UTF8.self),
                    qtype: TunnelPacket.u16(packet, idx),
                    qclass: TunnelPacket.u16(packet, idx + 2)
                )
            }
            guard len <= 63, idx + len <= packet.count else { return nil }
            if !labels.isEmpty { labels.append(0x2e) }
            for i in 0..<len {
                let b = packet[base + idx + i]
                labels.append((b >= 0x41 && b <= 0x5a) ? b + 32 : b)
            }
            idx += len
        }
        return nil
    }

    static func key(for query: Data, upstream: URL) -> Key? {
        guard query.count >= 12 else { return nil }
        let base = query.startIndex
        guard ((query[base + 2] >> 3) & 0x0f) == 0,
              TunnelPacket.u16(query, 4) == 1,
              TunnelPacket.u16(query, 6) == 0,
              TunnelPacket.u16(query, 8) == 0 else { return nil }
        let arCount = Int(TunnelPacket.u16(query, 10))
        guard arCount <= 1 else { return nil }

        guard let q = questionTuple(in: query),
              let qEnd = TunnelPacket.skipName(query, from: 12),
              qEnd + 4 <= query.count else { return nil }

        // Include RD (byte 2 bit 0), AD (byte 3 bit 5), CD (byte 3 bit 4), and EDNS DO bit in cache identity.
        var flags: UInt16 = UInt16(query[base + 2] & 0x01)
            | (UInt16(query[base + 3] & 0x30) << 1)
        if arCount == 1 {
            let optStart = qEnd + 4
            guard let optEnd = TunnelPacket.skipName(query, from: optStart), optEnd + 10 <= query.count else { return nil }
            let rtype = TunnelPacket.u16(query, optEnd)
            let ednsFlags = TunnelPacket.u16(query, optEnd + 6)
            let rdlen = Int(TunnelPacket.u16(query, optEnd + 8))
            // Only cache plain EDNS0 OPT with no extra EDNS options (e.g. ECS/cookies bypass cache).
            guard rtype == 41, rdlen == 0 else { return nil }
            if (ednsFlags & 0x8000) != 0 { flags |= 0x0100 }
        }
        return Key(name: q.name, qtype: q.qtype, qclass: q.qclass, flags: flags, upstream: upstream.absoluteString)
    }

    private static func parseCacheable(_ response: Data) -> (ttl: UInt32, ttlOffsets: [Int])? {
        let base = response.startIndex
        let b2 = response[base + 2], b3 = response[base + 3]
        // Require QR=1, TC=0, opcode=0, and RCODE in {NOERROR (0), NXDOMAIN (3)}.
        let rcode = b3 & 0x0f
        guard (b2 & 0x80) != 0, ((b2 >> 3) & 0x0f) == 0, (b2 & 0x02) == 0, rcode == 0 || rcode == 3 else { return nil }

        let qdCount = Int(TunnelPacket.u16(response, 4))
        let anCount = Int(TunnelPacket.u16(response, 6))
        let nsCount = Int(TunnelPacket.u16(response, 8))
        let arCount = Int(TunnelPacket.u16(response, 10))
        let primaryCount = anCount + nsCount
        let totalCount = primaryCount + arCount
        guard primaryCount > 0 else { return nil }

        var idx = 12
        for _ in 0..<qdCount {
            guard let end = TunnelPacket.skipName(response, from: idx), end + 4 <= response.count else { return nil }
            idx = end + 4
        }

        var minTTL: UInt32?
        var offsets: [Int] = []
        offsets.reserveCapacity(totalCount)
        for _ in 0..<totalCount {
            guard let nameEnd = TunnelPacket.skipName(response, from: idx), nameEnd + 10 <= response.count else { return nil }
            let rtype = TunnelPacket.u16(response, nameEnd)
            let ttlOffset = nameEnd + 4
            let rrTTL = TunnelPacket.u32(response, ttlOffset)
            let rdlen = Int(TunnelPacket.u16(response, nameEnd + 8))
            let rdataStart = nameEnd + 10
            guard rdataStart + rdlen <= response.count else { return nil }

            if rtype != 41 { // Skip OPT pseudo-record; age answer, authority, and additional records.
                // RFC 2308: SOA minimum caps negative TTL.
                let effective = (rtype == 6 && rdlen >= 22)
                    ? min(rrTTL, TunnelPacket.u32(response, rdataStart + rdlen - 4))
                    : rrTTL
                if effective == 0 { return nil }
                minTTL = min(minTTL ?? effective, effective)
                offsets.append(ttlOffset)
            }
            idx = rdataStart + rdlen
        }
        guard let ttl = minTTL, ttl > 0, !offsets.isEmpty else { return nil }
        return (min(ttl, maxTTL), offsets)
    }
}
