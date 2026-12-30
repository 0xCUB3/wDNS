// wDNS PIR canary.
//
//   canary <server-url> <user-token> <usecase> --blocked a.com --blocked b.com/ads --allowed c.com
//       [--issuer <url>]   where the tokens come from, if not <server-url>
//
// Fetches Privacy Pass tokens with the user token, then asks the server, over
// keyword PIR, for each key. Exits 0 only if every --blocked key is in the
// database and no --allowed key is: a check that the released database, the
// issuer and the PIR service work together end to end. The output goes to
// logs and alerts, and a key can be one a user added, so it names keys by
// their place in the arguments ("blocked key 2") and never prints them.

import Foundation
import HomomorphicEncryption
import PrivateInformationRetrieval
import Util

let args = CommandLine.arguments
/// Repeatable flag (`--blocked k1 --blocked k2`). Values are taken verbatim so
/// URL path keys containing commas (e.g. CDN transforms `/w_300,h_250`) never split.
func options(_ name: String) -> [String] {
    var out: [String] = []
    var i = 0
    while i + 1 < args.count {
        if args[i] == name {
            out.append(args[i + 1])
            i += 2
        } else {
            i += 1
        }
    }
    return out
}
guard args.count >= 4, let server = URL(string: args[1]) else {
    print("usage: canary <server-url> <user-token> <usecase> --blocked a.com --blocked b.com/ads --allowed c.com")
    exit(2)
}
let blocked = options("--blocked")
let allowed = options("--allowed")
let hosts = blocked + allowed
let issuer = options("--issuer").first.flatMap { URL(string: $0) }
if !args.contains("--bench") && hosts.isEmpty {
    print("canary: pass at least one --blocked or --allowed host")
    exit(2)
}

/// One identity for every check, so each run replaces the last run's
/// evaluation key (255 KB, kept a day) instead of adding one, and
/// the server's daily device count sees the checks as one device.
let checkUser = UUID(uuidString: "0D0D0D0D-0000-4000-8000-0000000C4EC4")!

func check() async -> Int32 {
    var client = PIRClient<MulPirClient<Bfv<UInt32>>>(
        connection: URLSessionClient(base: server, issuer: issuer),
        userID: checkUser,
        platform: .iOS27_3,
        userToken: args[2],
        tokenBatchSize: 3)  // one check uses 3 tokens: /config, /key, /queries
    do {
        let started = Date()
        let values = try await client.request(keywords: hosts.map { Array($0.utf8) }, usecase: args[3])
        var failed = false
        for (i, value) in values.enumerated() {
            let found = value != nil
            let expected = i < blocked.count
            failed = failed || found != expected
            let key = expected ? "blocked key \(i + 1)" : "allowed key \(i - blocked.count + 1)"
            print("\(found == expected ? "ok  " : "FAIL") \(key): \(found ? "in the database" : "not in the database")")
        }
        print(String(format: "%d hosts in %.1f s", hosts.count, Date().timeIntervalSince(started)))
        return failed ? 1 : 0
    } catch {
        print("FAIL \(error)")
        return 1
    }
}

/// --bench <n> <keys-file>: n lookups of one host each, half from the
/// keys file (in the database) and half made up, the way a device sends them.
func bench(_ count: Int, keysFile: String) async -> Int32 {
    let keys = (try? String(contentsOfFile: keysFile, encoding: .utf8))?.split(separator: "\n").map(String.init) ?? []
    guard !keys.isEmpty else { print("no keys in \(keysFile)"); return 2 }
    var client = PIRClient<MulPirClient<Bfv<UInt32>>>(
        connection: URLSessionClient(base: server, issuer: issuer),
        platform: .iOS27_3,
        userToken: args[2])
    var latencies: [Double] = []
    var found = 0
    do {
        for i in 0..<count {
            let host = i % 2 == 0 ? keys.randomElement()! : "bench-\(UUID().uuidString.prefix(8)).example"
            let started = Date()
            let value = try await client.request(keywords: [Array(host.utf8)], usecase: args[3])
            latencies.append(Date().timeIntervalSince(started))
            if value.first.flatMap({ $0 }) != nil { found += 1 }
        }
    } catch {
        print("FAIL \(error)")
        return 1
    }
    latencies.sort()
    let ms = { (q: Double) in latencies[min(latencies.count - 1, Int(Double(latencies.count) * q))] * 1000 }
    print(String(format: "%d lookups, %d found; latency p50 %.0f ms, p95 %.0f ms (one client, sequential)", count, found, ms(0.5), ms(0.95)))
    for (path, t) in Traffic.shared.byPath.sorted(by: { $0.key < $1.key }) {
        print(String(format: "%@: %d requests, %.1f KB sent and %.1f KB received each", path, t.requests,
                     Double(t.sent) / Double(t.requests) / 1000, Double(t.received) / Double(t.requests) / 1000))
    }
    return 0
}

if let i = args.firstIndex(of: "--bench"), i + 2 < args.count, let n = Int(args[i + 1]) {
    exit(await bench(n, keysFile: args[i + 2]))
}
exit(await check())
