// Drives app/Shared/WDNS.swift against the real libwdns.a: build, swap,
// lookup, health and DNS answers, the way the app and extension call them.
// Run with scripts/smoke-core.sh.
import Foundation

func check(_ condition: Bool, _ what: String) {
    print(condition ? "ok   \(what)" : "FAIL \(what)")
    if !condition { exit(1) }
}

let dir = FileManager.default.temporaryDirectory.appendingPathComponent("wdns-smoke-\(getpid())")
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
let list = dir.appendingPathComponent("list.txt")
try "||ads.example.com^\n||tracker.net/path\n0.0.0.0 telemetry.example.org\n".write(to: list, atomically: true, encoding: .utf8)
let snapshot = dir.appendingPathComponent("snapshot.bin")

let report = try Core.build(BuildRequest(
    generation: 2, lists: [.init(id: "t", path: list.path)], user_block: [], user_allow: ["cdn.ads.example.com"],
    exceptions: [], apps: [.init(app: "com.example.game", always_allow: true, allow: [], block: [])], output: snapshot.path))
check(report.block == 2 && report.lists[0].report.rejected["path"] == 1, "build: 2 blocked, the path rule rejected")
check(try Core.listReport(path: list.path).acceptedTotal == 2, "list report")
check(Core.normalize(domain: "Bücher.Example.") == "xn--bcher-kva.example", "normalize")

let matcher = Matcher()
check(matcher.swap(to: snapshot) == .swapped && matcher.swap(to: snapshot) == .notNewer, "swap, then not newer")
check(matcher.lookup("x.ads.example.com", app: nil, enabled: true, paused: false) == .blockList, "list block")
check(matcher.lookup("img.cdn.ads.example.com", app: nil, enabled: true, paused: false) == .passUserAllow, "user allow")
check(matcher.lookup("x.ads.example.com", app: "com.example.game", enabled: true, paused: false) == .passAppAlwaysAllow, "app always allow")
check(matcher.lookup("tracker.net", app: nil, enabled: true, paused: false) == .passDefault, "path rule not widened")
check(matcher.lookup("x.ads.example.com", app: nil, enabled: true, paused: true) == .passPaused, "paused")

let health = Health(threshold: 2)
health.send(.dohFail); let degraded = health.send(.dohFail)
check(degraded.degraded && !degraded.plaintext, "degraded stays on DoH under refuse")
check(health.send(.setFallback, 1).plaintext, "plaintext only after the user picks the fallback")
check(!health.send(.dohOK).plaintext, "DoH back")

var query = Data([0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
for label in ["ads", "example", "com"] { query.append(UInt8(label.count)); query.append(contentsOf: label.utf8) }
query.append(contentsOf: [0, 0, 28, 0, 1])
let q = DNSMessage.question(query)
check(q?.name == "ads.example.com" && q?.type == 28, "question")
let blocked = DNSMessage.blocked(query)!
check(blocked.count == query.count + 28 && blocked.suffix(16).allSatisfy { $0 == 0 }, "AAAA answered ::")
check(DNSMessage.servfail(query)![3] & 0x0f == 2, "SERVFAIL")
check(Core.pauseUntil(now: 100, seconds: 999_999) == 100 + 86_400, "pause capped at a day")
check(matcher.lookup("x.ads.example.com", app: nil, enabled: true, paused: true).shortTTL, "a paused pass gets the short TTL")
check(!matcher.lookup("example.com", app: nil, enabled: true, paused: false).shortTTL, "a default pass keeps its TTL")

// Split DNS: Tailscale's MagicDNS names failed over DoH (NXDOMAIN) before
// lookups the system sent to a scoped resolver went to that resolver.
let resolvers = SystemResolvers(defaults: ["192.168.8.1", "fe80::1%en0"], searchDomains: ["lan."])
check(resolvers.resolver(for: "m4mbp.tail8b9c7.ts.net", destination: "100.100.100.100") == "100.100.100.100", "Tailscale's resolver keeps its lookups")
check(resolvers.resolver(for: "intranet.corp", destination: "10.0.0.53") == "10.0.0.53", "a VPN's resolver keeps its lookups")
check(resolvers.resolver(for: "x.corp", destination: "fd7a:115c:a1e0::53") == "fd7a:115c:a1e0::53", "IPv6 ULA resolver")
check(resolvers.resolver(for: "example.com", destination: "192.168.8.1") == nil, "the default resolver's lookups use DoH")
check(resolvers.resolver(for: "example.com", destination: "fe80::1%en0") == nil, "the default resolver over IPv6 uses DoH")
check(resolvers.resolver(for: "example.com", destination: "8.8.8.8") == nil, "a hardcoded public resolver still gets DoH")
check(resolvers.resolver(for: "printer.lan", destination: "192.168.8.1") == "192.168.8.1", "router-local names go to the router")
check(SystemResolvers(defaults: [], searchDomains: ["lan"]).resolver(for: "printer.lan", destination: nil) == nil, "no default known: DoH")
// Server names: the curl ClientHello captured for core's tests.
let hello = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
check(TLSHello.serverName(hello) == .name("www.example.com"), "server name from a real ClientHello")
check(TLSHello.serverName(hello.prefix(40)) == .need(hello.count), "asks for the rest of the record")
check(TLSHello.serverName(Data("GET / HTTP/1.1".utf8)) == .none, "not TLS")

// Settings written before a field existed keep their values: a failed
// decode used to fall back to defaults, which turned protection off.
let old = try JSONDecoder().decode(Settings.self, from: Data(#"{"enabled":true,"selectedLists":["oisd-big"]}"#.utf8))
check(old.enabled && old.selectedLists == ["oisd-big"] && !old.hostnameBlocking && old.resolver == .cloudflare, "older settings decode")

try? FileManager.default.removeItem(at: dir)
print("smoke test passed")
