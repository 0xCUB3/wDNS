//
//  SharedTests.swift
//  wDNS
//
//  The parsing and matching in Shared that the UI and the extension both
//  rely on. Pure functions, so plain tests: no state for a proof to model.
//

import XCTest
import NetworkExtension
import Security
import os

final class MacFilterRefreshTests: XCTestCase {
    func testRefreshKeepsDeliveredTagOnlyForUnchangedInputsAndCompleteBits() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        let filter = Prefilter(tag: "mac-full-v1-42", bitCount: 9, hashCount: 2, murmurSeed: 42,
                               databaseVersion: "v1", bitsFile: file.lastPathComponent, lists: ["a", "b"],
                               allowed: [], blocked: [], customLists: [], waiting: [])
        func reusable(_ prefix: String = "mac-full-", version: String = "v1", allowed: [String] = []) -> Bool {
            filter.reusable(prefix: prefix, version: version, lists: ["b", "a"], allowed: allowed, file: file)
        }
        XCTAssertNil(filter.runningTag(running: false, delivered: filter.tag))
        XCTAssertNil(filter.runningTag(running: true, delivered: "older"))
        XCTAssertEqual(filter.runningTag(running: true, delivered: filter.tag), filter.tag)
        XCTAssertFalse(reusable())
        try Data([0]).write(to: file)
        XCTAssertFalse(reusable())
        try Data([0, 1]).write(to: file)
        XCTAssertTrue(reusable())
        XCTAssertFalse(reusable("mac-paths-"))
        XCTAssertFalse(reusable(version: "v2"))
        XCTAssertFalse(reusable(allowed: ["example.org"]))
    }
}

final class CodeRequirementTests: XCTestCase {
    func testBothXPCRequirementsCompile() {
        for rule in [CodeRequirement.client, CodeRequirement.provider] {
            var requirement: SecRequirement?
            XCTAssertEqual(SecRequirementCreateWithString(rule as CFString, [], &requirement), errSecSuccess)
            // App Store and TestFlight copies carry Apple's certificates, not ours:
            // without TestFlight's, its Mac builds never reached the extension.
            XCTAssertTrue(rule.contains(CodeRequirement.resigned))
        }
        for certificate in ["6.1.9]", "6.1.25.1]"] { XCTAssertTrue(CodeRequirement.resigned.contains(certificate)) }
        XCTAssertTrue(CodeRequirement.resigned.hasSuffix(#") and entitlement["com.apple.developer.team-identifier"] = "\#(GroupIdentifier.teamID)")"#))
    }
}

final class ServerAddressTests: XCTestCase {
    private func check(_ address: ServerAddress?, _ host: String, _ port: UInt16, line: UInt = #line) {
        XCTAssertEqual(address?.host, host, line: line)
        XCTAssertEqual(address?.port, port, line: line)
    }

    func testHostAndPorts() {
        check(ServerAddress("dns.example", defaultPort: 853), "dns.example", 853)
        check(ServerAddress("192.168.1.2:5353", defaultPort: 53), "192.168.1.2", 5353)
        check(ServerAddress(" 10.0.0.1 ", defaultPort: 53), "10.0.0.1", 53)
    }

    func testIPv6() {
        check(ServerAddress("[::1]:53", defaultPort: 853), "::1", 53)
        check(ServerAddress("[2001:db8::1]", defaultPort: 853), "2001:db8::1", 853)
        // A bare IPv6 address has several colons and no port.
        check(ServerAddress("2001:db8::1", defaultPort: 53), "2001:db8::1", 53)
    }

    func testRejects() {
        XCTAssertNil(ServerAddress("", defaultPort: 53))
        XCTAssertNil(ServerAddress("host:notaport", defaultPort: 53))
        XCTAssertNil(ServerAddress("host:70000", defaultPort: 53))
        XCTAssertNil(ServerAddress("https://dns.example/dns-query", defaultPort: 853))
        XCTAssertNil(ServerAddress("[::1", defaultPort: 53))
        XCTAssertNil(ServerAddress("[::1]x", defaultPort: 53))
        XCTAssertNil(ServerAddress("host:0", defaultPort: 53))
    }
}

final class AppRuleTests: XCTestCase {
    func testCoversHelpersAndTeamPrefix() {
        XCTAssertTrue(AppRule.covers("com.example.App", identifier: "com.example.App"))
        XCTAssertTrue(AppRule.covers("com.example.App", identifier: "com.example.App.helper"))
        XCTAssertTrue(AppRule.covers("com.example.App", identifier: "TEAMID.com.example.App"))
        XCTAssertFalse(AppRule.covers("com.example.App", identifier: "com.example.AppOther"))
        XCTAssertFalse(AppRule.covers("com.example.App", identifier: "com.example"))
    }
}

final class SettingsTests: XCTestCase {
    func testLatestRuleWinsAndRepairsConflictingImports() {
        var s = Settings()
        s.allowed = ["a.test", "b.test"]
        s.blocked = ["a.test"]
        XCTAssertEqual(s.addRules(["a.test", "c.test/ads", "c.test/ads"], to: \.blocked), 1)
        XCTAssertEqual(s.allowed, ["b.test"])
        XCTAssertEqual(s.blocked, ["a.test", "c.test/ads"])
        s.addRules(["a.test"], to: \.allowed)
        XCTAssertEqual(s.blocked, ["c.test/ads"])
        s.removeRules(["c.test/ads", "missing.test"], from: \.blocked)
        XCTAssertTrue(s.blocked.isEmpty)
        s.removeRules(["a.test"], from: \.allowed)
        XCTAssertEqual(s.allowed, ["b.test"])
    }

    func testListAndAppRuleMutations() throws {
        var s = Settings()
        let list = CustomList(url: URL(string: "https://example.org/list")!)
        s.selectList(list)
        s.removeLists([list.id])
        XCTAssertTrue(s.customLists.isEmpty)
        XCTAssertFalse(s.selectedLists.contains(list.id))

        let multi = try XCTUnwrap(Catalog.tierGroups.first { $0.id == "hagezi-multi" })
        s.setListSelected("hagezi-tif", on: true)
        s.selectTier("hagezi-light", in: multi)
        XCTAssertEqual(s.selectedLists, ["hagezi-tif", "hagezi-light"])
        s.setListSelected("hagezi-tif", on: false)
        XCTAssertEqual(s.selectedLists, ["hagezi-light"])

        s.setAppDomain("a.test", app: "com.example.App", block: nil)
        XCTAssertTrue(s.apps.isEmpty)
        var nameLookups = 0
        s.setAppDomain("a.test", app: "com.example.App", name: { nameLookups += 1; return "App" }(), block: true)
        s.setAppDomain("a.test", app: "com.example.App", name: { nameLookups += 1; return "App" }(), block: false)
        s.addApp("com.example.App", name: { nameLookups += 1; return "Other" }())
        XCTAssertEqual(nameLookups, 1)
        XCTAssertEqual(s.apps, [AppRule(app: "com.example.App", name: "App", allow: ["a.test"], block: [])])
        s.setAppDomain("a.test", app: "com.example.App", block: nil)
        XCTAssertEqual(s.apps[0].allow, [])

        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!
        let late = Date(timeIntervalSince1970: 86_380)
        XCTAssertEqual(Settings.secondsUntilTomorrow(from: late, calendar: cal), 60)
        let midday = Date(timeIntervalSince1970: 43_200)
        XCTAssertEqual(Settings.secondsUntilTomorrow(from: midday, calendar: cal), 43_200)
    }

    func testReaddingListReselectsWithoutDuplicating() {
        var s = Settings()
        let list = CustomList(url: URL(string: "https://example.org/list")!)
        s.customLists = [list]
        s.selectList(list)
        s.selectList(list)
        XCTAssertEqual(s.customLists.count, 1)
        XCTAssertEqual(s.selectedLists.filter { $0 == list.id }.count, 1)
    }

    func testDNSSelectionPreservesDormantPathsAndDeduplicatesImports() {
        var s = Settings()
        s.selectedLists = ["url-paths", "hagezi-pro", "custom", "hagezi-pro"]
        XCTAssertEqual(s.dnsListIDs(excluding: ["url-paths"]), ["hagezi-pro", "custom"])
        XCTAssertEqual(s.selectedLists.first, "url-paths")
    }

    func testMissingKeysKeepDefaults() throws {
        let s = try JSONDecoder().decode(Settings.self, from: Data(#"{"enabled": true}"#.utf8))
        XCTAssertTrue(s.enabled)
        XCTAssertEqual(s.selectedLists, ["hagezi-pro"])
        XCTAssertFalse(s.logLookups)
        XCTAssertEqual(s.resolver, .cloudflare)
        XCTAssertFalse(s.urlFilterOnly)
        var copy = s
        copy.urlFilterOnly = true
        let back = try JSONDecoder().decode(Settings.self, from: JSONEncoder().encode(copy))
        XCTAssertTrue(back.urlFilterOnly)
    }

    func testABackupRestoresEverythingButThisDevicesState() throws {
        var backup = Settings()
        backup.enabled = true
        backup.pausedUntil = 99
        backup.urlFilterOnly = true
        backup.urlPathFiltering = true
        backup.offOnNetwork = "Office"
        backup.allowedUntil = ["ads.example.com": .max]
        backup.failClosed = true
        backup.advancedMode = true
        backup.selectedLists = ["hagezi-ultimate"]
        backup.selectList(CustomList(url: URL(string: "https://example.com/list.txt")!))
        backup.blocked = ["ads.example.com"]
        var mode = Mode(name: "Work"); mode.onUntil = 5; mode.focus = true
        backup.modes = [mode]

        let saved = try JSONDecoder().decode(Settings.self, from: JSONEncoder().encode(backup))
        let result = Settings().restoring(saved)
        XCTAssertTrue(result.advancedMode, "Custom & Specialist Lists was left out once")
        XCTAssertEqual(result.selectedLists, backup.selectedLists)
        XCTAssertEqual(result.customLists, backup.customLists)
        XCTAssertEqual(result.blocked, backup.blocked)
        XCTAssertEqual(result.modes.map(\.name), ["Work"])
        XCTAssertEqual(result.modes[0].onUntil, 0)
        XCTAssertFalse(result.modes[0].focus)
        XCTAssertFalse(result.enabled)
        XCTAssertEqual(result.pausedUntil, 0)
        XCTAssertNil(result.offOnNetwork)
        XCTAssertTrue(result.allowedUntil.isEmpty)
        XCTAssertTrue(result.failClosed)
        XCTAssertFalse(result.urlFilterOnly || result.urlPathFiltering, "the filtering method stays, as the warning says")
    }

    func testCrossPlatformRestorePreservesPlatformSettings() {
        // Mac backup imported onto iPhone keeps url-paths when iPhone is using URL Filter.
        var macBackup = Settings()
        macBackup.platform = "mac"
        macBackup.selectedLists = ["hagezi-pro"]
        macBackup.resolver = .tls("dns.example")

        var iphone = Settings()
        iphone.platform = "ios"
        iphone.selectedLists = ["hagezi-pro", "url-paths"]
        iphone.resolver = .cloudflare

        let onPhone = iphone.restoring(macBackup, forPlatform: "ios")
        XCTAssertEqual(onPhone.selectedLists, ["hagezi-pro", "url-paths"])
        XCTAssertEqual(onPhone.resolver, .cloudflare)
        XCTAssertEqual(onPhone.platform, "ios")

        // iPhone backup that intentionally removed url-paths keeps it off on iPhone.
        var iosNoPaths = Settings()
        iosNoPaths.platform = "ios"
        iosNoPaths.selectedLists = ["hagezi-pro"]
        XCTAssertEqual(iphone.restoring(iosNoPaths, forPlatform: "ios").selectedLists, ["hagezi-pro"])

        // iPhone backup imported onto Mac preserves Mac app rules, rewrites, Wi-Fi exceptions, flags, and mode apps.
        var iosBackup = Settings()
        iosBackup.platform = "ios"
        iosBackup.selectedLists = ["hagezi-pro", "url-paths"]
        iosBackup.blocked = ["ads.example.com"]
        var iosMode = Mode(name: "Work"); iosMode.id = "work"; iosMode.domains = ["example.com"]
        iosBackup.modes = [iosMode]

        var mac = Settings()
        mac.platform = "mac"
        mac.apps = [AppRule(app: "com.example.app", name: "Example", mode: .blockInternet)]
        mac.rewrites = [Rewrite(name: "nas.local", address: "192.168.1.10")]
        mac.offNetworks = ["Office"]
        mac.hostnameBlocking = true
        mac.logLookups = true
        mac.rememberConnections = false
        mac.trackerAlerts = false
        var macMode = Mode(name: "Work"); macMode.id = "work"; macMode.apps = ["com.example.chat"]
        mac.modes = [macMode]

        let onMac = mac.restoring(iosBackup, forPlatform: "mac")
        XCTAssertEqual(onMac.blocked, ["ads.example.com"])
        XCTAssertEqual(onMac.apps, mac.apps)
        XCTAssertEqual(onMac.rewrites, mac.rewrites)
        XCTAssertEqual(onMac.offNetworks, ["Office"])
        XCTAssertTrue(onMac.hostnameBlocking)
        XCTAssertTrue(onMac.logLookups)
        XCTAssertFalse(onMac.rememberConnections)
        XCTAssertFalse(onMac.trackerAlerts)
        XCTAssertEqual(onMac.modes.first?.apps, ["com.example.chat"])
        XCTAssertEqual(onMac.platform, "mac")
    }

    func testResolversRoundTrip() throws {
        for resolver in [Resolver.cloudflare, .quad9, .system, .tls("dns.example"), .plain("192.168.1.2:53"),
                         .custom(URL(string: "https://dns.example/dns-query")!)] {
            var s = Settings()
            s.resolver = resolver
            let back = try JSONDecoder().decode(Settings.self, from: JSONEncoder().encode(s))
            XCTAssertEqual(back.resolver, resolver)
        }
        XCTAssertTrue(Resolver.plain("10.0.0.1").isPlaintext)
        XCTAssertFalse(Resolver.tls("dns.example").isPlaintext)
    }

    /// Leaving the app used to ask for the next background run in six hours,
    /// replacing the request for a pause's end, so a 5-minute pause could
    /// last hours.
    func testNextUpdateKeepsAPausesEnd() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        var s = Settings()
        XCTAssertEqual(s.nextUpdate(after: now), now.addingTimeInterval(6 * 3600))
        s.pause(for: 300, at: now)
        XCTAssertEqual(s.nextUpdate(after: now), now.addingTimeInterval(300))
        s.pause(for: 86_400, at: now)
        XCTAssertEqual(s.nextUpdate(after: now), now.addingTimeInterval(6 * 3600))
    }
}

final class DomainTextTests: XCTestCase {
    func testPrivacyReportGroupsOnlyValidNetworkDomainsByApp() {
        let report = #"""
        {"type":"networkActivity","domain":"API.example.org","bundleID":"org.example.a","context":"private"}
        {"type":"networkActivity","domain":"api.example.org","bundleID":"org.example.a"}
        {"type":"networkActivity","domain":"api.example.org","bundleID":"org.example.b"}
        {"type":"access","domain":"other.example.org","bundleID":"org.example.a"}
        {"type":"networkActivity","domain":"example.org/path","bundleID":"org.example.a"}
        {"type":"networkActivity","domain":"localhost","bundleID":"org.example.a"}
        {"type":"networkActivity","domain":"example.org","bundleID":""}
        malformed
        """#
        XCTAssertEqual(DomainText.reportDomains(Data(report.utf8)), ["org.example.a": ["api.example.org"], "org.example.b": ["api.example.org"]])
        XCTAssertTrue(DomainText.reportDomains(Data("{}".utf8)).isEmpty)
    }

    func testSanitizeRejectsSingleLabelWithTrailingDot() {
        XCTAssertNil(DomainText.sanitize("supertesting."))
        XCTAssertNil(DomainText.sanitize("https://supertesting./login"))
        XCTAssertNil(DomainText.sanitizeURLKey("supertesting."))
        XCTAssertNil(DomainText.sanitizeURLKey("supertesting./login"))
        XCTAssertNil(DomainText.sanitize("||supertesting.^"))
        XCTAssertEqual(DomainText.sanitize("example.com."), "example.com")
        XCTAssertEqual(DomainText.sanitizeURLKey("example.com./login"), "example.com/login")
    }

    func testHostsFileAndPaste() {
        let text = """
        # comment
        0.0.0.0 ads.example.com
        127.0.0.1 localhost
        tracker.net, Other.ORG  # trailing comment
        not a domain!
        :: v6.example
        """
        let result = DomainText.parse(text)
        XCTAssertEqual(result.domains, ["ads.example.com", "tracker.net", "other.org", "v6.example"])
        XCTAssertEqual(result.skipped, 3) // "not", "a" and "domain!"
    }

    func testPastedAdblockRulesNeverBlockMoreThanTheySay() {
        let text = """
        [Adblock Plus 2.0]
        ! Title: a list from example.net
        100yangsheng.com/a1/a.js
        ||bayengage.com/sf.js$all
        ||ads.example.com^$important
        ||typed.example.com
        @@||ok.example.com^
        example.org##.ad
        example.org#@#.ad
        example.org##div > a.example.net
        ||cdn.example.org/x$domain=b.com,c.com
        ||social.example.org^$third-party
        /banner\\.example\\.org/
        0.0.0.0 hosts.example.com ## note
        """
        let url = DomainText.parse(text, paths: true)
        XCTAssertEqual(url.domains, ["100yangsheng.com/a1/a.js", "bayengage.com/sf.js", "ads.example.com", "typed.example.com", "hosts.example.com"])
        XCTAssertEqual(url.allowed, ["ok.example.com"])
        XCTAssertEqual(url.skipped, 6)
        // Local DNS can't see paths, so those rules are left out, not widened.
        let dns = DomainText.parse(text)
        XCTAssertEqual(dns.domains, ["ads.example.com", "typed.example.com", "hosts.example.com"])
        XCTAssertEqual(dns.allowed, ["ok.example.com"])
        XCTAssertEqual(dns.skipped, 8)

        // A paste into a one-line field arrives with spaces for newlines.
        XCTAssertEqual(DomainText.parse("||a.com^$all ||b.com^ c.com,d.com").domains, ["a.com", "b.com", "c.com", "d.com"])
        XCTAssertEqual(DomainText.parse("! Title of a list ||a.com^$all example.org##.ad > b ||b.com^").domains, ["a.com", "b.com"])
        XCTAssertEqual(DomainText.parse("! ||off.example.com^\n||a.com^").domains, ["a.com"])
        for rule in ["example.org##.ad", "example.org#@#.ad", "example.org$$script", "example.org/x##.ad"] {
            XCTAssertNil(DomainText.sanitize(rule), rule)
            XCTAssertNil(DomainText.sanitizeURLKey(rule), rule)
        }
        XCTAssertEqual(DomainText.sanitize("https://a.com/x#section"), "a.com")

        XCTAssertEqual(DomainText.sanitizeURLKey("||bayengage.com/sf.js$all"), "bayengage.com/sf.js")
        XCTAssertEqual(DomainText.sanitize("||ads.example.com^$all"), "ads.example.com")
        XCTAssertEqual(DomainText.sanitize("||ads.example.com^$doc"), "ads.example.com")
        XCTAssertNil(DomainText.sanitize("||ads.example.com^$popup"))
        XCTAssertNil(DomainText.sanitize("||bayengage.com/sf.js$all"))
        XCTAssertNil(DomainText.sanitizeURLKey("||a.com^$third-party"))
        XCTAssertEqual(DomainText.sanitizeURLKey("https://a.com/x$y"), "a.com/x$y")
        XCTAssertEqual(DomainText.unwrapped("||a.com^$all", paths: false), "a.com")
        XCTAssertEqual(DomainText.unwrapped("a.com", paths: false), "a.com")
    }

    /// Both apps add a paste this way: its rules, then its `@@` exceptions.
    func testPastedExceptionsWinAndNoSiteIsBothBlockedAndAllowed() {
        for target in [\Settings.blocked, \Settings.allowed] {
            for (blocked, allowed) in [([], []), (["a.com"], []), ([], ["a.com"])] as [([String], [String])] {
                for (pasted, excepted) in [("", ""), ("||a.com^", ""), ("", "@@||a.com^"), ("||a.com^", "@@||a.com^")] {
                    var s = Settings()
                    s.blocked = blocked; s.allowed = allowed
                    let parsed = DomainText.parse("\(pasted)\n\(excepted)")
                    s.addRules(parsed.domains, to: target)
                    s.addRules(parsed.allowed, to: \.allowed)
                    XCTAssertTrue(Set(s.blocked).isDisjoint(with: s.allowed))
                    let expected = !excepted.isEmpty ? \Settings.allowed : !pasted.isEmpty ? target : nil
                    if let expected { XCTAssertEqual(s[keyPath: expected], ["a.com"]) } else { XCTAssertEqual([s.blocked, s.allowed], [blocked, allowed]) }
                }
            }
        }
    }

    func testSeveral() {
        XCTAssertTrue(DomainText.isSeveral("a.com b.com"))
        XCTAssertTrue(DomainText.isSeveral("a.com\nb.com"))
        XCTAssertFalse(DomainText.isSeveral("  a.com  "))
    }

    func testExportsRoundTripThroughParse() {
        let domains = ["tracker.net", "ads.example.com"]
        let plain = DomainText.exportPlain(domains)
        XCTAssertEqual(plain, "ads.example.com\ntracker.net\n")
        XCTAssertEqual(DomainText.parse(plain).domains, ["ads.example.com", "tracker.net"])
        XCTAssertEqual(DomainText.parse(plain).skipped, 0)

        let hosts = DomainText.exportHosts(domains)
        XCTAssertEqual(hosts, "# Exported from wDNS\n0.0.0.0 ads.example.com\n0.0.0.0 tracker.net\n")
        XCTAssertEqual(DomainText.parse(hosts).domains, ["ads.example.com", "tracker.net"])
        XCTAssertEqual(DomainText.parse(hosts).skipped, 0)

        XCTAssertEqual(DomainText.exportPlain([]), "")
    }
}

final class WidgetStatusTests: XCTestCase {
    private func settings(on: Bool = true, network: String? = nil) -> Settings {
        var s = Settings()
        s.enabled = on
        s.offOnNetwork = network
        return s
    }

    func testOffWhenTurnedOff() {
        XCTAssertEqual(WidgetStatus(settings(on: false), WidgetSummary()), .off)
    }

    func testOffOnNetwork() {
        XCTAssertEqual(WidgetStatus(settings(network: "Office"), WidgetSummary()), .offOnNetwork("Office"))
    }

    func testDegraded() {
        XCTAssertEqual(WidgetStatus(settings(), WidgetSummary(macDegraded: true)), .degraded)
        XCTAssertEqual(WidgetStatus(settings(), WidgetSummary(macDegraded: false)), .protected)
        XCTAssertEqual(WidgetStatus(settings(), WidgetSummary()), .protected)
    }

    /// A widgets.json written before the new fields existed still loads.
    func testOldWidgetsFileDecodesWithoutTheNewFields() throws {
        let old = Data(#"{"filterOn":true,"blocked":{"total":3,"since":100,"buckets":{}}}"#.utf8)
        let summary = try JSONDecoder().decode(WidgetSummary.self, from: old)
        XCTAssertTrue(summary.filterOn)
        XCTAssertNil(summary.filterReady)
        XCTAssertNil(summary.macDegraded)
        XCTAssertEqual(summary.blocked.total, 3)
    }
}

final class LookupLogTests: XCTestCase {
    private func url() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("lookups-\(UUID().uuidString).json")
    }
    private func event(_ time: Double, block: Bool = true) -> LookupEvent {
        LookupEvent(time: time, name: "ads.example.com", app: "com.example", verdict: block ? Verdict.blockList.rawValue : Verdict.passDefault.rawValue)
    }

    func testCountsBlocksOnlyAndRemembersWhenCountingStarted() {
        let log = LookupLog(url: url())
        log.add(event(100, block: false))
        XCTAssertEqual(log.counted.total, 0)
        log.add(event(200))
        log.add(event(300))
        XCTAssertEqual(log.counted.total, 2)
        XCTAssertEqual(log.counted.since, 200)
        XCTAssertEqual(log.since(250).count, 1)
    }

    func testCapacityKeepsTheNewest() {
        let log = LookupLog(url: url(), capacity: 3)
        for t in 1...5 { log.add(event(Double(t) * 100)) }
        XCTAssertEqual(log.since(0).map(\.time), [300, 400, 500])
        XCTAssertEqual(log.counted.total, 5)
    }

    func testRepeatsMergeButStillCount() {
        let log = LookupLog(url: url())
        log.add(event(1000))
        log.add(event(1030))
        log.add(event(1070))
        XCTAssertEqual(log.since(0).map(\.time), [1000, 1070])
        XCTAssertEqual(log.counted.total, 3)
    }

    func testDroppedConnectionsDontCount() {
        let log = LookupLog(url: url())
        log.add(event(1000), counts: false)
        XCTAssertEqual(log.counted.total, 0)
        XCTAssertEqual(log.since(0).count, 1)
    }

    func testSurvivesARestartAndDropsWhatsOlderThanADay() {
        let file = url()
        let now = 1_000_000.0
        let log = LookupLog(url: file)
        log.add(event(now - LookupLog.keep - 1))
        log.add(event(now - 10))
        log.save(now: now)
        let reopened = LookupLog(url: file)
        XCTAssertEqual(reopened.since(0).map(\.time), [now - 10])
        XCTAssertEqual(reopened.counted.total, 2)
    }

    func testClearEmptiesTheLogAndTheCount() {
        let file = url()
        let log = LookupLog(url: file)
        log.add(event(5))
        log.clear()
        XCTAssertTrue(log.since(0).isEmpty)
        XCTAssertEqual(log.counted.total, 0)
        XCTAssertTrue(LookupLog(url: file).since(0).isEmpty)
    }
}

final class CustomListTests: XCTestCase {
    /// The id is how the iPhone finds a list in the server's manifest, so it
    /// must match server/pir/submissions.py list_id (test_submissions.py
    /// checks the same value there).
    func testIdMatchesTheServer() {
        XCTAssertEqual(CustomList(url: URL(string: "https://example.com/list.txt")!).id, "url-2903a3aa42833ffa")
    }

    func testOnlyHttpsAddresses() {
        XCTAssertNotNil(CustomList.url(from: " https://example.com/hosts "))
        XCTAssertNil(CustomList.url(from: "http://example.com/hosts"))
        XCTAssertNil(CustomList.url(from: "example.com/hosts"))
    }
}

final class ConnectionLogTests: XCTestCase {
    private func file() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("connections-\(UUID().uuidString).json") }

    func testCountsPerAppAndDomainAndKeepsFirstSeen() {
        let log = ConnectionLog(url: file())
        log.add(app: "com.a", host: "x.com", blocked: false, at: 100)
        log.add(app: "com.a", host: "x.com", blocked: true, at: 200)
        log.add(app: "com.b", host: "x.com", blocked: false, at: 150)
        let a = log.all().first { $0.app == "com.a" }!
        XCTAssertEqual([a.first, a.last], [100, 200])
        XCTAssertEqual([a.count, a.blocked], [2, 1])
        XCTAssertEqual(log.all().count, 2)
    }

    func testSurvivesARestartAndDropsAWeekOld() {
        let url = file()
        let log = ConnectionLog(url: url)
        log.add(app: "com.a", host: "old.com", blocked: false, at: 0)
        log.add(app: "com.a", host: "new.com", blocked: false, at: ConnectionLog.keep)
        log.save(now: ConnectionLog.keep + 1)
        XCTAssertEqual(ConnectionLog(url: url).all().map(\.host), ["new.com"])
    }

    func testCapacityDropsTheLeastRecentlySeen() {
        let log = ConnectionLog(url: file(), capacity: 10)
        for i in 0..<11 { log.add(app: "com.a", host: "h\(i).com", blocked: false, at: Double(i)) }
        XCTAssertFalse(log.all().contains { $0.host == "h0.com" })
        XCTAssertTrue(log.all().contains { $0.host == "h10.com" })
    }
}

final class ModeTests: XCTestCase {
    func testAModeTurnedOffStaysOffForItsWindow() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var mode = Mode(name: "Work", domains: ["reddit.com"], schedule: Schedule(days: 0b1111111, start: 0, end: 0))
        XCTAssertTrue(mode.isOn(at: now))
        mode.turnOff(at: now)
        XCTAssertFalse(mode.isOn(at: now))
        XCTAssertGreaterThan(mode.offUntil, UInt64(now.timeIntervalSince1970))
        mode.turnOn(at: now, for: 30)
        XCTAssertTrue(mode.isOn(at: now))
        XCTAssertEqual(mode.offUntil, 0, "turning on ends the turn off")
    }

    /// Through the C ABI: the settings reach the filter, which applies
    /// modes and allows for a while (core filter.rs).
    func testTheFilterAppliesModesAndAllowsForAWhile() {
        let now = Date()
        var s = Settings()
        s.enabled = true
        var mode = Mode(name: "Work", domains: ["reddit.com"])
        mode.turnOn(at: now)
        s.modes = [mode]
        s.allowedUntil = ["example.com": UInt64(now.timeIntervalSince1970) + 60]
        let matcher = Matcher()
        matcher.use(s)
        let blocked = matcher.check("old.reddit.com", app: nil)
        XCTAssertEqual(blocked.verdict, .blockUser)
        XCTAssertEqual(blocked.reason, "mode:Work")
        XCTAssertEqual(matcher.check("ads.example.com", app: nil).verdict, .passUserAllow)
        XCTAssertEqual(matcher.check("ads.example.com", app: nil, clock: .at(now.addingTimeInterval(61))).verdict, .passDefault)
        XCTAssertEqual(matcher.check("notreddit.com", app: nil).verdict, .passDefault)
    }

    func testReasonsReadAsSentences() {
        let e = LookupEvent(time: 0, name: "metrics.shop.com", app: "", verdict: 18, reason: "cname:t.tracker.net")
        XCTAssertEqual(e.reasonText, "Hidden tracker: secretly points to t.tracker.net")
        XCTAssertEqual(LookupEvent(time: 0, name: "x", app: "", verdict: 17, reason: "mode:Work").modeName, "Work")
    }
}

/// The one place modes turn on and off (apps, Shortcuts, widgets). The
/// on/off rule itself is proven in core (ModeState); this checks the wiring
/// and the end time widgets and the iPhone's monitor schedule on.
final class SetModeTests: XCTestCase {
    func testTimedAndUntilOff() {
        var settings = Settings()
        settings.modes = [Mode(name: "Work")]
        let id = settings.modes[0].id
        let now = Date(timeIntervalSince1970: 1_800_000_000)

        settings.setMode(id, on: true, for: 1800, at: now)
        XCTAssertTrue(settings.modes[0].isOn(at: now))
        XCTAssertEqual(settings.modes[0].endsAt(after: now), now.addingTimeInterval(1800))
        XCTAssertFalse(settings.modes[0].isOn(at: now.addingTimeInterval(1800)))

        settings.setMode(id, on: true, at: now)
        XCTAssertTrue(settings.modes[0].isOn(at: now.addingTimeInterval(30 * 86_400)))
        XCTAssertNil(settings.modes[0].endsAt(after: now), "until turned off has no end")

        settings.setMode(id, on: false, at: now)
        XCTAssertFalse(settings.modes[0].isOn(at: now))
        XCTAssertNil(settings.modes[0].endsAt(after: now))

        let before = settings
        settings.setMode("missing", on: true, at: now)
        XCTAssertEqual(settings, before)
    }

    func testFocus() {
        var settings = Settings()
        settings.modes = [Mode(name: "Work"), Mode(name: "Sleep")]
        settings.setFocusMode(settings.modes[1].id)
        XCTAssertEqual(settings.modes.map(\.focus), [false, true])
        settings.setFocusMode(nil)
        XCTAssertEqual(settings.modes.map(\.focus), [false, false])
    }

    func testSaveAndRemoveMode() {
        var settings = Settings()
        var work = Mode(name: "Work", domains: ["a.test"])
        settings.saveMode(work)
        work.domains = ["b.test"]
        settings.saveMode(work)
        XCTAssertEqual(settings.modes.count, 1)
        XCTAssertEqual(settings.modes[0].domains, ["b.test"])
        settings.removeMode(work.id)
        XCTAssertTrue(settings.modes.isEmpty)
    }
}

/// Blocked counts by time: what Home's charts and the Mac widget show.
final class BlockCountsTests: XCTestCase {
    /// Kolkata is UTC+5:30, so its days start on a half hour.
    private let calendar: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "Asia/Kolkata")!
        return c
    }()

    func testTodayCountsEveryBlockOfTheLocalDayEvenBeforeTheAppLooked() {
        let midnight = calendar.startOfDay(for: Date(timeIntervalSince1970: 1_800_000_000))
        var counts = BlockCounts()
        counts.add(at: midnight.timeIntervalSince1970 - 1)
        counts.add(at: midnight.timeIntervalSince1970)
        counts.add(at: midnight.timeIntervalSince1970 + 600)
        counts.add(at: midnight.timeIntervalSince1970 + 86_399)
        counts.add(at: midnight.timeIntervalSince1970 + 86_400)
        XCTAssertEqual(counts.today(at: midnight.addingTimeInterval(3600), calendar: calendar), 3)
        XCTAssertEqual(counts.today(at: midnight.addingTimeInterval(-1), calendar: calendar), 1)
        XCTAssertEqual(counts.total, 5)
        XCTAssertEqual(counts.since, midnight.timeIntervalSince1970 - 1)
    }

    func testSeriesByHourAndDayAndTrimming() {
        let midnight = calendar.startOfDay(for: Date(timeIntervalSince1970: 1_800_000_000))
        let now = midnight.addingTimeInterval(2 * 3600 + 60)
        var counts = BlockCounts()
        for t in [0.0, 10, 3600, 7200, 7230, -86_400] { counts.add(at: midnight.timeIntervalSince1970 + t) }
        XCTAssertEqual(counts.series(.hour, count: 3, at: now, calendar: calendar).map(\.blocked), [2, 1, 2])
        XCTAssertEqual(counts.series(.day, count: 2, at: now, calendar: calendar).map(\.blocked), [1, 5])
        XCTAssertEqual(counts.series(.day, count: 2, at: now, calendar: calendar).last?.start, midnight)
        counts.trim(now: midnight.timeIntervalSince1970 + BlockCounts.keep - 3600)
        XCTAssertEqual(counts.series(.day, count: 2, at: now, calendar: calendar).map(\.blocked), [0, 5], "a day older than 31 is dropped")
        XCTAssertEqual(counts.total, 6, "the total since counting started stays")
    }
}

final class RelayCheckTests: XCTestCase {
    func testBlockedDecisionAvoidsOfflineFalseAlarms() {
        XCTAssertFalse(RelayCheck.isBlocked(relay: .resolved, control: .resolved))
        XCTAssertFalse(RelayCheck.isBlocked(relay: .resolved, control: .failed))
        XCTAssertFalse(RelayCheck.isBlocked(relay: .failed, control: .failed), "offline should not flag relay blocked")
        XCTAssertFalse(RelayCheck.isBlocked(relay: .failed, control: .sinkholed))
        XCTAssertTrue(RelayCheck.isBlocked(relay: .failed, control: .resolved), "NXDOMAIN while control resolves means relay is blocked")
        XCTAssertTrue(RelayCheck.isBlocked(relay: .sinkholed, control: .resolved))
        XCTAssertTrue(RelayCheck.isBlocked(relay: .sinkholed, control: .failed))
    }

    func testResolveDetectsSinkholeLiterals() {
        XCTAssertEqual(RelayCheck.resolve("0.0.0.0"), .sinkholed)
        XCTAssertEqual(RelayCheck.resolve("127.0.0.1"), .sinkholed)
        XCTAssertEqual(RelayCheck.resolve("::"), .sinkholed)
        XCTAssertEqual(RelayCheck.resolve("::1"), .sinkholed)
        XCTAssertEqual(RelayCheck.resolve("::ffff:0.0.0.0"), .sinkholed)
        XCTAssertEqual(RelayCheck.resolve("::ffff:127.0.0.1"), .sinkholed)
        XCTAssertEqual(RelayCheck.resolve("64:ff9b::0.0.0.0"), .sinkholed)
        XCTAssertEqual(RelayCheck.resolve("64:ff9b::127.0.0.1"), .sinkholed)
        XCTAssertEqual(RelayCheck.resolve("1.1.1.1"), .resolved)
        XCTAssertEqual(RelayCheck.resolve("2606:4700:4700::1111"), .resolved)
    }
}

final class TunnelPacketTests: XCTestCase {
    private static func onesComplementCheck(_ chunks: [Data]) -> UInt16 {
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

    func testIPv4ParseAndReplyRoundTrip() {
        let dns = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
                        0x00, 0x01, 0x00, 0x01])
        let udpLen = UInt16(8 + dns.count)
        let total = UInt16(20 + Int(udpLen))
        var pkt = Data([0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xff), 0, 0, 0x40, 0, 64, 17, 0, 0,
                        10, 111, 222, 1, 10, 111, 222, 3,
                        0xc0, 0x01, 0x00, 53, UInt8(udpLen >> 8), UInt8(udpLen & 0xff), 0, 0])
        pkt.append(dns)

        guard let q = TunnelPacket.parse(pkt) else { return XCTFail("expected IPv4 DNS query") }
        XCTAssertFalse(q.isIPv6)
        XCTAssertEqual(q.src, Data([10, 111, 222, 1]))
        XCTAssertEqual(q.dst, Data([10, 111, 222, 3]))
        XCTAssertEqual(q.sport, 0xc001)
        XCTAssertEqual(q.dport, 53)
        XCTAssertEqual(q.dns, dns)

        let reply = TunnelPacket.reply(to: q, dns: dns)
        XCTAssertEqual(reply.count, pkt.count)
        XCTAssertEqual(reply.subdata(in: 12..<16), Data([10, 111, 222, 3]))
        XCTAssertEqual(reply.subdata(in: 16..<20), Data([10, 111, 222, 1]))
        XCTAssertEqual(Self.onesComplementCheck([reply.subdata(in: 0..<20)]), 0, "valid IPv4 header checksum")
        var pseudo = Data([10, 111, 222, 3, 10, 111, 222, 1, 0, 17, UInt8(udpLen >> 8), UInt8(udpLen & 0xff)])
        XCTAssertEqual(Self.onesComplementCheck([pseudo, reply.subdata(in: 20..<reply.count)]), 0, "valid IPv4 UDP checksum")
        pseudo.removeAll()
    }

    func testIPv6ParseAndReplyRoundTrip() {
        let dns = Data([0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01])
        let src = Data([0xfd, 0x11, 0x22, 0x22, 0x33, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        let dst = Data([0xfd, 0x11, 0x22, 0x22, 0x33, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3])
        let udpLen = UInt16(8 + dns.count)
        var pkt = Data([0x60, 0, 0, 0, UInt8(udpLen >> 8), UInt8(udpLen & 0xff), 17, 64])
        pkt.append(src)
        pkt.append(dst)
        pkt.append(contentsOf: [0xd4, 0x31, 0x00, 53, UInt8(udpLen >> 8), UInt8(udpLen & 0xff), 0, 0])
        pkt.append(dns)

        guard let q = TunnelPacket.parse(pkt) else { return XCTFail("expected IPv6 DNS query") }
        XCTAssertTrue(q.isIPv6)
        XCTAssertEqual(q.sport, 0xd431)
        XCTAssertEqual(q.dns, dns)

        let reply = TunnelPacket.reply(to: q, dns: dns)
        XCTAssertEqual(reply.subdata(in: 8..<24), dst)
        XCTAssertEqual(reply.subdata(in: 24..<40), src)
        var pseudo = Data()
        pseudo.append(dst)
        pseudo.append(src)
        pseudo.append(contentsOf: [0, 0, UInt8(udpLen >> 8), UInt8(udpLen & 0xff), 0, 0, 0, 17])
        XCTAssertEqual(Self.onesComplementCheck([pseudo, reply.subdata(in: 40..<reply.count)]), 0, "valid IPv6 UDP checksum")
    }

    func testTCPSYNPort53GetsRSTAck() {
        // IPv4 TCP SYN to port 53 with seq = 100
        let pkt = Data([
            0x45, 0x00, 0x00, 40, 0, 0, 0x40, 0, 64, 6, 0, 0,
            10, 111, 222, 1, 10, 111, 222, 3,
            0xab, 0xcd, 0x00, 53, 0, 0, 0, 100, 0, 0, 0, 0,
            0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ])
        XCTAssertNil(TunnelPacket.parse(pkt))
        guard let rst = TunnelPacket.tcpRST(for: pkt) else { return XCTFail("expected TCP RST") }
        XCTAssertEqual(rst.count, 40)
        XCTAssertEqual(rst[33], 0x14, "RST|ACK flags")
        XCTAssertEqual(rst[31], 101, "ack = seq + 1")
        XCTAssertEqual(Self.onesComplementCheck([rst.subdata(in: 0..<20)]), 0)
        let pseudo = Data([10, 111, 222, 3, 10, 111, 222, 1, 0, 6, 0, 20])
        XCTAssertEqual(Self.onesComplementCheck([pseudo, rst.subdata(in: 20..<40)]), 0)
    }

    func testClampUDPTruncatesOversizedRepliesAndStripsAdditional() {
        func queryWithEDNS(_ udpSize: UInt16?) -> Data {
            var q = Data([
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, udpSize == nil ? 0x00 : 0x01,
                0x01, 0x61, 0x00, 0x00, 0x01, 0x00, 0x01,
            ])
            if let udpSize {
                q.append(contentsOf: [0x00, 0x00, 0x29, UInt8(udpSize >> 8), UInt8(udpSize & 0xff), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            }
            return q
        }

        XCTAssertEqual(TunnelPacket.maxUDPDNS, 4048)

        let q1232 = queryWithEDNS(1232)
        let q4096 = queryWithEDNS(4096)
        let qPlain = queryWithEDNS(nil)
        XCTAssertEqual(TunnelPacket.ednsPayloadSize(in: q1232), 1232)
        XCTAssertEqual(TunnelPacket.ednsPayloadSize(in: q4096), 4096)
        XCTAssertNil(TunnelPacket.ednsPayloadSize(in: qPlain))

        // (a) 2500-byte reply passes unclamped when client advertises EDNS0 4096.
        let medium = Data(repeating: 0x42, count: 2500)
        XCTAssertEqual(TunnelPacket.clampUDP(query: q4096, response: medium), medium)
        XCTAssertEqual(TunnelPacket.clampUDP(query: qPlain, response: medium), medium)

        // (b) 1500-byte reply truncates with TC=1 when client advertises EDNS0 1232.
        let mid = Data(repeating: 0x42, count: 1500)
        let clamped1232 = TunnelPacket.clampUDP(query: q1232, response: mid)
        XCTAssertEqual(clamped1232.count, 19, "header + question without trailing OPT")
        XCTAssertEqual(clamped1232[2] & 0x82, 0x82, "QR=1 and TC=1")
        XCTAssertEqual(clamped1232[11], 0, "ARCOUNT=0")
        let small = Data(repeating: 0x42, count: 64)
        XCTAssertEqual(TunnelPacket.clampUDP(query: q1232, response: small), small)

        // EDNS0 sizes below 512 floor at RFC 1035 minimum of 512 bytes.
        let q256 = queryWithEDNS(256)
        XCTAssertEqual(TunnelPacket.clampUDP(query: q256, response: Data(repeating: 0x42, count: 512)).count, 512)
        XCTAssertEqual(TunnelPacket.clampUDP(query: q256, response: Data(repeating: 0x42, count: 513))[2] & 0x82, 0x82)

        // (c) >4048-byte reply truncates with TC=1 even with EDNS0 4096 or no OPT.
        let big = Data(repeating: 0x42, count: TunnelPacket.maxUDPDNS + 1)
        for q in [q4096, qPlain] {
            let clamped = TunnelPacket.clampUDP(query: q, response: big)
            XCTAssertEqual(clamped.count, 19)
            XCTAssertEqual(clamped[2] & 0x82, 0x82, "QR=1 and TC=1")
            XCTAssertEqual(clamped[11], 0, "ARCOUNT=0")
        }
    }

    private func makeQuery(id: UInt16, labels: [String], qtype: UInt16 = 1, qclass: UInt16 = 1) -> Data {
        var d = Data([UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        for label in labels {
            d.append(UInt8(label.utf8.count))
            d.append(contentsOf: label.utf8)
        }
        d.append(0)
        d.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xff), UInt8(qclass >> 8), UInt8(qclass & 0xff)])
        return d
    }

    private func makeAResponse(for query: Data, ttl: UInt32, rcode: UInt8 = 0, tc: Bool = false) -> Data {
        var d = Data(query)
        d[2] = 0x81 | (tc ? 0x02 : 0x00)
        d[3] = 0x80 | (rcode & 0x0f)
        d[6] = 0x00; d[7] = 0x01 // ANCOUNT = 1
        d.append(contentsOf: [0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01])
        d.append(contentsOf: [UInt8((ttl >> 24) & 0xff), UInt8((ttl >> 16) & 0xff), UInt8((ttl >> 8) & 0xff), UInt8(ttl & 0xff)])
        d.append(contentsOf: [0x00, 0x04, 93, 184, 216, 34])
        return d
    }

    private func makeNXDomainWithSOA(for query: Data, rrTTL: UInt32, soaMin: UInt32) -> Data {
        var d = Data(query)
        d[2] = 0x81; d[3] = 0x83 // QR=1, NXDOMAIN
        d[8] = 0x00; d[9] = 0x01 // NSCOUNT = 1
        // Minimal SOA RDATA: 1-byte root mname, 1-byte root rname, 4x4-byte timers + 4-byte minimum (22 bytes).
        d.append(contentsOf: [0xc0, 0x0c, 0x00, 0x06, 0x00, 0x01])
        d.append(contentsOf: [UInt8((rrTTL >> 24) & 0xff), UInt8((rrTTL >> 16) & 0xff), UInt8((rrTTL >> 8) & 0xff), UInt8(rrTTL & 0xff)])
        d.append(contentsOf: [0x00, 22, 0x00, 0x00])
        d.append(contentsOf: Array(repeating: 0, count: 16))
        d.append(contentsOf: [UInt8((soaMin >> 24) & 0xff), UInt8((soaMin >> 16) & 0xff), UInt8((soaMin >> 8) & 0xff), UInt8(soaMin & 0xff)])
        return d
    }

    func testDoHWireZeroRestoreIDAndFailoverEndpoints() {
        let query = makeQuery(id: 0xab34, labels: ["example", "com"])
        let zeroed = DoHWire.zeroID(query)
        XCTAssertEqual(zeroed[0], 0)
        XCTAssertEqual(zeroed[1], 0)
        XCTAssertEqual(zeroed.dropFirst(2), query.dropFirst(2))

        let sliced = Data([0xff, 0xff] + Array(query)).dropFirst(2)
        let restored = DoHWire.restoreID(zeroed, from: sliced)
        XCTAssertEqual(restored[0], 0xab)
        XCTAssertEqual(restored[1], 0x34)

        XCTAssertEqual(DoHWire.secondary(for: URL(string: "https://1.1.1.1/dns-query")!)?.absoluteString, "https://1.0.0.1/dns-query")
        XCTAssertEqual(DoHWire.secondary(for: URL(string: "https://9.9.9.9/dns-query")!)?.absoluteString, "https://149.112.112.112/dns-query")
        XCTAssertNil(DoHWire.secondary(for: URL(string: "https://8.8.8.8/dns-query")!))
        XCTAssertNil(DoHWire.secondary(for: URL(string: "http://1.1.1.1/dns-query")!))
        XCTAssertNil(DoHWire.secondary(for: URL(string: "https://1.1.1.1/other")!))
    }

    func testTunnelDNSCacheHitTTLCountdownExpiryAndKeys() {
        let cache = TunnelDNSCache(capacity: 2)
        let cf = URL(string: "https://1.1.1.1/dns-query")!
        let q9 = URL(string: "https://9.9.9.9/dns-query")!
        let q1 = makeQuery(id: 0x1122, labels: ["EXAMPLE", "COM"])
        let q2 = makeQuery(id: 0x3344, labels: ["example", "com"])
        let qAAAA = makeQuery(id: 0x5566, labels: ["example", "com"], qtype: 28)
        let ans = makeAResponse(for: q1, ttl: 60)

        cache.put(ans, for: q1, upstream: cf, now: 100)
        XCTAssertEqual(cache.count, 1)

        // Case-insensitive qname hit restores caller transaction ID and counts down TTL.
        guard let hit = cache.get(for: q2, upstream: cf, now: 112.4) else {
            return XCTFail("expected cache hit")
        }
        XCTAssertEqual(hit[0], 0x33)
        XCTAssertEqual(hit[1], 0x44)
        let ttlOffset = q2.count + 6
        let remainingTTL = (UInt32(hit[ttlOffset]) << 24) | (UInt32(hit[ttlOffset + 1]) << 16)
            | (UInt32(hit[ttlOffset + 2]) << 8) | UInt32(hit[ttlOffset + 3])
        XCTAssertEqual(remainingTTL, 47)

        // Separate keys for qtype and upstream.
        XCTAssertNil(cache.get(for: qAAAA, upstream: cf, now: 112))
        XCTAssertNil(cache.get(for: q2, upstream: q9, now: 112))

        // Expires once TTL elapses.
        XCTAssertNil(cache.get(for: q2, upstream: cf, now: 160))
        XCTAssertEqual(cache.count, 0)

        // Skips TTL=0, SERVFAIL, and TC=1 responses.
        cache.put(makeAResponse(for: q1, ttl: 0), for: q1, upstream: cf, now: 200)
        cache.put(makeAResponse(for: q1, ttl: 60, rcode: 2), for: q1, upstream: cf, now: 200)
        cache.put(makeAResponse(for: q1, ttl: 60, tc: true), for: q1, upstream: cf, now: 200)
        XCTAssertEqual(cache.count, 0)

        // NXDOMAIN caches capped by SOA minimum.
        let qMiss = makeQuery(id: 0x0102, labels: ["missing", "example"])
        cache.put(makeNXDomainWithSOA(for: qMiss, rrTTL: 300, soaMin: 20), for: qMiss, upstream: cf, now: 200)
        XCTAssertNotNil(cache.get(for: qMiss, upstream: cf, now: 219))
        XCTAssertNil(cache.get(for: qMiss, upstream: cf, now: 220))

        // Capacity eviction drops least recently used entry.
        let qA = makeQuery(id: 1, labels: ["a", "test"])
        let qB = makeQuery(id: 2, labels: ["b", "test"])
        let qC = makeQuery(id: 3, labels: ["c", "test"])
        cache.put(makeAResponse(for: qA, ttl: 60), for: qA, upstream: cf, now: 300)
        cache.put(makeAResponse(for: qB, ttl: 60), for: qB, upstream: cf, now: 301)
        XCTAssertNotNil(cache.get(for: qA, upstream: cf, now: 302)) // touches A
        cache.put(makeAResponse(for: qC, ttl: 60), for: qC, upstream: cf, now: 303)
        XCTAssertEqual(cache.count, 2)
        XCTAssertNotNil(cache.get(for: qA, upstream: cf, now: 304))
        XCTAssertNil(cache.get(for: qB, upstream: cf, now: 304))
        XCTAssertNotNil(cache.get(for: qC, upstream: cf, now: 304))

        // clear() empties cache and rejects stale epoch inserts.
        let staleEpoch = cache.epoch
        cache.clear()
        XCTAssertEqual(cache.count, 0)
        cache.put(makeAResponse(for: qA, ttl: 60), for: qA, upstream: cf, expectedEpoch: staleEpoch, now: 305)
        XCTAssertEqual(cache.count, 0)
    }

    func testTunnelDNSCacheDoTAndResolverSwitchInvalidation() {
        let cache = TunnelDNSCache(capacity: 4)
        let doh = URL(string: "https://1.1.1.1/dns-query")!
        let dotA = URL(string: "dot://dns.example")!
        let dotB = URL(string: "dot://dns.example:8853")!
        let q1 = makeQuery(id: 0x0a0b, labels: ["example", "org"])
        let q2 = makeQuery(id: 0x0c0d, labels: ["example", "org"])

        let e1 = cache.epoch
        cache.put(makeAResponse(for: q1, ttl: 120), for: q1, upstream: dotA, expectedEpoch: e1, now: 100)
        XCTAssertNil(cache.get(for: q2, upstream: doh, now: 105))
        XCTAssertNil(cache.get(for: q2, upstream: dotB, now: 105))
        guard let hit = cache.get(for: q2, upstream: dotA, now: 105) else { return XCTFail("expected DoT hit") }
        XCTAssertEqual([hit[0], hit[1]], [0x0c, 0x0d])

        // Resolver switch clears cache and rejects an in-flight response from before the switch.
        cache.clear()
        XCTAssertEqual(cache.count, 0)
        cache.put(makeAResponse(for: q1, ttl: 120), for: q1, upstream: dotA, expectedEpoch: e1, now: 106)
        cache.put(makeAResponse(for: q1, ttl: 120), for: q1, upstream: doh, expectedEpoch: cache.epoch, now: 106)
        XCTAssertNil(cache.get(for: q2, upstream: dotA, now: 107))
        XCTAssertNotNil(cache.get(for: q2, upstream: doh, now: 107))
    }
}

final class AppleListTests: XCTestCase {
    private func bundledLists(_ file: String) throws -> [CatalogList] {
        struct Feed: Decodable { let lists: [CatalogList] }
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: file, withExtension: "json"))
        return try JSONDecoder().decode(Feed.self, from: Data(contentsOf: url)).lists
    }

    func testRecommendedListsForEachMode() throws {
        let dns = try bundledLists("dns-lists")
        let all = try dns + bundledLists("url-lists")
        let base = ["hagezi-pro", "hagezi-tif"]
        XCTAssertEqual(Catalog.recommendedSelection([], from: dns), base)
        XCTAssertEqual(Catalog.recommendedSelection([], from: all), base + ["url-paths"])

        let keep = ["url-custom", "hagezi-gambling", "url-paths"]
        let selected = keep + ["hagezi-light", "hagezi-ultimate", "hagezi-pro", "hagezi-pro"]
        let result = Catalog.recommendedSelection(selected, from: dns)
        XCTAssertEqual(result, keep + base)
        XCTAssertEqual(Catalog.recommendedSelection(result, from: all), result)
        XCTAssertEqual(Catalog.recommendedSelection(selected, from: []), selected)
    }

    func testEveryBundledListHasDetails() throws {
        for file in ["dns-lists", "url-lists"] {
            let lists = try bundledLists(file)
            XCTAssertFalse(lists.isEmpty)
            for list in lists {
                XCTAssertNotEqual(list.details, list.flavor, list.id)
                XCTAssertFalse(list.details.isEmpty, list.id)
                XCTAssertEqual(list.url.scheme, "https", list.id)
                XCTAssertEqual(list.cadenceLabel.first?.isUppercase, true, list.id)
            }
        }
    }

    func testOverlapNamesCoveringList() throws {
        XCTAssertEqual(Catalog.guidance("hagezi-fake", selected: ["hagezi-pro"]), "Already included in Ads & Trackers (Pro).")
        XCTAssertEqual(Catalog.guidance("hagezi-popupads", selected: ["hagezi-pro"]), "Already included in Ads & Trackers (Pro).")
        XCTAssertEqual(Catalog.guidance("hagezi-native-apple", selected: ["hagezi-ultimate"]), "Already included in Ads & Trackers (Ultimate).")
        XCTAssertEqual(Catalog.guidance("hagezi-fake", selected: ["hagezi-tif"]), "Already included in Malware & Phishing.")
        XCTAssertEqual(Catalog.guidance("hagezi-native-apple", selected: ["hagezi-pro"]), "Some of these rules are already in Ads & Trackers.")
    }

    func testNativeListsAndOverlap() {
        XCTAssertTrue(Catalog.visible("hagezi-native-apple", selected: []))
        XCTAssertFalse(Catalog.visible("hagezi-native-windows", selected: []))
        XCTAssertTrue(Catalog.visible("hagezi-native-roku", selected: ["hagezi-native-roku"]))
        XCTAssertNil(Catalog.guidance("hagezi-pro", selected: ["hagezi-pro"]))
        XCTAssertNil(Catalog.guidance("hagezi-fake", selected: ["hagezi-light"]))
        XCTAssertEqual(Catalog.overlapNote("hagezi-fake", selected: ["hagezi-tif", "hagezi-fake"]), "Already included in Malware & Phishing.")
        XCTAssertEqual(Catalog.overlapNote("hagezi-popupads", selected: ["hagezi-pro", "hagezi-popupads"]), "Already included in Ads & Trackers (Pro).")
        XCTAssertEqual(Catalog.overlapNote("oisd-big", selected: ["hagezi-pro", "oisd-big"]), "Overlaps with Ads & Trackers (Pro).")
        XCTAssertNil(Catalog.overlapNote("oisd-big", selected: ["oisd-big"]))
        XCTAssertNil(Catalog.guidance("hagezi-popupads", selected: ["hagezi-normal"]))
        XCTAssertNotNil(Catalog.guidance("hagezi-popupads", selected: ["hagezi-pro"]))
        XCTAssertNotNil(Catalog.guidance("hagezi-ultimate", selected: []))
    }

    func testTierGroupsEnforceSingleSelection() throws {
        let hageziGroups = Catalog.tierGroups(forMaintainer: "HaGeZi")
        let multi = try XCTUnwrap(hageziGroups.first { $0.id == "hagezi-multi" })
        let gambling = try XCTUnwrap(hageziGroups.first { $0.id == "hagezi-gambling" })
        let oisd = try XCTUnwrap(Catalog.tierGroups(forMaintainer: "sjhgvr").first)
        XCTAssertEqual(Catalog.toggling("hagezi-pro-plus", on: true, selected: ["hagezi-pro", "hagezi-tif"]), ["hagezi-tif", "hagezi-pro-plus"])
        XCTAssertEqual(Catalog.selectTier("hagezi-gambling-medium", in: gambling, selected: ["hagezi-pro", "hagezi-gambling"]), ["hagezi-pro", "hagezi-gambling-medium"])
        XCTAssertEqual(Catalog.selectTier("oisd-big", in: oisd, selected: ["oisd-small", "hagezi-pro"]), ["hagezi-pro", "oisd-big"])
        XCTAssertEqual(Catalog.selectTier(nil, in: multi, selected: ["hagezi-pro", "hagezi-tif"]), ["hagezi-tif"])
    }

    func testEmptyListsDoNotEnterFilterBuilds() {
        let manifest = Manifest(version: "1", lists: [.init(id: "empty", keys: 0), .init(id: "good", keys: 12)])
        XCTAssertEqual(manifest.usableIDs(["missing", "empty", "good"]), ["good"])
        XCTAssertTrue(manifest.usableIDs(["empty"]).isEmpty)
    }

    func testRetiredListsAreIgnoredWhereverTheyWereSaved() throws {
        let retired = "stevenblack-unified"
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "dns-lists", withExtension: "json"))
        struct File: Decodable { var lists: [CatalogList] }
        let catalog = try JSONDecoder().decode(File.self, from: Data(contentsOf: url)).lists
        XCTAssertFalse(catalog.isEmpty)
        XCTAssertFalse(catalog.contains { Catalog.retiredListIDs.contains($0.id) })
        let saved = try JSONDecoder().decode(
            Settings.self, from: Data(#"{"selectedLists":["stevenblack-unified","hagezi-tif","url-paths"]}"#.utf8)
        )
        XCTAssertEqual(saved.dnsListIDs(excluding: ["url-paths"]), ["hagezi-tif"])
        XCTAssertEqual(saved.effectiveLists(planAllowed: true), ["hagezi-tif", "url-paths"])
        XCTAssertNil(Catalog.url(for: retired, settings: saved))
        let sections = Catalog.sections(includePaths: true, advancedMode: true, selected: saved.selectedLists, allLists: catalog)
        XCTAssertTrue(sections.flatMap(\.items).contains { $0.id == "list:dandelionsprout-antimalware" })
        XCTAssertFalse(sections.flatMap(\.items).contains { $0.id == "list:\(retired)" })
        // The only list someone had: nothing to build, and nothing waiting on a download.
        var only = Settings()
        only.selectedLists = [retired]
        XCTAssertTrue(only.dnsListIDs().isEmpty)
        XCTAssertTrue(only.effectiveLists(planAllowed: true).isEmpty)
        // Versions of the app that still offer it skip it once the server doesn't publish it.
        XCTAssertEqual(Manifest(version: "1", lists: [.init(id: "hagezi-tif", keys: 1)]).usableIDs(saved.selectedLists), ["hagezi-tif"])
    }

    func testAdvancedModeDefaultsAndLegacyCustomListMigration() throws {
        XCTAssertFalse(Settings().advancedMode)
        let legacyWithCustom = try JSONDecoder().decode(
            Settings.self,
            from: Data(#"{"customLists":[{"id":"custom-1","url":"https://example.com/list.txt"}]}"#.utf8)
        )
        XCTAssertTrue(legacyWithCustom.advancedMode)
        XCTAssertFalse(legacyWithCustom.localOnly)

        let explicitOff = try JSONDecoder().decode(
            Settings.self,
            from: Data(#"{"customLists":[{"id":"custom-1","url":"https://example.com/list.txt"}],"advancedMode":false}"#.utf8)
        )
        XCTAssertFalse(explicitOff.advancedMode)
    }

    func testCatalogSectionsGroupByPurposeAndRespectAdvancedMode() {
        func stub(_ id: String, recommended: Bool = false) -> CatalogList {
            CatalogList(id: id, name: id, flavor: id, url: URL(string: "https://example.com/\(id).txt")!,
                        maintainer: "Test", license: "GPL-3.0", homepage: URL(string: "https://example.com")!,
                        cadence: "daily", recommended: recommended)
        }
        let dns = [
            stub("hagezi-light"), stub("hagezi-pro", recommended: true), stub("hagezi-tif", recommended: true),
            stub("hagezi-nsfw"), stub("hagezi-gambling"), stub("hagezi-anti-piracy"),
            stub("hagezi-whitelist-referral"), stub("hagezi-fake"), stub("hagezi-popupads"),
            stub("hagezi-native-apple"), stub("hagezi-hoster"), stub("hagezi-dyndns"),
            stub("hagezi-doh-bypass"), stub("hagezi-urlshortener"), stub("oisd-big"),
            stub("dandelionsprout-antimalware"),
        ]
        let paths = [stub("url-paths", recommended: true)]
        let all = dns + paths

        let basicWithPaths = Catalog.sections(includePaths: true, advancedMode: false, selected: ["hagezi-pro", "url-paths"], allLists: all)
        XCTAssertEqual(basicWithPaths.map(\.id), ["ads-privacy", "security", "content", "compatibility"])
        XCTAssertEqual(basicWithPaths.flatMap(\.items).count, 7)

        let basicDNSOnly = Catalog.sections(includePaths: false, advancedMode: false, selected: ["hagezi-pro"], allLists: all)
        XCTAssertEqual(basicDNSOnly.flatMap(\.items).count, 6)

        let advanced = Catalog.sections(includePaths: true, advancedMode: true, selected: ["hagezi-pro", "url-paths"], allLists: all)
        XCTAssertEqual(advanced.map(\.id), [
            "ads-privacy", "security", "content", "compatibility",
            "extra-protection", "network-restrictions", "alternative-lists",
        ])

        let preserved = Catalog.sections(includePaths: false, advancedMode: false, selected: ["hagezi-pro", "oisd-big"], allLists: all)
        XCTAssertTrue(preserved.contains { $0.id == "alternative-lists" })

        let featuredWithLight = Catalog.featuredLists(includePaths: false, selected: ["hagezi-light"], dnsLists: dns, pathLists: paths)
        XCTAssertFalse(featuredWithLight.contains { $0.id == "hagezi-pro" })
        XCTAssertTrue(featuredWithLight.contains { $0.id == "hagezi-light" })
    }

    func testCustomListFormatsAndMissingCounts() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try "||0-0nr5ojm-c-69.online^\n||actor^$doc\n||africa^$doc,domain=~nation.africa\n||1.0.0.1^".write(to: file, atomically: true, encoding: .utf8)
        let report = try Core.listReport(path: file.path)
        XCTAssertEqual(report.acceptedTotal, 2)
        XCTAssertEqual(report.rejectedTotal, 2)
        func status(_ name: String, _ count: Int? = nil, published: Bool = true) -> String {
            CustomList(url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/" + name)!)
                .status(count: count, published: published)
        }
        let dga = CustomList(url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/adblock/dga30.txt")!)
        var settings = Settings()
        settings.selectList(dga)
        XCTAssertEqual(settings.listCount(in: settings.selectedLists) { _ in nil }, 1)
        XCTAssertEqual(settings.listCount(in: settings.selectedLists) { _ in 0 }, 1)
        XCTAssertEqual(settings.listCount(in: settings.selectedLists) { _ in 42 }, 2)
        XCTAssertTrue(dga.status(count: nil, published: true).contains("dga7.txt"))
        XCTAssertFalse(dga.status(count: nil, published: false, sizeLimited: false).contains("dga7.txt"))
        XCTAssertNotEqual(status("list.txt"), status("spam-tlds-ublock.txt"))
        XCTAssertNotEqual(status("dga30.txt"), status("doh-ips.txt"))
        XCTAssertNotEqual(status("list.txt"), status("list.txt", 0))
        XCTAssertNotEqual(status("list.txt"), status("list.txt", published: false))
        XCTAssertTrue(status("list.txt", 42).contains("42"))
    }

    func testPrefilterSyncingAutomaticUpdate() throws {
        var auto = Prefilter(
            tag: "202612180330-2-100-1000", bitCount: 1000, hashCount: 7, murmurSeed: 2,
            databaseVersion: "202612180330", bitsFile: "prefilter-2.bits",
            lists: ["hagezi-pro"], allowed: [], blocked: [], customLists: [], waiting: [],
            automaticUpdate: true
        )
        auto.probe = "new.example"
        auto.previousProbe = .init(tag: "previous", site: "old.example")
        let saved = try JSONDecoder().decode(Prefilter.self, from: JSONEncoder().encode(auto))
        XCTAssertEqual(saved.probe(for: "previous"), "old.example")
        XCTAssertEqual(saved.probe(for: auto.tag), "new.example")
        XCTAssertNil(saved.probe(for: "unrelated"))
        XCTAssertNil(saved.probe(for: nil))
        XCTAssertFalse(saved.needsCacheRefresh(delivered: "previous", resetFor: nil))
        XCTAssertTrue(saved.needsCacheRefresh(delivered: saved.tag, resetFor: "previous"))
        XCTAssertFalse(saved.needsCacheRefresh(delivered: saved.tag, resetFor: saved.tag))
        XCTAssertTrue(auto.isSyncingAutomaticUpdate(delivered: "202612170330-1-100-1000"))
        XCTAssertFalse(auto.isSyncingAutomaticUpdate(delivered: "202612180330-2-100-1000"))
        XCTAssertFalse(auto.isSyncingAutomaticUpdate(delivered: nil))
        XCTAssertFalse(auto.isSyncingAutomaticUpdate(delivered: ""))

        let manual = Prefilter(
            tag: "202612180330-3-100-1000", bitCount: 1000, hashCount: 7, murmurSeed: 3,
            databaseVersion: "202612180330", bitsFile: "prefilter-3.bits",
            lists: ["hagezi-pro"], allowed: [], blocked: [], customLists: [], waiting: [],
            automaticUpdate: false
        )
        XCTAssertFalse(manual.isSyncingAutomaticUpdate(delivered: "202612170330-1-100-1000"))

        // Regression: a nightly rebuild after an undelivered manual edit must NOT
        // reclassify the pending manual edit as an automatic update.
        let delivered = "202612170330-1-100-1000"
        XCTAssertFalse(manual.tag == delivered || manual.isSyncingAutomaticUpdate(delivered: delivered))
        XCTAssertTrue(auto.tag == delivered || auto.isSyncingAutomaticUpdate(delivered: delivered))
        XCTAssertTrue(manual.tag == manual.tag || manual.isSyncingAutomaticUpdate(delivered: manual.tag))

        // Backwards compatibility: older prefilter.json without automaticUpdate decodes as false.
        let legacyJSON = """
        {"tag":"t1","bitCount":100,"hashCount":7,"murmurSeed":1,"databaseVersion":"v1","bitsFile":"p.bits"}
        """.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(Prefilter.self, from: legacyJSON)
        XCTAssertFalse(decoded.automaticUpdate)
    }

    // MARK: Setup and the live test

    func testListLookupFindsParentsAndNamesTheFirstList() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try "a.test\nads.example.com\n".write(to: dir.appendingPathComponent("one.txt"), atomically: true, encoding: .utf8)
        // No newline at the end, and longer than one 256 KB chunk.
        let filler = (0..<30_000).map { "filler\($0).example.net" }.joined(separator: "\n")
        try (filler + "\nsite.com/ads").write(to: dir.appendingPathComponent("two.txt"), atomically: true, encoding: .utf8)
        func list(_ site: String) -> String? { ListLookup.firstList(with: site, in: ["missing", "one", "two"], directory: dir) }
        XCTAssertEqual(list("x.ads.example.com"), "one")
        XCTAssertEqual(list("WWW.a.test"), "one")
        XCTAssertEqual(list("site.com/ads/banner.js"), "two")
        XCTAssertNil(list("example.com"), "a parent of a listed name isn't listed")
        XCTAssertNil(list("site.com"), "a listed path doesn't block the site")
        XCTAssertNil(list("notads.example.com.evil.org"))
        XCTAssertEqual(ListLookup.key("www.com/a.js"), "www.com/a.js")
    }

    func testListLookupBinarySearchHandlesEdgesEmptyAndLargeBatch() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let empty = dir.appendingPathComponent("empty.txt")
        try Data().write(to: empty)
        XCTAssertTrue(ListLookup.intersect(empty, with: ["a.com"]).isEmpty)

        let sorted = dir.appendingPathComponent("sorted.txt")
        let lines = (0..<1_000).map { String(format: "d%04d.example.com", $0) }
        try (lines.joined(separator: "\n") + "\n").write(to: sorted, atomically: true, encoding: .utf8)

        let edges: Set<String> = ["d0000.example.com", "d0500.example.com", "d0999.example.com", "missing.example.com", "000.example.com", "zzz.example.com"]
        XCTAssertEqual(ListLookup.intersect(sorted, with: edges), ["d0000.example.com", "d0500.example.com", "d0999.example.com"])

        // No trailing newline still finds last line.
        let noTrailingNL = dir.appendingPathComponent("nonl.txt")
        try lines.joined(separator: "\n").write(to: noTrailingNL, atomically: true, encoding: .utf8)
        XCTAssertEqual(ListLookup.intersect(noTrailingNL, with: ["d0000.example.com", "d0999.example.com", "missing"]), ["d0000.example.com", "d0999.example.com"])

        // Large batch (> 64) falls back to linear scan cleanly.
        let large = Set((0..<80).map { String(format: "d%04d.example.com", $0 * 10) }).union(["nope.example.com"])
        XCTAssertEqual(ListLookup.intersect(sorted, with: large).count, 80)

        // Unsorted file falls back cleanly when detected or requested.
        let unsorted = dir.appendingPathComponent("unsorted.txt")
        try "zeta.com\nalpha.com\nmiddle.com\n".write(to: unsorted, atomically: true, encoding: .utf8)
        XCTAssertEqual(ListLookup.intersect(unsorted, with: ["alpha.com", "zeta.com"]), ["alpha.com", "zeta.com"])
        XCTAssertEqual(ListLookup.intersect(unsorted, with: ["middle.com"], sorted: false), ["middle.com"])
    }

    func testManifestDecodesVerifiedBloomsAndHasPaths() throws {
        let json = """
        {
          "version": "202612250330",
          "base": "v/202612250330/",
          "lists": [
            {"id": "hagezi-pro", "keys": 300000, "has_paths": false},
            {"id": "url-paths", "keys": 12000, "has_paths": true},
            {"id": "custom-paths", "keys": 50, "has_paths": true}
          ],
          "url_paths_bloom": {"bit_count": 460000, "hash_count": 27, "seed": 11, "tolerance": 1e-8},
          "verified_blooms": {
            "url-paths": {"bit_count": 460000, "hash_count": 27, "seed": 11, "tolerance": 1e-8},
            "hagezi-pro,url-paths": {"bit_count": 12000000, "hash_count": 27, "seed": 99, "tolerance": 1e-8}
          }
        }
        """.data(using: .utf8)!
        let manifest = try Manifest.read(json)
        XCTAssertEqual(manifest.lists.first { $0.id == "hagezi-pro" }?.has_paths, false)
        XCTAssertEqual(manifest.lists.first { $0.id == "custom-paths" }?.has_paths, true)
        XCTAssertEqual(manifest.verifiedBloom(for: ["url-paths", "hagezi-pro"])?.seed, 99)
        XCTAssertEqual(manifest.verifiedBloom(for: ["url-paths"])?.seed, 11)
        XCTAssertNil(manifest.verifiedBloom(for: ["hagezi-pro"]))
        XCTAssertNil(manifest.verifiedBloom(for: []))

        // Older manifest without verified_blooms still falls back for url-paths only.
        let legacy = """
        {
          "version": "202612240330",
          "lists": [{"id": "url-paths", "keys": 1000}],
          "url_paths_bloom": {"bit_count": 40000, "hash_count": 27, "seed": 7}
        }
        """.data(using: .utf8)!
        let legacyManifest = try Manifest.read(legacy)
        XCTAssertNil(legacyManifest.lists[0].has_paths)
        XCTAssertEqual(legacyManifest.verifiedBloom(for: ["url-paths"])?.seed, 7)
        XCTAssertNil(legacyManifest.verifiedBloom(for: ["hagezi-pro"]))
    }

    func testLiveTestOnlyCountsABlockYouAskedFor() {
        XCTAssertTrue(LiveTest.Result(list: "Ads", verdict: .blocked).provesBlocking)
        // Another blocker's block, a pass and no answer prove nothing.
        XCTAssertFalse(LiveTest.Result(list: nil, verdict: .blocked).provesBlocking)
        XCTAssertFalse(LiveTest.Result(list: "Ads", verdict: .allowed).provesBlocking)
        XCTAssertFalse(LiveTest.Result(list: "Ads", verdict: .unknown).provesBlocking)
    }

    func testPickProbePrefersStableAdServerOverUnusualFirstLine() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let tif = dir.appendingPathComponent("hagezi-tif.txt")
        let pro = dir.appendingPathComponent("hagezi-pro.txt")
        try "0--0----------------------------------------------------------0.app\n0--k.com\nbadsite.example\n"
            .write(to: tif, atomically: true, encoding: .utf8)
        try "0--4.com\ndoubleclick.net\nexample.org\n"
            .write(to: pro, atomically: true, encoding: .utf8)

        // Prefers a well-known ad server even when another list comes first.
        XCTAssertEqual(ListLookup.pickProbe(in: [tif.path, pro.path], allowed: [], preferred: LiveTest.adServers), "doubleclick.net")
        // Skips an allowed ad server and falls back to a normal short domain instead of the 63-char double-hyphen host.
        XCTAssertEqual(ListLookup.pickProbe(in: [tif.path, pro.path], allowed: ["doubleclick.net"], preferred: LiveTest.adServers), "badsite.example")
        // Falls back to the unusual domain only when nothing cleaner is available.
        let weirdOnly = dir.appendingPathComponent("weird.txt")
        try "0--0----------------------------------------------------------0.app\n"
            .write(to: weirdOnly, atomically: true, encoding: .utf8)
        XCTAssertEqual(ListLookup.pickProbe(in: [weirdOnly.path], allowed: [], preferred: LiveTest.adServers), "0--0----------------------------------------------------------0.app")
    }

    func testSetupAsksOnlyOnceReadyAndClear() {
        for bits in 0..<16 {
            let gate = SetupGate(filterReady: bits & 1 != 0, checkedConflicts: bits & 2 != 0, conflict: bits & 4 != 0, busy: bits & 8 != 0)
            XCTAssertEqual(gate.canAsk, bits == 3)
        }
    }

    /// "Not Found" only for a site nothing blocks, that doesn't resolve while other sites do.
    func testLiveTestSaysWhenASiteDoesNotExist() {
        let lookups: [RelayCheck.Lookup] = [.resolved, .sinkholed, .failed]
        for verdict in [LiveTest.Verdict.blocked, .allowed, .unknown] {
            for listed in [true, false] {
                for site in lookups {
                    for control in lookups {
                        let missing = verdict != .blocked && !listed && site == .failed && control == .resolved
                        XCTAssertEqual(LiveTest.confirm(verdict, listed: listed, site: site, control: control), missing ? .notFound : verdict)
                    }
                }
            }
        }
    }

    /// Every license reads as whole paragraphs, with every word still there in order.
    func testLicensesKeepEveryWord() throws {
        let files = Bundle(for: Self.self).urls(forResourcesWithExtension: "txt", subdirectory: nil) ?? []
        XCTAssertEqual(files.count, 5)
        func words(_ text: String) -> [String] {
            text.replacingOccurrences(of: "<br>", with: "").split(whereSeparator: \.isWhitespace).map(String.init)
                .filter { !$0.allSatisfy { "=-*—#•".contains($0) } || $0 == "--" }
        }
        for file in files {
            let license = try String(contentsOf: file, encoding: .utf8)
            let read = LicenseParagraph.read(license)
            XCTAssertEqual(words(read.map(\.text).joined(separator: "\n")), words(license), file.lastPathComponent)
            XCTAssertTrue(read.contains { !$0.isHeading && $0.text.count > 200 }, file.lastPathComponent)
            XCTAssertTrue(read[0].isHeading, file.lastPathComponent)
        }
    }

    /// What each filtering method tells the server, for every stored combination.
    func testFilterMethodDecidesWhatReachesTheServer() {
        for bits in 0..<8 {
            var s = Settings()
            s.localOnly = bits & 1 != 0
            s.urlPathFiltering = bits & 2 != 0
            s.urlFilterOnly = bits & 4 != 0
            let method = s.filterMethod
            XCTAssertEqual(method.asksServer, !s.localOnly && (s.urlPathFiltering || s.urlFilterOnly))
            XCTAssertEqual(method.sendsAdditions, !s.localOnly && s.urlFilterOnly)
        }
    }

    @MainActor
    func testTurnOnOpensSetupOnlyForSomeoneWhoSkippedIt() {
        let setup = Setup()
        var showing: Bool { !Setup().dismissed } // as the next launch sees it

        setup.dismiss(isOff: true) // Not Now
        XCTAssertFalse(showing)
        XCTAssertFalse(setup.openIfSkipped(choseMethod: true)) // picked a method in Settings since
        XCTAssertFalse(showing)
        XCTAssertTrue(setup.openIfSkipped(choseMethod: false))
        XCTAssertTrue(showing)

        setup.dismiss(isOff: false) // finished
        XCTAssertFalse(setup.openIfSkipped(choseMethod: false))

        setup.dismiss(isOff: true)
        setup.turnedOn() // from the menu bar, Control Center or Shortcuts
        XCTAssertFalse(setup.openIfSkipped(choseMethod: false))
        XCTAssertFalse(showing)
    }

    // MARK: The state machine

    /// Every combination of facts, on both platforms: the first true one in
    /// this order decides, and nothing wrong ever reads as Protected.
    func testUsingTheURLFilterBringsTheListOfAddressesInsideSites() {
        for start in FilterMethod.allCases {
            for method in FilterMethod.allCases {
                var s = Settings()
                s.selectedLists = ["hagezi-pro"]
                s.use(start)
                s.use(method)
                XCTAssertEqual(s.filterMethod, method)
                if method != .local { XCTAssertEqual(s.selectedLists.filter { $0 == "url-paths" }.count, 1) }
            }
        }
    }

    func testDevicesThatChangeApartEndUpTheSame() {
        var phone = Settings(), mac = Settings()
        phone.selectedLists = ["hagezi-pro-plus"]; phone.blocked = ["a.com", "b.com"]
        mac.selectedLists = ["hagezi-pro"]; mac.enabled = true; mac.localOnly = true
        var p = SyncedChoices(), m = SyncedChoices()
        p.note(phone, at: 100); m.note(mac, at: 100)
        func exchange() {
            let all = p.merged(with: m)
            XCTAssertEqual(all, m.merged(with: p))
            p = all; m = all
            phone = all.applied(to: phone); mac = all.applied(to: mac)
        }
        exchange()
        // A fresh install's default list doesn't come back on a device that dropped it.
        XCTAssertEqual(mac.selectedLists, ["hagezi-pro-plus"])
        XCTAssertEqual(mac.blocked, ["a.com", "b.com"])
        XCTAssertTrue(mac.enabled && mac.localOnly && !phone.localOnly, "a device's own state stays")

        // Both change while apart: neither change is lost, and removals carry over.
        phone.removeRules(["a.com"], from: \.blocked)
        phone.selectList(CustomList(url: URL(string: "https://x.org/list.txt")!))
        mac.addRules(["b.com", "c.com"], to: \.allowed) // b.com was blocked: the later choice wins
        mac.modes = [Mode(id: "m", name: "Work", onUntil: 99)]
        p.note(phone, at: 200); m.note(mac, at: 300)
        exchange()
        for s in [phone, mac] {
            XCTAssertEqual(s.blocked, [])
            XCTAssertEqual(Set(s.allowed), ["b.com", "c.com"])
            XCTAssertEqual(s.customLists.map(\.url.absoluteString), ["https://x.org/list.txt"])
            XCTAssertEqual(s.modes.map(\.name), ["Work"])
        }
        XCTAssertEqual(phone.modes[0].onUntil, 0, "a mode that's on stays on its own device")
        XCTAssertEqual(mac.modes[0].onUntil, 99)

        // Settled: nothing more to send or apply.
        let before = p
        p.note(phone, at: 400); m.note(mac, at: 400)
        XCTAssertEqual(p, before); XCTAssertEqual(m, before)
        XCTAssertEqual(before.applied(to: phone), phone); XCTAssertEqual(before.applied(to: mac), mac)
    }

    func testWhatBrokeASiteComesFirst() {
        let requests = [("https://shop.com/", PageRequest.Kind.page), ("https://ads.net/a.gif?x=1", .media), ("https://t.co.uk/s.js", .script),
                        ("https://login.shop.com/v1/auth", .media), ("https://login.shop.com/v1/auth", .fetch), ("data:text/plain,x", .other)]
            .map { PageRequest(url: $0.0, kind: $0.1) }
        let sites = PageRequest.sites(in: requests, paths: true)
        XCTAssertEqual(sites.map(\.site), ["ads.net/a.gif", "login.shop.com/v1/auth", "shop.com", "t.co.uk/s.js"])
        XCTAssertEqual(sites[1].kind, .fetch)
        XCTAssertEqual(PageRequest.sites(in: requests, paths: false).map(\.site), ["ads.net", "login.shop.com", "shop.com", "t.co.uk"])
        let ranked = PageRequest.ranked(sites.filter { $0.site != "shop.com" }.map { .init(site: $0.site, kind: $0.kind, reason: "On a list") }, page: "www.shop.com")
        XCTAssertEqual(ranked.map(\.site), ["login.shop.com/v1/auth", "t.co.uk/s.js", "ads.net/a.gif"])
    }

    func testOldPreferencesMoveOverOnce() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let plist = folder.appendingPathComponent("skula.wDNS.plist"), paid = Date(timeIntervalSinceReferenceDate: 800_000_000)
        func write(_ values: [String: Any]) throws {
            try PropertyListSerialization.data(fromPropertyList: values, format: .binary, options: 0).write(to: plist)
        }
        try write(["onboarded": true, "menuBar": false, "planPaidUntil": paid, "cacheResetFor": "tag", "macURLFilterCount": 42,
                   "publishedRuleCounts": ["a": 1], "mode-apps-x": try JSONEncoder().encode(["app"]), "NSWindow Frame": "0 0"])
        SavedFolder.moveIn(plist, to: folder)
        XCTAssertEqual(Saved<Bool>("onboarded", in: folder).load(), true)
        XCTAssertEqual(Saved<Bool>("menuBar", in: folder).load(), false)
        XCTAssertEqual(Saved<Date>("planPaidUntil", in: folder).load(), paid)
        XCTAssertEqual(Saved<String>("cacheResetFor", in: folder).load(), "tag")
        XCTAssertEqual(Saved<Int>("macURLFilterCount", in: folder).load(), 42)
        XCTAssertEqual(Saved<[String: Int]>("publishedRuleCounts", in: folder).load(), ["a": 1])
        XCTAssertEqual(Saved<[String]>("mode-apps-x", in: folder).load(), ["app"])
        XCTAssertFalse(Saved<String>("NSWindow Frame", in: folder).exists)
        // Forgotten since: a second launch doesn't bring it back.
        Saved<String>("cacheResetFor", in: folder).save(nil)
        SavedFolder.moveIn(plist, to: folder)
        XCTAssertFalse(Saved<String>("cacheResetFor", in: folder).exists)
    }

    func testProtectionStateForEveryCombinationOfFacts() {
        let problems: [ProtectionState.Problem?] = [nil, .filterNotLoaded, .filterIgnored, .filterFailed("e"), .replacedByVPN, .noLists,
                                                    .extensionSilent, .resolverDown, .wifiSignIn, .urlPathsNotWorking(nil), .urlPathsNotWorking("err")]
        for bits in 0..<512 {
            func has(_ n: Int) -> Bool { bits & (1 << n) != 0 }
            for problem in problems {
                let facts = ProtectionState.Facts(
                    needsApproval: has(0), working: has(1) ? "w" : nil, needsPlan: has(8), pausingSoon: has(2), paused: has(3),
                    offNetwork: has(4) ? "home" : nil, changesPending: has(5), conflict: has(6), problem: problem, on: has(7)
                )
                let state = ProtectionState(facts)
                let expected: ProtectionState =
                    has(0) ? .needsApproval : has(1) ? .working("w") : has(8) ? .needsPlan(canUseStandard: true) : has(2) ? .pausingSoon : has(3) ? .paused
                    : has(6) ? .conflict : !has(7) ? .off : has(4) ? .offOnNetwork("home") : has(5) ? .changesPending
                    : problem.map { .notBlocking($0) } ?? .protected
                XCTAssertEqual(state, expected)
                let clear = bits == 0b1000_0000 && problem == nil
                XCTAssertEqual(state == .protected, clear)
                // Whatever is wrong explains itself, and offers a way out unless it passes by itself.
                if case .notBlocking(let p) = state {
                    XCTAssertNotNil(state.reason)
                    XCTAssertEqual(state.action == nil, p == .wifiSignIn)
                }
            }
        }
    }

    /// Losing the plan leads to the free version, not to a page that sells.
    func testAnEndedPlanOffersStandard() {
        XCTAssertEqual(ProtectionState(.init(needsPlan: true, on: true)).action, .useStandard)
        XCTAssertEqual(ProtectionState(.init(needsPlan: true, hasStandard: false, on: true)).action, .seePlans)
    }

    func testUnexpectedLocalStopStaysArmedUntilRecheck() {
        XCTAssertEqual(LocalDNSAlert.delay, 8)
        XCTAssertEqual(LocalDNSAlert.loss(wanted: true, enabled: false, status: .disconnected, rechecked: false), .reconnecting)
        XCTAssertEqual(LocalDNSAlert.loss(wanted: true, enabled: true, status: .disconnected, rechecked: true), .stopped)
        for status in [NEVPNStatus.connected, .connecting, .reasserting] {
            XCTAssertNil(LocalDNSAlert.loss(wanted: true, enabled: true, status: status, rechecked: true))
        }
        XCTAssertNil(LocalDNSAlert.loss(wanted: false, enabled: false, status: .invalid, rechecked: true))
    }

    func testLocalAlertReasonsAndIntent() {
        for reason in [NEProviderStopReason.configurationDisabled, .superceded, .providerFailed, .userInitiated] {
            XCTAssertNil(LocalDNSAlert.problem(for: reason, wanted: false, alerts: true))
            XCTAssertNil(LocalDNSAlert.problem(for: reason, wanted: true, alerts: false))
            XCTAssertEqual(LocalDNSAlert.problem(for: reason, wanted: true, alerts: true),
                           reason == .superceded ? .replacedByVPN : .filterNotLoaded)
        }
        for reason in [NEProviderStopReason.sleep, .appUpdate, .noNetworkAvailable, .unrecoverableNetworkChange, .idleTimeout] {
            XCTAssertNil(LocalDNSAlert.problem(for: reason, wanted: true, alerts: true))
        }
    }

    func testLocalAlertsAreOptInAndDeviceSpecific() throws {
        var settings = try JSONDecoder().decode(Settings.self, from: Data("{}".utf8))
        XCTAssertFalse(settings.localDNSAlerts)
        settings.localDNSAlerts = true
        XCTAssertTrue(try JSONDecoder().decode(Settings.self, from: JSONEncoder().encode(settings)).localDNSAlerts)
        XCTAssertTrue(settings.restoring(Settings()).localDNSAlerts)
        XCTAssertFalse(Settings().restoring(settings).localDNSAlerts)
    }

    func testDiagnosticResolverHidesCustomHosts() {
        let url = URL(string: "https://private.example/dns-query")!
        for resolver in [Resolver.custom(url), .tls("private.example"), .plain("192.0.2.1")] {
            XCTAssertEqual(resolver.diagnosticName, String(localized: "Custom"))
        }
        XCTAssertEqual(Resolver.system.diagnosticName, Resolver.system.name)
    }

    func testProtectionAlertFiresOnceAfterProtectedAndClearsOnRecoveryOrOff() {
        var alert = ProtectionAlert()
        // Never fires on launch before protection was active.
        XCTAssertNil(alert.update(.notBlocking(.filterNotLoaded)))
        XCTAssertNil(alert.update(.conflict))

        // Arms on .protected, ignores transient states and wifiSignIn.
        XCTAssertNil(alert.update(.protected))
        XCTAssertNil(alert.update(.working("Checking…")))
        XCTAssertNil(alert.update(.changesPending))
        XCTAssertNil(alert.update(.notBlocking(.wifiSignIn)))

        // Fires once when blocking stops unexpectedly.
        let event = alert.update(.notBlocking(.filterNotLoaded))
        XCTAssertEqual(event, .notify(title: "wDNS stopped blocking", body: ProtectionState.Problem.filterNotLoaded.reason))
        XCTAssertNil(alert.update(.notBlocking(.filterNotLoaded)), "doesn't repeat while still stopped")
        XCTAssertNil(alert.update(.conflict), "doesn't repeat for another failure before recovery")

        // Clears on recovery and re-arms.
        XCTAssertEqual(alert.update(.protected), .clear)
        XCTAssertNil(alert.update(.protected))
        XCTAssertNotNil(alert.update(.conflict))

        // Turning off or pausing clears the alert and disarms so subsequent failures stay quiet.
        XCTAssertEqual(alert.update(.paused), .clear)
        XCTAssertNil(alert.update(.notBlocking(.filterNotLoaded)))
        XCTAssertNil(alert.update(.off))
        XCTAssertNil(alert.update(.notBlocking(.extensionSilent)))
    }

    // MARK: The plan

    func testPlanRule() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        func allows(_ entitled: Bool = false, revoked: Bool = false, paid: TimeInterval? = nil) -> Bool {
            PlanRule.allows(required: true, entitled: entitled, revoked: revoked, paidUntil: paid.map { now + $0 }, now: now)
        }
        XCTAssertFalse(allows(), "never paid")
        XCTAssertTrue(allows(true))
        XCTAssertTrue(allows(paid: -3600), "an hour late: maybe offline at renewal")
        XCTAssertTrue(allows(paid: -PlanRule.leeway + 1))
        XCTAssertFalse(allows(paid: -PlanRule.leeway))
        XCTAssertFalse(allows(revoked: true, paid: 86_400), "a refund ends it at once")
        XCTAssertTrue(allows(true, revoked: true), "refunded, then bought again")
        XCTAssertTrue(PlanRule.allows(required: false, entitled: false, revoked: true, paidUntil: nil, now: now), "free in the alpha")
    }

    func testEverywhereStackingStateMachineAndLists() {
        let catalogDNS: Set<String> = ["hagezi-pro", "hagezi-tif", "hagezi-light", "oisd-big"]
        func stub(_ id: String, recommended: Bool = false) -> CatalogList {
            CatalogList(id: id, name: id, flavor: "", url: URL(string: "https://example.com/\(id).txt")!,
                        maintainer: "Test", license: "MIT", homepage: URL(string: "https://example.com")!,
                        cadence: "daily", recommended: recommended)
        }
        let dnsStubs = [stub("hagezi-pro", recommended: true), stub("hagezi-tif", recommended: true), stub("oisd-big")]
        let pathStubs = [stub("url-paths", recommended: true)]

        var s = Settings()
        s.selectedLists = ["hagezi-pro", "hagezi-tif", "url-paths"]
        let custom = CustomList(url: URL(string: "https://example.com/custom.txt")!)
        s.selectList(custom)

        // Hidden for free/unpaid users and non-urlFilterOnly modes.
        s.use(.local)
        s.setEverywhere(true)
        XCTAssertEqual(s.everywhereStage(planAllowed: true), .hidden)
        XCTAssertEqual(s.everywhereStage(planAllowed: false), .hidden)
        XCTAssertEqual(s.effectiveLists(planAllowed: true, catalogDNSIDs: catalogDNS), s.selectedLists)

        s.use(.localAndURLPaths)
        XCTAssertEqual(s.everywhereStage(planAllowed: true), .hidden)
        XCTAssertEqual(s.effectiveLists(planAllowed: true, catalogDNSIDs: catalogDNS), s.selectedLists)

        // Paid URL-filter-only: available when off, active when opted in, hidden when unpaid.
        s.use(.urlFilterOnly)
        s.setEverywhere(false)
        XCTAssertEqual(s.everywhereStage(planAllowed: false), .hidden)
        XCTAssertEqual(s.everywhereStage(planAllowed: true), .available)
        XCTAssertEqual(s.effectiveLists(planAllowed: true, catalogDNSIDs: catalogDNS), s.selectedLists)

        s.setEverywhere(true)
        XCTAssertEqual(s.everywhereStage(planAllowed: false), .hidden)
        XCTAssertEqual(s.everywhereStage(planAllowed: true), .active)
        XCTAssertEqual(s.effectiveLists(planAllowed: true, catalogDNSIDs: catalogDNS), ["url-paths", custom.id])
        XCTAssertEqual(s.effectiveLists(planAllowed: false, catalogDNSIDs: catalogDNS), s.selectedLists)
        // Disabled build flag (published 1.0) hides Everywhere UI and restores all whole-site lists even for alpha testers who opted in.
        XCTAssertEqual(s.everywhereStage(planAllowed: true, featureEnabled: false), .hidden)
        XCTAssertFalse(s.isEverywhereActive(planAllowed: true, featureEnabled: false))
        XCTAssertEqual(s.effectiveLists(planAllowed: true, catalogDNSIDs: catalogDNS, featureEnabled: false), s.selectedLists)
        // Turning Everywhere on keeps selectedLists untouched for other devices / iCloud sync.
        XCTAssertTrue(s.selectedLists.contains("hagezi-pro"))
        XCTAssertTrue(s.selectedLists.contains("hagezi-tif"))

        // Auto-enables url-paths if missing when opting in.
        var noPaths = Settings()
        noPaths.use(.urlFilterOnly)
        noPaths.selectedLists = ["hagezi-pro"]
        noPaths.setEverywhere(true)
        XCTAssertTrue(noPaths.selectedLists.contains("url-paths"))
        XCTAssertEqual(noPaths.effectiveLists(planAllowed: true, catalogDNSIDs: catalogDNS), ["url-paths"])

        // CloudSync never syncs device-local `everywhere`.
        var synced = SyncedChoices()
        synced.note(s, at: 10)
        let before = synced
        s.setEverywhere(false)
        synced.note(s, at: 20)
        XCTAssertEqual(synced, before)

        // Settings.restoring keeps the device's own `everywhere` choice.
        s.setEverywhere(true)
        var backup = Settings()
        backup.everywhere = false
        XCTAssertTrue(s.restoring(backup).everywhere)

        // Catalog helpers omit catalog DNS lists and empty tiers when includeDNS is false.
        let featured = Catalog.featuredLists(includePaths: true, selected: ["url-paths"], includeDNS: false,
                                             dnsLists: dnsStubs, pathLists: pathStubs)
        XCTAssertEqual(featured.map(\.id), ["url-paths"])
        let sections = Catalog.sections(includePaths: true, advancedMode: true, selected: ["url-paths"],
                                        includeDNS: false, dnsIDs: catalogDNS, allLists: dnsStubs + pathStubs)
        XCTAssertEqual(sections.flatMap(\.items).map(\.id), ["list:url-paths"])

        // Resolver.name and isEverywhere recognize wDNS Everywhere endpoints.
        XCTAssertEqual(Resolver.custom(URL(string: "https://d.wdns.app/abc123")!).name, "wDNS Everywhere")
        XCTAssertTrue(Resolver.custom(URL(string: "https://d.wdns.app/abc123")!).isEverywhere)
        XCTAssertEqual(Resolver.tls("abc123.d.wdns.app").name, "wDNS Everywhere")
        XCTAssertTrue(Resolver.tls("abc123.d.wdns.app").isEverywhere)
        XCTAssertFalse(Resolver.cloudflare.isEverywhere)
    }

    func testAuditRegressionInvariants() async throws {
        // 1. Settings deduplicates duplicate IDs without trapping on import/restore.
        var dup = Settings()
        let custom = CustomList(url: URL(string: "https://example.com/list.txt")!)
        dup.customLists = [custom, custom]
        let m = Mode(id: "same", name: "Work", domains: ["x.com"])
        dup.modes = [m, m]
        let restored = Settings().restoring(dup)
        XCTAssertEqual(restored.customLists.count, 1)
        XCTAssertEqual(restored.modes.count, 1)

        // 2. CloudSync merge is commutative and resolves conflicting exclusive tiers deterministically.
        var sA = Settings(); sA.selectedLists = ["hagezi-pro"]
        sA.modes = [Mode(id: "m1", name: "Work", domains: ["a.com"])]
        var sB = Settings(); sB.selectedLists = ["hagezi-ultimate"]
        sB.modes = [Mode(id: "m1", name: "Work", domains: ["b.com"])]
        var cA = SyncedChoices(); cA.note(sA, at: 100)
        var cB = SyncedChoices(); cB.note(sB, at: 100)
        XCTAssertEqual(cA.merged(with: cB), cB.merged(with: cA))
        cB.note(sB, at: 200)
        let applied = cA.merged(with: cB).applied(to: Settings(), exclusiveTierGroups: [["hagezi-pro", "hagezi-ultimate"]])
        XCTAssertEqual(applied.selectedLists.filter { ["hagezi-pro", "hagezi-ultimate"].contains($0) }, ["hagezi-ultimate"])

        // 3. ConnectionLog trims entries older than 7 days on read and save even when idle.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let connURL = dir.appendingPathComponent("connections.json")
        let log = ConnectionLog(url: connURL, now: 1_000_000)
        log.add(app: "com.test.app", host: "old.example", blocked: true, at: 1_000_000)
        log.save(now: 1_000_000)
        XCTAssertEqual(log.all(now: 1_000_000 + ConnectionLog.keep + 1).count, 0)

        // 4. LookupLog persists blocked counts even for deduplicated repeat events.
        let lookupURL = dir.appendingPathComponent("lookups.json")
        let lookups = LookupLog(url: lookupURL)
        let ev = LookupEvent(time: 1_000_000, name: "ad.example", app: "com.test.app", verdict: Verdict.blockList.rawValue, reason: nil)
        lookups.add(ev)
        lookups.save(now: 1_000_000)
        lookups.add(LookupEvent(time: 1_000_010, name: "ad.example", app: "com.test.app", verdict: Verdict.blockList.rawValue, reason: nil))
        lookups.save(now: 1_000_010)
        let reloaded = LookupLog(url: lookupURL)
        XCTAssertEqual(reloaded.counted.total, 2)

        // 5. DoHWire.matchesQuestion rejects mismatched questions and non-responses.
        let q1 = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                       0x01, 0x61, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01])
        var rOK = q1; rOK[2] = 0x81
        var rBad = rOK; rBad[13] = 0x62 // b.com instead of a.com
        XCTAssertTrue(DoHWire.matchesQuestion(rOK, query: q1))
        XCTAssertFalse(DoHWire.matchesQuestion(rBad, query: q1))
        XCTAssertFalse(DoHWire.matchesQuestion(q1, query: q1))

        // 6. Negative checks proving tightened kernel laws reject broken implementations.
        let alertKernel = ProtectionAlertTransitionKernel()
        XCTAssertEqual(alertKernel.eventFor(wasArmed: true, wasAlerted: false, kind: 3), 1)
        XCTAssertEqual(alertKernel.eventFor(wasArmed: true, wasAlerted: true, kind: 3), 0)
        XCTAssertEqual(alertKernel.eventFor(wasArmed: true, wasAlerted: true, kind: 0), 2)
        // Transient states and repeated failures preserve state (0 = disarmed, 1 = armed, 2 = armed + alerted).
        XCTAssertEqual(alertKernel.nextState(wasArmed: true, wasAlerted: false, kind: 2), 1)
        XCTAssertEqual(alertKernel.nextState(wasArmed: true, wasAlerted: true, kind: 2), 2)
        XCTAssertEqual(alertKernel.nextState(wasArmed: true, wasAlerted: true, kind: 3), 2)
        XCTAssertEqual(alertKernel.nextState(wasArmed: true, wasAlerted: true, kind: 1), 0)
        let evKernel = EverywhereStackingKernel()
        XCTAssertEqual(evKernel.stage(featureEnabled: false, planAllowed: true, isURLFilterOnly: true, everywhereEnabled: true), 0)
        XCTAssertEqual(evKernel.stage(featureEnabled: true, planAllowed: true, isURLFilterOnly: true, everywhereEnabled: false), 1)
        XCTAssertEqual(evKernel.stage(featureEnabled: true, planAllowed: true, isURLFilterOnly: true, everywhereEnabled: true), 2)

        // 7. Partial Mac URL-path outage says "Blocking Ad Sites Only" and never fires "wDNS stopped blocking".
        let partialState = ProtectionState(.init(problem: .urlPathsNotWorking("Waiting for system"), on: true))
        XCTAssertEqual(partialState.title, "Blocking Ad Sites Only")
        XCTAssertEqual(partialState.reason, "Waiting for system")
        var alert = ProtectionAlert()
        XCTAssertNil(alert.update(.protected))
        XCTAssertNil(alert.update(partialState))

        // 8. Settings.mutate uses wall-clock-seeded monotonic revisions, skips no-ops, and recovers from backup.
        let settingsFile = dir.appendingPathComponent("settings.json")
        let backupFile = dir.appendingPathComponent("settings.backup.json")
        let (first, _) = try Settings.mutate(at: settingsFile, backupURL: backupFile) { $0.enabled = true }
        XCTAssertGreaterThan(first.revision, 1_000_000_000_000)
        let (noop, _) = try Settings.mutate(at: settingsFile, backupURL: backupFile) { _ in }
        XCTAssertEqual(noop.revision, first.revision)
        let (second, _) = try Settings.mutate(at: settingsFile, backupURL: backupFile) { $0.blocked = ["ads.example"] }
        XCTAssertGreaterThan(second.revision, first.revision)
        try Data("corrupt".utf8).write(to: settingsFile)
        let recovered = Settings.loadChecked(from: settingsFile, backupURL: backupFile)
        XCTAssertFalse(recovered.failed)
        XCTAssertEqual(recovered.settings.blocked, ["ads.example"])
        try FileManager.default.removeItem(at: backupFile)
        let unrecoverable = Settings.loadChecked(from: settingsFile, backupURL: backupFile)
        XCTAssertTrue(unrecoverable.failed)

        // 9. CloudSync.applying merges concurrent local additions & removals without dropping remote edits.
        var base = Settings(); base.revision = 10; base.blocked = ["base.example", "drop-me.example"]
        var remote = Settings(); remote.blocked = ["base.example", "drop-me.example", "remote.example"]
        var localBase = SyncedChoices(); localBase.note(base, at: 100)
        var remoteChoices = SyncedChoices(); remoteChoices.note(remote, at: 200)
        let mergedChoices = localBase.merged(with: remoteChoices)
        var concurrentLocal = base
        concurrentLocal.revision = 11
        concurrentLocal.blocked = ["base.example", "local-edit.example"]
        let appliedConcurrent = mergedChoices.applying(to: concurrentLocal, baseRevision: 10, localBase: localBase, at: 200)
        XCTAssertEqual(Set(appliedConcurrent.blocked), ["base.example", "remote.example", "local-edit.example"])

        // 10. Plan.start registers onChange even in alpha builds (required == false).
        let alphaPlan = await MainActor.run { Plan(required: false, savedIn: dir) }
        var planCallbacks = 0
        await MainActor.run { alphaPlan.start { planCallbacks += 1 } }
        await alphaPlan.refreshAndTell()
        XCTAssertEqual(planCallbacks, 1)
        let alphaJWS = await alphaPlan.entitlementJWS
        XCTAssertNil(alphaJWS)

        // 11. CloudSync.compacted preserves initial default-off markers (at == 1).
        var noDefault = Settings()
        noDefault.selectedLists = []
        var initialChoices = SyncedChoices()
        initialChoices.note(noDefault, at: 1_700_000_000)
        let compacted = initialChoices.compacted(now: 1_700_000_000.0, forgetAfter: 180 * 86_400)
        let appliedToFresh = compacted.applied(to: Settings())
        XCTAssertEqual(appliedToFresh.selectedLists, [])

        // 12. FilterFeed.partitionLists uses fixedBloom fast path with allows and passes them to buildBloomRequest.
        let manifest = Manifest(
            version: "v1",
            base: "v/v1/",
            lists: [.init(id: "hagezi-pro", keys: 100), .init(id: "url-paths", keys: 50, has_paths: true)],
            url_paths_bloom: .init(bit_count: 1024, hash_count: 7, seed: 42, tolerance: 1e-8),
            verified_blooms: ["hagezi-pro,url-paths": .init(bit_count: 4096, hash_count: 7, seed: 99, tolerance: 1e-8)]
        )
        let partWithAllow = FilterFeed.partitionLists(
            availableIDs: ["hagezi-pro", "url-paths"],
            manifest: manifest,
            catalogAllowIDs: [],
            hasUserAllows: true,
            hasUserBlocks: false
        )
        XCTAssertNotNil(partWithAllow.fixedBloom)
        var passedAllows: [String] = []
        let _: Int = try FilterFeed.buildBloomRequest(
            listPaths: ["/tmp/a.txt"], superset: nil, allowed: ["ok.example"],
            fixedBloom: partWithAllow.fixedBloom, bitsFile: "test.bits"
        ) { _, _, allow, _, _, _, _, _ in
            passedAllows = allow
            return 0
        }
        XCTAssertEqual(passedAllows, ["ok.example"])
    }

    /// `/submit` gets the App Store's transaction only when there is one.
    func testSubmitSendsTheTransaction() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [RefusingServer.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let url = try XCTUnwrap(URL(string: "https://submit.invalid/submit"))
        for (jws, sent) in [("a.b.c", "a.b.c"), ("", nil), (nil, nil)] as [(String?, String?)] {
            // Refused, so no receipt is saved and nothing is skipped.
            let problem = await FilterFeed.submit(to: url, token: "token", domains: ["ads.example"], lists: [], jws: jws, session: session)
            XCTAssertEqual(problem, "submit answered 401")
            let request = try XCTUnwrap(RefusingServer.last.withLock { $0 })
            XCTAssertEqual(request.value(forHTTPHeaderField: "X-App-Store-JWS"), sent)
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer token")
        }
    }

    func testPrefilterCapacityAndOverLimitError() throws {
        // 1.92M keys at 1e-8 needs ~73.5M bits, well over Apple's 60M-bit cap.
        let largeBits = PrefilterCapacity.bits(forRules: 1_917_135)
        XCTAssertGreaterThan(largeBits, PrefilterCapacity.maxBits)
        XCTAssertEqual(PrefilterCapacity.overLimitBits(neededBits: largeBits), largeBits - PrefilterCapacity.maxBits)
        XCTAssertEqual(PrefilterCapacity.overLimitBits(neededBits: 40_000_000), 0)

        // Built prefilter with recorded neededBitCount reports exact over-limit bits.
        let built = Prefilter(
            tag: "v1-1", bitCount: PrefilterCapacity.maxBits, neededBitCount: 73_503_477,
            hashCount: 22, murmurSeed: 1, databaseVersion: "v1", bitsFile: "prefilter.bits",
            lists: ["hagezi-pro", "hagezi-tif", "hagezi-gambling"], allowed: [], blocked: [], customLists: [], waiting: []
        )
        let exact = try XCTUnwrap(PrefilterCapacity.snapshot(
            selectedLists: ["hagezi-pro", "hagezi-tif", "hagezi-gambling"],
            allowlistIDs: ["hagezi-whitelist-referral"],
            blockedCount: 0,
            ruleCount: { _ in 100 },
            prefilter: built,
            builtMatchesSelection: true,
            builtRuleCount: 1_917_135,
            overLimitFailure: nil
        ))
        XCTAssertFalse(exact.estimated)
        XCTAssertTrue(exact.isOverLimit)
        XCTAssertEqual(exact.overLimitBits, 13_503_477)

        // Pending selection switches to live estimate and ignores allowlists.
        let counts = ["hagezi-tif": 900_000, "hagezi-gambling": 800_000, "hagezi-whitelist-referral": 500_000]
        let pending = try XCTUnwrap(PrefilterCapacity.snapshot(
            selectedLists: ["hagezi-tif", "hagezi-gambling", "hagezi-whitelist-referral"],
            allowlistIDs: ["hagezi-whitelist-referral"],
            blockedCount: 0,
            ruleCount: { counts[$0] },
            prefilter: built,
            builtMatchesSelection: false,
            builtRuleCount: 0,
            overLimitFailure: nil
        ))
        XCTAssertTrue(pending.estimated)
        XCTAssertEqual(pending.neededBits, PrefilterCapacity.bits(forRules: 1_700_000))
        XCTAssertTrue(pending.isOverLimit)

        // Exact failure record overrides estimate when the selection matches.
        let failure = PrefilterCapacity.OverLimitRecord(
            lists: ["hagezi-tif", "hagezi-gambling"], blockedCount: 0, neededBits: 68_000_000
        )
        let fromFailure = try XCTUnwrap(PrefilterCapacity.snapshot(
            selectedLists: ["hagezi-tif", "hagezi-gambling", "hagezi-whitelist-referral"],
            allowlistIDs: ["hagezi-whitelist-referral"],
            blockedCount: 0,
            ruleCount: { counts[$0] },
            prefilter: built,
            builtMatchesSelection: false,
            builtRuleCount: 0,
            overLimitFailure: failure
        ))
        XCTAssertFalse(fromFailure.estimated)
        XCTAssertEqual(fromFailure.overLimitBits, 8_000_000)

        // Structured FFI error parses into PrefilterLimitError.
        let parsed = try XCTUnwrap(PrefilterLimitError.parse("WDNS_PREFILTER_OVER_LIMIT:73503477:60000000"))
        XCTAssertEqual(parsed.overLimitBits, 13_503_477)
        XCTAssertNil(PrefilterLimitError.parse("other error"))
    }

    /// A translation with a missing or different placeholder shows garbage or crashes.
    func testTranslationsKeepTheirPlaceholders() throws {
        let bundle = Bundle(for: Self.self)
        let placeholder = /%(?:(\d+)\$)?(@|lld|lf|d)/
        func arguments(_ text: String) -> [String] {
            text.replacing("%%", with: "").matches(of: placeholder).enumerated().map { "\($1.1.map(String.init) ?? String($0 + 1))\($1.2)" }.sorted()
        }
        var languages: [String: Int] = [:]
        for language in bundle.localizations where !["en", "Base"].contains(language) {
            let file = try XCTUnwrap(bundle.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: language))
            let strings = try XCTUnwrap(NSDictionary(contentsOf: file) as? [String: String])
            for (key, text) in strings { XCTAssertEqual(arguments(text), arguments(key), "\(language): \(key)") }
            languages[language] = strings.count
        }
        XCTAssertGreaterThan(languages.count, 15)
        XCTAssertEqual(Set(languages.values).count, 1, "every language has the same strings: \(languages)")
    }
}

/// Answers every request with 401 and keeps the last one.
private final class RefusingServer: URLProtocol, @unchecked Sendable {
    static let last = OSAllocatedUnfairLock<URLRequest?>(initialState: nil)

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.last.withLock { $0 = request }
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: 401, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
