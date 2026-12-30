//
//  LiveTestView.swift
//  wDNS
//
//  The live test that ends setup, on both platforms: each step shows what
//  happens to an address, which is also how the filter gets explained.
//  SiteTestSection is the short version on Home, for any site.
//

import SwiftUI

/// What the test needs from each platform's model.
struct LiveTestSource {
    /// Uses Apple's URL filter (which asks wDNS privately), not local DNS.
    var asksServer: Bool
    /// Waits for the system to have the filter; false when it doesn't yet.
    var ready: () async -> Bool
    /// Where a site is blocked ("On your Multi Pro list"); nil when nowhere.
    var list: (String) async -> String?
    var verdict: (String) async -> LiveTest.Verdict
    /// A site the filter blocks, when no well-known ad server is on your lists.
    var knownBlocked: String? = nil
    var passed: () async -> Void = {}

    func first(of sites: [String], listed: Bool) async -> String? {
        for site in sites where (await list(site) != nil) == listed { return site }
        return nil
    }

    /// An ad server your lists block, or another site they do.
    func adServer() async -> String? {
        await first(of: LiveTest.adServers, listed: true) ?? knownBlocked
    }
}

struct LiveTestView: View {
    let source: LiveTestSource
    /// The paid version is only being tried; what comes next is choosing.
    var trying = false
    /// Whether the last test proved blocking; nil while testing.
    var passed: Binding<Bool?> = .constant(nil)
    @State private var tests: [Entry] = []
    @State private var stage = Stage.testing
    @State private var run = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private enum Stage { case waiting, notReady, testing, working, notBlocking, notListed }

    struct Entry: Identifiable, Equatable {
        let id = UUID()
        enum Kind { case ad, page, site }
        var kind = Kind.site
        var site: String
        /// True when triggered by the 1-tap Test button (no typed site).
        var quickCheck = false
        /// True when a 1-tap Test had no blocked ad server on the user's lists.
        var noSite = false
        /// Its turn has come; until then the row is dimmed, holding its place.
        var started = false
        /// nil while the lists are being searched.
        var list: String??
        var verdict: LiveTest.Verdict?
    }

    var body: some View {
        VStack(spacing: 20) {
            header
            // Both rows hold their place from the start, so nothing jumps.
            if !tests.isEmpty {
                VStack(spacing: 0) {
                    ForEach(tests) { entry in
                        VStack(spacing: 0) {
                            LiveTestRow(entry: entry, source: source)
                            if entry.id != tests.last?.id { Divider().padding(.leading, 62) }
                        }
                        .transition(.opacity)
                    }
                }
                .background(Color.cardFill, in: RoundedRectangle(cornerRadius: DesignRadius.card, style: .continuous))
                .clipShape(RoundedRectangle(cornerRadius: DesignRadius.card, style: .continuous))
            }
        }
        .animation(reduceMotion ? nil : .easeOut(duration: 0.25), value: stage)
        .task(id: run) { await start() }
    }

    private var header: some View {
        VStack(spacing: 10) {
            Group {
                switch stage {
                case .waiting, .testing: ProgressView().controlSize(.large)
                case .working:
                    Image(systemName: "checkmark.shield.fill").foregroundStyle(Tone.green.color)
                        .symbolEffect(.bounce, options: .nonRepeating, value: stage)
                case .notReady, .notBlocking, .notListed: Image(systemName: "exclamationmark.shield.fill").foregroundStyle(Tone.orange.color)
                }
            }
            .font(.system(size: 52, weight: .semibold)).frame(height: 60).accessibilityHidden(true)
            Group {
                Text(title).font(.title.weight(.bold))
                if let subtitle { Text(subtitle).font(.body).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            }
            .multilineTextAlignment(.center)
            // Swap words in place; a cross-fade shows both at once.
            .contentTransition(.identity).transaction { $0.animation = nil }
            if stage == .notReady || stage == .notBlocking {
                Button("Try Again") { run += 1 }.glassButtonStyleCompat().padding(.top, 4)
            }
        }
        .accessibilityElement(children: .contain)
    }

    private var title: LocalizedStringKey {
        switch stage {
        case .waiting: "Almost There"
        case .notReady: "Still Loading"
        case .testing: "Testing…"
        case .working: trying ? "It Works" : "wDNS Is On"
        case .notBlocking: "Not Blocking Yet"
        case .notListed: "No Ad List Is On"
        }
    }

    private var subtitle: LocalizedStringKey? {
        switch stage {
        case .waiting: "Loading your filter…"
        case .notReady: "You can leave and check again from Home."
        case .testing: nil
        case .working: nil
        case .notBlocking: "Your filter may still be loading."
        case .notListed: "Turn on an ads list in Filters."
        }
    }

    private func start() async {
        stage = .testing
        passed.wrappedValue = nil
        defer { if !Task.isCancelled { passed.wrappedValue = stage == .working } }
        tests = [Entry(kind: .ad, site: LiveTest.adServers[0]), Entry(kind: .page, site: LiveTest.ordinarySites[0])]
        // Says it's waiting only if there's a real wait.
        let slow = Task {
            try await Task.sleep(for: .seconds(1))
            stage = .waiting
        }
        let ready = await source.ready()
        slow.cancel()
        guard !Task.isCancelled else { return }
        guard ready else { stage = .notReady; return }
        stage = .testing
        let ad = await source.adServer()
        let ordinary = await source.first(of: LiveTest.ordinarySites, listed: false)
        guard !Task.isCancelled else { return }
        guard let ad else { tests = []; stage = .notListed; return }
        tests[0].site = ad
        if !LiveTest.adServers.contains(ad) { tests[0].kind = .site }
        if let ordinary { tests[1].site = ordinary } else { tests.remove(at: 1) }
        let (first, other) = (tests[0].id, ordinary == nil ? nil : tests[1].id)
        var result = await test(first)
        // Right after setup the first answers can lag behind the filter.
        for _ in 0..<3 where result?.provesBlocking == false && !Task.isCancelled {
            try? await Task.sleep(for: .seconds(2))
            result = await test(first)
        }
        if let other, !Task.isCancelled { await test(other) }
        guard !Task.isCancelled else { return }
        stage = result?.provesBlocking == true ? .working : .notBlocking
        if stage == .working {
            Haptics.success()
            await source.passed()
        }
    }

    @discardableResult
    private func test(_ id: UUID) async -> LiveTest.Result? {
        guard let site = tests.first(where: { $0.id == id })?.site else { return nil }
        change(id) { $0.started = true; $0.list = nil; $0.verdict = nil }
        let list = await source.list(site)
        change(id) { $0.list = .some(list) }
        // Long enough to see it leave; the work itself is nearly instant.
        if !reduceMotion { try? await Task.sleep(for: .milliseconds(600)) }
        let verdict = await LiveTest.confirm(source.verdict(site), site: site, listed: list != nil)
        change(id) { $0.verdict = verdict }
        return LiveTest.Result(list: list, verdict: verdict)
    }

    private func change(_ id: UUID, _ edit: (inout Entry) -> Void) {
        if let i = tests.firstIndex(where: { $0.id == id }) { edit(&tests[i]) }
    }
}

/// Compact single-row site test on Home: type any site, or tap Test.
struct SiteTestSection: View {
    let source: LiveTestSource
    @State private var entry: LiveTestView.Entry?
    @State private var query = ""
    @FocusState private var typing: Bool

    var body: some View {
        Section {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                TextField("Test a site", text: $query, prompt: Text("Test a site"))
                    #if os(iOS)
                    .textInputAutocapitalization(.never).keyboardType(.URL).submitLabel(.go)
                    #endif
                    .autocorrectionDisabled().textFieldStyle(.plain).labelsHidden().focused($typing)
                    .onSubmit { if let site { test(site) } }
                Button("Test") { test(query.isEmpty ? nil : site) }
                    .buttonStyle(TestPillButtonStyle(enabled: canTest))
                    .disabled(!canTest)
            }
            .alignmentGuide(.listRowSeparatorLeading) { _ in 0 }
            if let entry {
                LiveTestRow(entry: entry, source: source, short: true) {
                    self.entry = nil
                }
            }
        }
    }

    private var canTest: Bool { query.isEmpty || site != nil }

    private var site: String? {
        source.asksServer ? DomainText.sanitizeURLKey(query) : DomainText.sanitize(query)
    }

    /// Without a site, checks a known ad server on the user's lists.
    private func test(_ typed: String?) {
        query = ""; typing = false
        let new = LiveTestView.Entry(site: typed ?? "", quickCheck: typed == nil, started: true)
        entry = new
        Task {
            let site: String
            if let typed {
                site = typed
            } else if let ad = await source.adServer() {
                site = ad
            } else {
                guard entry?.id == new.id else { return }
                entry?.noSite = true
                return
            }
            let list = await source.list(site)
            let verdict = await LiveTest.confirm(source.verdict(site), site: site, listed: list != nil)
            // Another site was tried meanwhile.
            guard entry?.id == new.id else { return }
            entry?.site = site
            entry?.list = .some(list)
            entry?.verdict = verdict
            if LiveTest.Result(list: list, verdict: verdict).provesBlocking { await source.passed() }
        }
    }
}

private struct LiveTestRow: View {
    let entry: LiveTestView.Entry
    let source: LiveTestSource
    /// One line for the reason, without the picture.
    var short = false
    var dismiss: (() -> Void)? = nil

    var body: some View {
        if short { brief } else { result }
    }

    private var briefTitle: String {
        guard entry.quickCheck else { return entry.site }
        if entry.noSite { return String(localized: "No site to test") }
        let listed = if case .some(.some) = entry.list { true } else { false }
        return switch entry.verdict {
        case nil: String(localized: "Checking…")
        case .blocked where listed: String(localized: "Blocking is working")
        case .blocked: String(localized: "Blocked by another app or network")
        case .allowed: String(localized: "An ad server got through")
        case .unknown, .notFound: String(localized: "Couldn’t check right now")
        }
    }

    private var briefDetail: LocalizedStringKey {
        entry.noSite ? "Turn on an ads list in Filters." : reason
    }

    private var brief: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: briefTitle).font(.subheadline.weight(.medium)).lineLimit(1).truncationMode(.middle)
                Text(briefDetail).font(.footnote).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            if !entry.noSite { badge }
            if let dismiss {
                Button(action: dismiss) {
                    Image(systemName: "xmark.circle.fill")
                        .font(.body)
                        .foregroundStyle(.tertiary)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Dismiss")
            }
        }
        .accessibilityElement(children: .contain)
    }

    private var isListed: Bool { if case .some(.some) = entry.list { true } else { false } }
    /// The answer is what the lists say it should be.
    private var expected: Bool { entry.verdict == nil || entry.verdict == (isListed ? .blocked : .allowed) }

    /// Where it's listed says enough, unless the answer doesn't match.
    private var reason: LocalizedStringKey { expected ? onDevice : surprise }

    /// What happened, in words, over the address it happened to.
    private var result: some View {
        HStack(spacing: 14) {
            Group {
                switch entry.verdict {
                case nil: ProgressView().controlSize(.small).opacity(entry.started ? 1 : 0)
                case .some where !expected: Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Tone.orange.color)
                case .blocked: Image(systemName: "hand.raised.fill").foregroundStyle(Tone.green.color)
                default: Image(systemName: "checkmark.circle.fill").foregroundStyle(Tone.green.color)
                }
            }
            .font(.title2).frame(width: 32).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(headline).font(.headline)
                Text(verbatim: entry.site).font(.subheadline).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                if !expected { Text(surprise).font(.footnote).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: 0)
        }
        .padding(16)
        .opacity(entry.started ? 1 : 0.4)
        .animation(.easeOut(duration: 0.2), value: entry)
        .accessibilityElement(children: .combine)
    }

    private var headline: LocalizedStringKey {
        switch entry.verdict {
        case nil: "Checking…"
        case .blocked where expected: entry.kind == .ad ? "Ad blocked" : "Site blocked"
        case .blocked: "Blocked"
        case .allowed:
            if expected { "Website loaded" }
            else { entry.kind == .ad ? "An ad server got through" : "Site wasn’t blocked" }
        case .unknown: "No Answer"
        case .notFound: "Not Found"
        }
    }

    @ViewBuilder private var badge: some View {
        switch entry.verdict {
        case .blocked: ModeBadge(label: String(localized: "Blocked"), tone: .green)
        case .allowed: ModeBadge(label: String(localized: "Allowed"), tone: .gray)
        case .unknown: ModeBadge(label: String(localized: "No Answer"), tone: .orange)
        case .notFound: ModeBadge(label: String(localized: "Not Found"), tone: .orange)
        case nil: if entry.started { ProgressView().controlSize(.small) }
        }
    }

    private var onDevice: LocalizedStringKey {
        switch entry.list {
        case nil: "Checking your lists…"
        case .some(nil): "Not on your lists"
        case .some(.some(let list)): "\(list)"
        }
    }

    private var surprise: LocalizedStringKey {
        switch entry.verdict {
        case .blocked: "Blocked by something other than your lists"
        case .allowed: source.asksServer ? "Got through this time" : "Got through. Another app may be handling DNS."
        case .notFound where !isListed: "This site doesn’t seem to exist. Check the spelling."
        default: "No answer. You may be offline."
        }
    }
}

private struct TestPillButtonStyle: ButtonStyle {
    let enabled: Bool

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(enabled ? Color.accentColor : Color.secondary)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background((enabled ? Color.accentColor : Color.secondary).opacity(configuration.isPressed ? 0.22 : 0.12), in: Capsule())
            .contentShape(Capsule())
    }
}
