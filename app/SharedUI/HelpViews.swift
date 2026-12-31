//
//  HelpViews.swift
//  wDNS
//
//  Home's two questions: why there are still ads, and what broke a site.
//  The second opens the site in a private page here, writes down what it
//  tries to load, and shows which of your lists stop it. Nothing about the
//  site leaves the device except the page load itself.
//

import SwiftUI
import WebKit

struct HelpSection: View {
    let source: LiveTestSource
    var everywhereActive: Bool = false
    let isAllowed: (String) -> Bool
    let allow: (String) -> Void

    private enum Page: String, Identifiable { case ads, broken; var id: String { rawValue } }
    @State private var page: Page?

    var body: some View {
        Section {
            Button("Still Seeing Ads?") { page = .ads }
                .sheet(item: $page) { page in
                    NavigationStack {
                        Group {
                            switch page {
                            case .ads: ads
                            case .broken: SiteCheckup(source: source, everywhereActive: everywhereActive, isAllowed: isAllowed, allow: allow)
                            }
                        }
                #if os(iOS)
                        .navigationBarTitleDisplayMode(.inline)
                #else
                        .formStyle(.grouped)
                #endif
                        .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { self.page = nil } } }
                    }
            #if os(macOS)
                    .frame(width: 480, height: 520)
            #endif
                }
            Button("Something Not Working?") { page = .broken }
        }
    }

    private var ads: some View {
        Form {
            Section {
                IconRow("play.rectangle.fill", "Ads inside videos and feeds can’t be blocked without breaking them", tone: .gray)
                if source.asksServer { IconRow("app.dashed", "Apps that don’t use Apple’s networking", tone: .gray) }
                else { IconRow("network", "Apps and VPNs with their own DNS", tone: .gray) }
            }
            Section {
                IconRow("safari.fill", "In Safari, our free wBlock extension hides many of them")
                Link("Get wBlock", destination: URL(string: "https://skula.me/project/wblock/")!)
            }
            Section { IconRow("list.bullet", "In other apps, try another list in Filters") }
        }
        .navigationTitle("Still Seeing Ads?")
    }
}

/// Finds what's blocked on one site.
private struct SiteCheckup: View {
    let source: LiveTestSource
    var everywhereActive: Bool = false
    let isAllowed: (String) -> Bool
    let allow: (String) -> Void

    private enum Outcome {
        case blocked([PageRequest.Match])
        case noneBlocked
        case notFound
        case loadFailed
    }

    @State private var address = ""
    @State private var recorder = PageRecorder()
    @State private var looking = false
    @State private var outcome: Outcome?
    @State private var allowed: Set<String> = []

    private var url: URL? {
        DomainText.sanitize(address).flatMap { host in
            let typed = address.trimmingCharacters(in: .whitespaces)
            return URL(string: typed.lowercased().hasPrefix("http") ? typed : "https://\(typed)") ?? URL(string: "https://\(host)")
        }
    }

    var body: some View {
        Form {
            Section {
                HStack {
                    TextField("Site", text: $address, prompt: Text(verbatim: "example.com/login"))
                        #if os(iOS)
                        .textInputAutocapitalization(.never).keyboardType(.URL).submitLabel(.go)
                        #endif
                        .autocorrectionDisabled().labelsHidden().onSubmit(look)
                    if looking { ProgressView().controlSize(.small) }
                    else { Button("Check", action: look).disabled(url == nil).buttonStyle(.borderless) }
                }
            } footer: {
                Text("Opens the page privately and lists what’s blocked.")
            }
            if let outcome {
                switch outcome {
                case .blocked(let matches):
                    Section {
                        ForEach(matches) { row($0) }
                    } header: {
                        SectionHeaderText("Most Likely First")
                    } footer: {
                        Text("Allow the top one, then try the site again.")
                    }
                case .noneBlocked:
                    if everywhereActive {
                        Section {
                            Text("This app didn’t block anything here.")
                            Link("Open wDNS Everywhere", destination: EverywhereLinks.portal)
                        } footer: {
                            Text("Check wDNS Everywhere if the site is still broken.")
                        }
                    } else {
                        Section {
                            Text("wDNS doesn’t block anything on this page.")
                        } footer: {
                            Text("Still broken? Pause wDNS and try again.")
                        }
                    }
                case .notFound:
                    Section {
                        Text("This site couldn’t be found.")
                    } footer: {
                        Text("Check the address and try again.")
                    }
                case .loadFailed:
                    Section {
                        Text("Couldn’t load this page.")
                    } footer: {
                        Text("Check the address and your connection, then try again.")
                    }
                }
            }
        }
        .navigationTitle("Something Not Working?")
        // The page has to be on screen to run, though nobody needs to see it.
        .background { if looking { PageView(recorder: recorder).frame(width: 390, height: 700).opacity(0.01).allowsHitTesting(false).accessibilityHidden(true) } }
    }

    private func row(_ match: PageRequest.Match) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: match.site).lineLimit(1).truncationMode(.middle)
                Text(verbatim: match.reason).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if allowed.contains(match.site) || isAllowed(match.site) {
                Text("Allowed").font(.caption).foregroundStyle(.secondary)
            } else {
                Button("Allow") {
                    allow(match.site)
                    if isAllowed(match.site) { allowed.insert(match.site) }
                }.buttonStyle(.borderless)
            }
        }
    }

    private func look() {
        guard let url, !looking else { return }
        looking = true
        outcome = nil
        allowed = []
        Task {
            defer { looking = false }
            let result = await recorder.record(url)
            let page = url.host() ?? ""
            var matches: [PageRequest.Match] = []
            for request in PageRequest.sites(in: result.requests, paths: source.asksServer) {
                guard let reason = await source.list(request.site) else { continue }
                // The entry on the list itself: allowing something under it does nothing.
                var entry = request.site
                for parent in DomainText.prefixChoices(for: request.site).reversed() where await source.list(parent) != nil {
                    entry = parent
                    break
                }
                if let i = matches.firstIndex(where: { $0.site == entry }) { matches[i].kind = min(matches[i].kind, request.kind) }
                else { matches.append(.init(site: entry, kind: request.kind, reason: reason)) }
            }
            let ranked = PageRequest.ranked(matches, page: page)
            if !ranked.isEmpty {
                outcome = .blocked(ranked)
            } else if let error = result.loadError {
                let nsError = error as NSError
                let cannotFindHost = nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCannotFindHost
                if cannotFindHost, await Task.detached(priority: .userInitiated, operation: { RelayCheck.resolve("apple.com") }).value == .resolved {
                    outcome = .notFound
                } else {
                    outcome = .loadFailed
                }
            } else {
                outcome = .noneBlocked
            }
        }
    }
}

/// Loads a page and collects the addresses it asks for, blocked or not.
/// WebKit doesn't report those, so a script in the page does: elements that
/// load something, fetch, and XMLHttpRequest.
@MainActor
final class PageRecorder: NSObject, WKScriptMessageHandler, WKNavigationDelegate {
    let web: WKWebView
    private var requests: [PageRequest] = []
    private var recording = false
    private var finished = false
    private var loadError: Error?

    override init() {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.mediaTypesRequiringUserActionForPlayback = .all
        web = WKWebView(frame: .init(x: 0, y: 0, width: 390, height: 700), configuration: config)
        super.init()
        let world = WKContentWorld.page // it has to see the page's own fetch
        config.userContentController.addUserScript(.init(source: Self.script, injectionTime: .atDocumentStart, forMainFrameOnly: false, in: world))
        config.userContentController.add(WeakHandler(self), contentWorld: world, name: "wdns")
        web.navigationDelegate = self
    }

    /// Until the page has loaded and gone quiet, or 15 seconds.
    func record(_ url: URL) async -> (requests: [PageRequest], loadError: Error?) {
        requests = [PageRequest(url: url.absoluteString, kind: .page)]
        recording = true
        finished = false
        loadError = nil
        web.load(URLRequest(url: url, timeoutInterval: 12))
        var quiet = 0, last = 0
        for _ in 0..<30 {
            try? await Task.sleep(for: .milliseconds(500))
            quiet = requests.count == last ? quiet + 1 : 0
            last = requests.count
            if finished, loadError != nil || quiet >= 4 { break }
        }
        let error = loadError ?? (!finished && requests.count == 1 ? URLError(.timedOut) : nil)
        recording = false
        web.stopLoading()
        web.load(URLRequest(url: URL(string: "about:blank")!))
        return (requests, error)
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard recording, requests.count < 1500, let body = message.body as? [String: String], let url = body["url"] else { return }
        requests.append(PageRequest(url: url, kind: PageRequest.Kind(tag: body["kind"] ?? "")))
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard recording else { return }
        finished = true
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        guard recording else { return }
        finished = true
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        guard recording else { return }
        let nsError = error as NSError
        if !(nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled) {
            loadError = error
        }
        finished = true
    }

    /// The controller keeps its handler alive, which would keep the page too.
    private final class WeakHandler: NSObject, WKScriptMessageHandler {
        weak var target: PageRecorder?
        init(_ target: PageRecorder) { self.target = target }
        func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
            target?.userContentController(controller, didReceive: message)
        }
    }

    private static let script = """
    (() => {
      const port = window.webkit.messageHandlers.wdns, seen = new Set();
      const say = (raw, kind) => {
        try {
          const u = new URL(raw, document.baseURI);
          if (!/^(http|ws)s?:$/.test(u.protocol)) return;
          const url = u.origin.replace(/^ws/, 'http') + u.pathname;
          if (!seen.has(url)) { seen.add(url); port.postMessage({ url, kind }); }
        } catch {}
      };
      const look = e => {
        if (!e.tagName) return;
        const tag = e.tagName.toLowerCase();
        if (tag === 'link') { if (/stylesheet|preload|modulepreload/.test(e.rel)) say(e.href, 'style'); }
        else if (['script', 'img', 'iframe', 'video', 'audio', 'source', 'embed'].includes(tag) && (e.currentSrc || e.src)) say(e.currentSrc || e.src, tag);
      };
      new MutationObserver(list => { for (const m of list) {
        if (m.type === 'attributes') look(m.target);
        for (const n of m.addedNodes) if (n.nodeType === 1) { look(n); n.querySelectorAll('script,link,img,iframe,video,audio,source,embed').forEach(look); }
      } }).observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'href'] });
      addEventListener('error', e => look(e.target), true);
      const f = window.fetch;
      window.fetch = function (r) { say(r && r.url ? r.url : r, 'fetch'); return f.apply(this, arguments); };
      const open = XMLHttpRequest.prototype.open;
      XMLHttpRequest.prototype.open = function (m, u) { say(u, 'fetch'); return open.apply(this, arguments); };
      try { new PerformanceObserver(l => l.getEntries().forEach(e => say(e.name, 'other'))).observe({ type: 'resource', buffered: true }); } catch {}
    })();
    """
}

#if os(iOS)
private struct PageView: UIViewRepresentable {
    let recorder: PageRecorder
    func makeUIView(context: Context) -> WKWebView { recorder.web }
    func updateUIView(_ view: WKWebView, context: Context) {}
}
#else
private struct PageView: NSViewRepresentable {
    let recorder: PageRecorder
    func makeNSView(context: Context) -> WKWebView { recorder.web }
    func updateNSView(_ view: WKWebView, context: Context) {}
}
#endif
