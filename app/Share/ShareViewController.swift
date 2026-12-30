//
//  ShareViewController.swift
//  wDNS Share
//
//  "Allow in wDNS" in the share sheet: adds the shared page's domain, or a
//  parent of it, to the allowed domains and asks for it to be applied. The
//  app or the background update rebuilds the filter (a share extension has
//  too little memory to).
//

import SwiftUI
import UIKit
import UniformTypeIdentifiers

final class ShareViewController: UIViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        let hosting = UIHostingController(rootView: ShareRootView(
            loadTarget: { [weak self] in await self?.sharedTarget() },
            done: { [weak self] in self?.extensionContext?.completeRequest(returningItems: nil) }
        ))
        addChild(hosting)
        hosting.view.frame = view.bounds
        hosting.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(hosting.view)
        hosting.didMove(toParent: self)
    }

    private func sharedTarget() async -> String? {
        func format(_ url: URL) -> String? {
            guard let host = url.host(percentEncoded: false), host.contains(".") else { return nil }
            let encodedPath = url.path(percentEncoded: true)
            let segs = encodedPath.split(separator: "/").filter { !$0.isEmpty }.prefix(4)
            return segs.isEmpty ? host : "\(host)/\(segs.joined(separator: "/"))"
        }
        let providers = (extensionContext?.inputItems as? [NSExtensionItem] ?? []).flatMap { $0.attachments ?? [] }
        for provider in providers {
            if provider.hasItemConformingToTypeIdentifier(UTType.url.identifier),
               let item = try? await provider.loadItem(forTypeIdentifier: UTType.url.identifier) {
                if let url = item as? URL, let s = format(url) { return s }
                if let data = item as? Data, let text = String(data: data, encoding: .utf8),
                   let url = URL(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
                   let s = format(url) { return s }
            }
            if provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier),
               let text = try? await provider.loadItem(forTypeIdentifier: UTType.plainText.identifier) as? String {
                let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.contains("://"), let url = URL(string: trimmed), let s = format(url) { return s }
                if let key = DomainText.sanitizeURLKey(trimmed) { return key }
            }
        }
        return nil
    }
}

private struct ShareRootView: View {
    let loadTarget: () async -> String?
    let done: () -> Void
    @State private var loading = true
    @State private var choices: [String] = []
    @State private var action: Action = .allow
    @State private var saved: String?
    @State private var alreadyPresent = false
    @State private var failure: String?
    @State private var method: FilterMethod = Settings.load().filterMethod

    enum Action: CaseIterable {
        case allow
        case block

        var title: String {
            switch self {
            case .allow: String(localized: "Allow")
            case .block: String(localized: "Block")
            }
        }

        func buttonTitle(for entry: String) -> String {
            switch self {
            case .allow: String(localized: "Allow \(entry)")
            case .block: String(localized: "Block \(entry)")
            }
        }
    }

    /// Whole sentences, so they can be translated.
    private func savedText(_ site: String) -> String {
        switch (alreadyPresent, action == .allow) {
        case (true, true): String(localized: "\(site) is already in your allowed rules")
        case (true, false): String(localized: "\(site) is already in your blocked rules")
        case (false, true): String(localized: "\(site) is allowed")
        case (false, false): String(localized: "\(site) is blocked")
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                if loading {
                    HStack { Spacer(); ProgressView(); Spacer() }
                } else if let saved {
                    Section {
                        Label(
                            savedText(saved),
                            systemImage: "checkmark.circle.fill"
                        )
                    } footer: {
                        Text(applyNote)
                    }
                } else if choices.isEmpty {
                    Text("There’s no website address in what you shared.").foregroundStyle(.secondary)
                } else {
                    Section {
                        Picker("Action", selection: $action) {
                            ForEach(Action.allCases, id: \.self) { Text($0.title).tag($0) }
                        }
                        .pickerStyle(.segmented)
                    }
                    Section {
                        if let failure {
                            Label(failure, systemImage: "exclamationmark.triangle").foregroundStyle(.red)
                        }
                        ForEach(choices, id: \.self) { entry in
                            Button(action.buttonTitle(for: entry)) { save(entry) }
                        }
                    } footer: {
                        Text(footerNote)
                    }
                }
            }
            .navigationTitle("wDNS")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: saved == nil ? .cancellationAction : .confirmationAction) {
                    Button(saved == nil ? "Cancel" : "Done", action: done)
                }
            }
            .task {
                method = Settings.load().filterMethod
                if let raw = await loadTarget() {
                    let all = DomainText.prefixChoices(for: raw)
                    choices = method.sendsAdditions ? all : all.filter { !$0.contains("/") }
                }
                loading = false
            }
        }
    }

    private var footerNote: String {
        if action == .allow {
            return method.sendsAdditions
                ? String(localized: "Your allowed sites win over every list, unless a list blocks the whole domain above them.")
                : String(localized: "Covers subdomains.")
        }
        return method.sendsAdditions
            ? String(localized: "The sites you block go to wDNS with no name attached, and they’ll be blocked after the next nightly update.")
            : String(localized: "Covers subdomains.")
    }

    private var applyNote: String {
        if alreadyPresent {
            return String(localized: "No filter rebuild needed.")
        }
        let paused = Core.isPaused(now: UInt64(max(0, Date.now.timeIntervalSince1970)), until: Settings.load().pausedUntil)
        return paused
            ? String(localized: "wDNS is paused, so this applies when it resumes.")
            : String(localized: "Open wDNS to apply this now.")
    }

    private func save(_ entry: String) {
        let keyPath: WritableKeyPath<Settings, [String]> = action == .allow ? \.allowed : \.blocked
        do {
            let (_, changed) = try Settings.mutate { s -> Bool in
                let before = s
                s.addRules([entry], to: keyPath)
                return s != before
            }
            if !changed {
                alreadyPresent = true
                saved = entry
                return
            }
            try Data().write(to: Settings.applyRequestURL, options: .atomic)
            saved = entry
        } catch {
            failure = String(localized: "Couldn’t save this rule. Please try again, or open wDNS and add it from there.")
        }
    }
}
