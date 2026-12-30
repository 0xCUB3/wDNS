//
//  Components.swift
//  wDNS
//
//  Small views shared by the tabs.
//

import AppKit
import SwiftUI

/// An app's icon from its code signing identifier, or a generic one.
struct AppIcon: View {
    let identifier: String
    var size: CGFloat = 20

    var body: some View {
        Image(nsImage: Self.icon(identifier))
            .resizable()
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }

    private static let cache = NSCache<NSString, NSImage>()

    static func icon(_ identifier: String) -> NSImage {
        if let cached = cache.object(forKey: identifier as NSString) { return cached }
        let icon = AppModel.appURL(identifier)
            .map { NSWorkspace.shared.icon(forFile: $0.path) }
            ?? NSWorkspace.shared.icon(for: .unixExecutable)
        cache.setObject(icon, forKey: identifier as NSString)
        return icon
    }
}

/// A footnote under a form section.
struct Note: View {
    let text: LocalizedStringKey
    init(_ text: LocalizedStringKey) { self.text = text }

    var body: some View {
        Text(text)
            .font(.footnote)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A remove button that stays quiet until its row is hovered.
struct RemoveButton: View {
    let label: LocalizedStringKey
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "minus.circle.fill")
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(.secondary)
        }
        .buttonStyle(.borderless)
        .help(Text(label))
        .accessibilityLabel(Text(label))
    }
}

/// What to do about a block: allow it for an hour (the safe default),
/// always, or in one app; a mode's block offers turning the mode off.
struct AllowMenu: View {
    @Environment(AppModel.self) private var model
    let event: LookupEvent

    var body: some View {
        if let mode = event.modeName, let id = model.settings.modes.first(where: { $0.name == mode })?.id {
            Button("Turn off \(mode)") { model.turnMode(id, on: false) }
        } else {
            Menu("Allow") { AllowMenuItems(event: event) }
                .menuStyle(.button)
                .fixedSize()
        }
    }
}

struct AllowMenuItems: View {
    @Environment(AppModel.self) private var model
    let event: LookupEvent

    var body: some View {
        let name = event.name
        Button("Allow everywhere for 1 hour") { model.allow(name, for: 3600) }
        Button("Always allow everywhere") { model.allow(name) }
        if !event.app.isEmpty {
            Button("Always allow in \(AppModel.appName(event.app)) only") { model.allow(name, forApp: event.app) }
        }
        Divider()
        Button("Why was this blocked?") {
            Task {
                if let reason = event.reasonText {
                    model.message = "\(name): \(reason)."
                } else {
                    model.message = await model.check(domain: name)
                }
            }
        }
    }
}
