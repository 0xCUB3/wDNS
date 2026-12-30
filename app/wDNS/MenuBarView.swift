//
//  MenuBarView.swift
//  wDNS
//

import SwiftUI

struct MenuBarView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let state = model.state
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                IconBadge(systemName: state.symbol, tint: state.tone.color, isOn: state.tone != .gray, size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text(state.title).font(.headline)
                    StateDetail(state: state).font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Toggle("Block ads and trackers", isOn: Binding(
                    get: { model.settings.enabled },
                    set: { on in Task { await model.setEnabled(on) } }
                ))
                .toggleStyle(.switch)
                .labelsHidden()
                .disabled(state.isWorking || state == .needsApproval)
            }

            // The switch already turns it on.
            if let action = state.action, action != .turnOn {
                HStack(spacing: 8) {
                    Button(action.title) {
                        model.run(action)
                        if action == .chooseLists || action == .explainConflict { open("main") }
                    }
                    if state == .needsApproval { Button("Cancel") { model.cancelTurningOn() } }
                }
                .controlSize(.small)
            }

            if model.settings.enabled {
                if state.canPause {
                    HStack {
                        Text("Pause")
                        Spacer()
                        PauseChoices()
                    }
                    .controlSize(.small)
                }
                if !model.settings.modes.isEmpty {
                    Divider()
                    ForEach(model.settings.modes) { mode in
                        ModeRow(mode: mode).controlSize(.small)
                    }
                }
                if !model.isURLFilterOnly {
                    Divider()
                    SomethingBroke()
                }
            }

            Divider()
            HStack {
                Button("Open wDNS") { open("main") }
                if !model.isURLFilterOnly {
                    Button("Activity") { open("activity") }
                }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
                    .keyboardShortcut("q")
                    .help(Text("Quits the app. Blocking keeps running."))
            }
            .buttonStyle(.borderless)
        }
        .padding(14)
        .frame(width: 340)
        .task { await model.refresh() }
    }

    private func open(_ id: String) {
        openWindow(id: id)
        NSApp.activate()
    }
}

/// The last app's blocks in the last two minutes.
private struct SomethingBroke: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let blocks = rows
        VStack(alignment: .leading, spacing: 6) {
            if let app = model.lastApp {
                HStack(spacing: 6) {
                    AppIcon(identifier: app, size: 16)
                    Text("Something broke in \(AppModel.appName(app))?").font(.subheadline.weight(.medium))
                }
                if blocks.isEmpty {
                    Text("Nothing was blocked by DNS in the last 2 minutes.")
                        .font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Pause for 5 Minutes") { model.requestPause(seconds: 300) }
                        .controlSize(.small)
                }
                ForEach(blocks.prefix(8)) { event in
                    HStack {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(event.name).lineLimit(1).truncationMode(.middle)
                            if let reason = event.reasonText {
                                Text(reason).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                        }
                        Spacer()
                        AllowMenu(event: event).controlSize(.small)
                    }
                }
            } else {
                Text("Open the app that isn't working, then this menu, to see what wDNS blocked in it.")
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var rows: [LookupEvent] {
        var seen = Set<String>()
        return model.lastAppBlocks.sorted { $0.time > $1.time }.filter { seen.insert($0.name).inserted }
    }
}

#if DEBUG
extension AppModel {
    func render() -> [String] {
        let views: [(String, AnyView)] = [
            ("menubar", AnyView(MenuBarView())),
            ("blocked", AnyView(VStack(alignment: .leading) { BlockedSection() }.padding(20).frame(width: 600))),
        ]
        return views.flatMap { name, view in [ColorScheme.light, .dark].map { (name, view, $0) } }.compactMap { name, view, scheme in
            let view = view
                .environment(self)
                .background(Color(nsColor: .windowBackgroundColor))
                .environment(\.colorScheme, scheme)
            let renderer = ImageRenderer(content: view)
            renderer.scale = 2
            guard let tiff = renderer.nsImage?.tiffRepresentation,
                  let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:]) else { return nil }
            let folder = URL(filePath: "/private/tmp/wdns-dev")
            try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let url = folder.appendingPathComponent("\(name)-\(scheme == .dark ? "dark" : "light").png")
            return (try? png.write(to: url)) != nil ? url.path : nil
        }
    }
}
#endif
