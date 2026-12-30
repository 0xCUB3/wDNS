//
//  wDNSApp.swift
//  wDNS
//

import SwiftUI

@main
struct WDNSApp: App {
    /// `wDNS --uninstall` (Homebrew's uninstall step) removes the network
    /// configurations and the extension, then quits. Homebrew can't
    /// deactivate a system extension itself, and deleting the app leaves it
    /// running until a reboot.
    static let uninstalling = CommandLine.arguments.contains("--uninstall")

    // Not created when uninstalling: it activates the extension on launch.
    @State private var model: AppModel? = Self.uninstalling ? nil : AppModel()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("wDNS", id: "main") {
            if let model {
                ContentView()
                    .environment(model)
            } else {
                UninstallView()
            }
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") {
                    model?.screen = .settings
                    openWindow(id: "main")
                    NSApp.activate()
                }
                .keyboardShortcut(",")
                .disabled(model == nil)
            }
        }

        Window("Activity", id: "activity") {
            if let model {
                ActivityView().environment(model)
            }
        }
        .defaultSize(width: 760, height: 520)

        MenuBarExtra(isInserted: Binding(
            get: { model?.showsMenuBar ?? false }, set: { model?.showsMenuBar = $0 }
        )) {
            if let model {
                MenuBarView().environment(model)
            }
        } label: {
            Image(nsImage: menuImage).accessibilityLabel(Text(verbatim: "wDNS"))
        }
        .menuBarExtraStyle(.window)
    }

    /// The same symbol as Home and the widgets (ProtectionState.symbol).
    private var menuSymbol: String { model?.state.symbol ?? "shield.slash.fill" }

    /// `systemImage:` draws the symbol smaller than the system's own menu bar
    /// items, and a bigger symbol image gets clipped by the menu bar. Draw it
    /// fitted into an 18-point square, the size of a status item's image.
    private var menuImage: NSImage {
        let canvas = NSSize(width: 18, height: 18)
        guard let symbol = NSImage(systemSymbolName: menuSymbol, accessibilityDescription: "wDNS")?
            .withSymbolConfiguration(.init(pointSize: 32, weight: .medium)) else { return NSImage() }
        let scale = min(canvas.width / symbol.size.width, canvas.height / symbol.size.height)
        let size = NSSize(width: symbol.size.width * scale, height: symbol.size.height * scale)
        let image = NSImage(size: canvas, flipped: false) { _ in
            symbol.draw(in: NSRect(x: (canvas.width - size.width) / 2, y: (canvas.height - size.height) / 2,
                                   width: size.width, height: size.height))
            return true
        }
        image.isTemplate = true
        return image
    }
}

private struct UninstallView: View {
    @State private var controller = ExtensionController()
    @State private var status = String(localized: "Removing the wDNS network extension…")

    var body: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text(status)
        }
        .padding(40)
        .frame(minWidth: 360)
        .task {
            // Homebrew waits for this process; if the deactivation prompt is
            // never answered (no one at the screen), give up after a minute.
            let timeout = Task { @MainActor in
                try? await Task.sleep(for: .seconds(60))
                if !Task.isCancelled { NSApp.terminate(nil) }
            }
            do {
                try await controller.uninstall()
                status = String(localized: "Removed.")
            } catch {
                status = String(localized: "Couldn't remove it: \(error.localizedDescription)")
                try? await Task.sleep(for: .seconds(5))
            }
            timeout.cancel()
            NSApp.terminate(nil)
        }
    }
}

enum Screen: String, CaseIterable, Identifiable {
    case home, filters, settings
    var id: Self { self }

    var title: LocalizedStringKey {
        switch self {
        case .home: "Home"
        case .filters: "Filters"
        case .settings: "Settings"
        }
    }

    var symbol: String {
        switch self {
        case .home: "shield.fill"
        case .filters: "line.3.horizontal.decrease.circle"
        case .settings: "gear"
        }
    }
}

/// Tabs as in wBlock: native tabs on macOS 26 and later, a segmented
/// picker in the toolbar before that.
struct ContentView: View {
    @Environment(AppModel.self) private var model
    /// Setup goes on after wDNS turns on, to show it working.
    @State private var settingUp = false

    var body: some View {
        tabs
            .formStyle(.grouped)
            .frame(minWidth: TabWindow.minimumWidth, idealWidth: max(560, TabWindow.minimumWidth), minHeight: 550, idealHeight: 720)
            .sheet(isPresented: Binding(get: { !Setup.shared.dismissed && (settingUp || !model.settings.enabled) }, set: { if !$0 { dismissSetup() } })) {
                OnboardingView(started: $settingUp, finish: dismissSetup)
                    .environment(model)
            }
            .onChange(of: model.settings.enabled, initial: true) { _, on in if on { Setup.shared.turnedOn() } }
            .sheet(isPresented: Bindable(model).showingPlan) {
                if #available(macOS 26.0, *) {
                    PlanView(
                        // Only this mode stops without the plan.
                        useFree: model.isURLFilterOnly ? { model.showingPlan = false; model.setFilterMethod(.local) } : nil,
                        notNow: { model.showingPlan = false }
                    )
                    .frame(width: 440, height: 620)
                }
            }
            .alert(
                "wDNS",
                isPresented: Binding(get: { model.message != nil }, set: { if !$0 { model.message = nil } }),
                actions: { Button("OK") { model.message = nil } },
                message: { Text(model.message ?? "") }
            )
            .overlay(alignment: .bottom) {
                if let notice = model.notice {
                    Text(notice)
                        .padding(.horizontal, 14).padding(.vertical, 8)
                        .background(.regularMaterial, in: Capsule())
                        .padding(.bottom, 16)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .animation(.default, value: model.notice)
    }

    private func dismissSetup() {
        settingUp = false
        Setup.shared.dismiss(isOff: !model.settings.enabled)
    }

    @ViewBuilder private var tabs: some View {
        if #available(macOS 26.0, *) {
            TabView(selection: Bindable(model).screen) {
                ForEach(Screen.allCases) { screen in
                    page(screen)
                        .tag(screen)
                        .tabItem { Label(screen.title, systemImage: screen.symbol) }
                }
            }
        } else {
            page(model.screen)
                .toolbar {
                    ToolbarItem(placement: .principal) {
                        Picker("wDNS", selection: Bindable(model).screen) {
                            ForEach(Screen.allCases) { Text($0.title).tag($0) }
                        }
                        .labelsHidden()
                        .pickerStyle(.segmented)
                        .frame(width: TabWindow.pickerWidth)
                    }
                }
        }
    }

    @ViewBuilder private func page(_ screen: Screen) -> some View {
        switch screen {
        case .home: HomeView()
        case .filters: FiltersView()
        case .settings: SettingsView()
        }
    }
}

/// Narrow enough for the toolbar and no narrower: below it AppKit moves the
/// tab picker into the overflow menu (wBlock #1000). Segments share the
/// widest title's width, about 1.2 times its width at the system font size.
enum TabWindow {
    private static let widestTitle: CGFloat = {
        let font = NSFont.systemFont(ofSize: NSFont.systemFontSize)
        return ["Home", "Filters", "Settings"]
            .map { (String(localized: String.LocalizationValue($0)) as NSString).size(withAttributes: [.font: font]).width }
            .max() ?? 0
    }()
    static let pickerWidth = (3 * 1.2 * widestTitle + 40).rounded(.up)
    static let minimumWidth = max(480, (290 + 3 * 1.2 * widestTitle).rounded(.up))
}
