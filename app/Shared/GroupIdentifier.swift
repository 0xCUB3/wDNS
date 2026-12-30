//
//  GroupIdentifier.swift
//  wDNS
//
//  The app group shared by the app and its system extension. Adapted from
//  wBlock's GroupIdentifier: non-App Store apps that use a plain `group.`
//  container trigger a TCC prompt on macOS Sequoia, so every build signs with
//  the Team ID-prefixed group, and the signing entitlements are the source of
//  truth at runtime.
//

import Foundation
import Security

enum GroupIdentifier {
    static let base = "group.\(Bundles.app)"
    /// From the build's DEVELOPMENT_TEAM (Info.plist WDNSTeamID).
    static let teamID = Bundle.main.object(forInfoDictionaryKey: "WDNSTeamID") as? String ?? "DNP7DGUB7B"

    /// The group this process is signed with, or the Team ID-prefixed default.
    /// iOS uses the plain group, registered for the App ID.
    static let value: String = {
        #if os(iOS)
        return base
        #else
        if let task = SecTaskCreateFromSelf(kCFAllocatorDefault),
           let groups = SecTaskCopyValueForEntitlement(task, "com.apple.security.application-groups" as CFString, nil)
            as? [String],
           let match = groups.first(where: { $0.hasSuffix(base) }) {
            return match
        }
        return "\(teamID).\(base)"
        #endif
    }()

    /// The extension's XPC service, one per build. While sysextd replaces an
    /// extension, launchd won't give the new one a name the old one still
    /// holds, so a shared name was lost on every other update. App and
    /// extension share CURRENT_PROJECT_VERSION, and NEMachServiceName in
    /// Network/Info.plist is built the same way.
    static var machService: String {
        "\(value).ipc.\(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0")"
    }

    static var container: URL {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: value)
            ?? FileManager.default.temporaryDirectory.appendingPathComponent("wDNS", isDirectory: true)
    }
}

/// Every identifier derives from the build setting WDNS_BUNDLE_ID (Info.plist
/// WDNSBundleID), so a fork changes one line in project.yml.
enum Bundles {
    static let app = Bundle.main.object(forInfoDictionaryKey: "WDNSBundleID") as? String ?? "skula.wDNS"
    static let network = "\(app).network"
    /// The iOS URL filter extension.
    static let urlFilter = "\(app).urlfilter"
    /// The opt-in iOS local-only DNS packet tunnel extension.
    static let localDNS = "\(app).localdns"
    /// The widgets and controls, on both platforms.
    static let widgets = "\(app).widgets"
}
