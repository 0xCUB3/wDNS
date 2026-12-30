//
//  Saved.swift
//  wDNS
//
//  Small things kept between launches (whether setup is done, the last
//  build, a mode's apps), each in its own JSON file in the app group. One
//  file each, so the app and its extensions can't overwrite one another's.
//  What the user chooses is in Settings.
//

import Foundation

struct Saved<Value: Codable> {
    let name: String
    /// No default here: it would be looked up even for a folder passed in, and
    /// SavedFolder.url uses this type while it's being worked out.
    let directory: URL

    init(_ name: String, in directory: URL = SavedFolder.url) {
        self.name = name
        self.directory = directory
    }

    private var url: URL { directory.appendingPathComponent(name + ".json") }

    /// Also true while the file can't be read yet, before the first unlock.
    var exists: Bool { FileManager.default.fileExists(atPath: url.path) }

    func load() -> Value? {
        (try? Data(contentsOf: url)).flatMap { try? JSONDecoder().decode(Value.self, from: $0) }
    }

    /// Nil forgets it. Encoding failure keeps the existing file intact.
    func save(_ value: Value?) {
        guard let value else {
            try? FileManager.default.removeItem(at: url)
            return
        }
        guard let data = try? JSONEncoder().encode(value) else { return }
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try? data.write(to: url, options: .atomic)
    }
}

enum SavedFolder {
    static let url: URL = {
        #if DEBUG
        // Tests mustn't touch what the installed app saved.
        if NSClassFromString("XCTestCase") != nil {
            return FileManager.default.temporaryDirectory.appendingPathComponent("wdns-tests-\(ProcessInfo.processInfo.processIdentifier)")
        }
        #endif
        let folder = GroupIdentifier.container.appendingPathComponent("saved", isDirectory: true)
        let library = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Preferences")
        moveIn(library.appendingPathComponent("\(Bundles.app).plist"), to: folder)
        moveIn(GroupIdentifier.container.appendingPathComponent("Library/Preferences/\(GroupIdentifier.value).plist"), to: folder)
        return folder
    }()

    private static let names: Set = [
        "onboarded", "setupSkipped", "menuBar", "planPaidUntil", "screenTimeSelection", "pendingPause", "lastBuild",
        "cacheResetFor", "publishedRuleCounts", "stoppedNotified", "macURLFilterCount", "macURLFilterUpdated", "trackersCheckedAt",
    ]

    /// Builds up to 105 kept these in preferences. Copies them over once, so
    /// an update doesn't bring setup back or lose a mode's apps.
    static func moveIn(_ preferences: URL, to folder: URL) {
        let moved = Saved<Bool>("moved-" + preferences.deletingPathExtension().lastPathComponent, in: folder)
        guard !moved.exists, let data = try? Data(contentsOf: preferences),
              let old = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { return }
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var allWritten = true
        for (name, value) in old where names.contains(name) || name.hasPrefix("mode-apps-") {
            let json: Data? = switch value {
            case let data as Data: data
            case let date as Date: try? JSONEncoder().encode(date)
            default: try? JSONSerialization.data(withJSONObject: value, options: .fragmentsAllowed)
            }
            let file = folder.appendingPathComponent(name + ".json")
            if !FileManager.default.fileExists(atPath: file.path) {
                guard let json, (try? json.write(to: file, options: .atomic)) != nil else {
                    allWritten = false
                    continue
                }
            }
        }
        if allWritten { moved.save(true) }
    }
}
