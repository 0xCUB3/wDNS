//
//  ProviderLog.swift
//  wDNS
//

import Foundation

/// What the URL filter extension did, for development: the system calls it
/// on its own schedule and its os_log output isn't reachable from the Mac.
enum ProviderLog {
    static var url: URL { GroupIdentifier.container.appendingPathComponent("provider.log") }

    static func append(_ line: String) {
        let entry = "\(Date().formatted(.iso8601)) \(line)\n"
        if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
           let size = attrs[.size] as? Int, size > 32_768 {
            let kept = (tail(100) + [entry.trimmingCharacters(in: .newlines)]).joined(separator: "\n") + "\n"
            try? Data(kept.utf8).write(to: url, options: .atomic)
            return
        }
        if let handle = try? FileHandle(forWritingTo: url) {
            handle.seekToEndOfFile()
            handle.write(Data(entry.utf8))
            try? handle.close()
        } else {
            try? Data(entry.utf8).write(to: url)
        }
    }

    static func tail(_ count: Int = 20) -> [String] {
        let text = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
        return Array(text.split(separator: "\n").suffix(count).map(String.init))
    }

    static func clear() {
        try? FileManager.default.removeItem(at: url)
    }
}
