//
//  URLFilterControlProvider.swift
//  wDNS URL Filter
//
//  Hands the system the Bloom filter the app built and verified (see
//  Prefilter). The system checks every URL's host against it and asks the
//  PIR server only on a hit.
//

import ExtensionFoundation
import Foundation
import NetworkExtension
import os

private let log = Logger(subsystem: Bundles.urlFilter, category: "provider")

@main
final class URLFilterControlProvider: NEURLFilterControlProvider {
    required init() {}

    func start() async throws {
        log.info("start")
        ProviderLog.append("start")
    }

    func stop(reason: NEProviderStopReason) async throws {
        log.info("stop: \(reason.rawValue)")
        ProviderLog.append("stop \(reason.rawValue)")
    }

    func fetchPrefilter(existingPrefilterTag: String?) async throws -> NEURLFilterPrefilter? {
        let current = Prefilter.load()
        ProviderLog.append("fetchPrefilter existing=\(existingPrefilterTag ?? "nil") current=\(current?.tag ?? "nil")")
        guard let prefilter = current, prefilter.hasCompleteBits() else {
            log.error("no complete prefilter built yet")
            ProviderLog.append("missing-or-incomplete \(current?.tag ?? "nil")")
            return nil
        }
        if existingPrefilterTag == prefilter.tag {
            log.info("prefilter \(prefilter.tag, privacy: .public) unchanged")
            Prefilter.markDelivered(prefilter.tag)
            ProviderLog.append("unchanged \(prefilter.tag)")
            return nil
        }
        // A file rather than memory, which Apple recommends for large filters.
        // Earlier copies are removed; the system has read them by now.
        let temporary = FileManager.default.temporaryDirectory
        let file = temporary.appendingPathComponent("prefilter-\(UUID().uuidString).bits")
        do {
            try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: true)
            for name in (try? FileManager.default.contentsOfDirectory(atPath: temporary.path)) ?? [] where name.hasPrefix("prefilter-") {
                try? FileManager.default.removeItem(at: temporary.appendingPathComponent(name))
            }
            try FileManager.default.copyItem(at: prefilter.bitsURL, to: file)
        } catch {
            log.error("prefilter copy failed: \(error.localizedDescription, privacy: .public)")
            ProviderLog.append("error \(error.localizedDescription)")
            throw error
        }
        log.info("prefilter \(prefilter.tag, privacy: .public): \(prefilter.bitCount) bits, \(prefilter.hashCount) hashes")
        Prefilter.markDelivered(prefilter.tag)
        ProviderLog.append("delivered \(prefilter.tag) bits=\(prefilter.bitCount)")
        return NEURLFilterPrefilter(
            data: .temporaryFilepath(file),
            tag: prefilter.tag,
            bitCount: prefilter.bitCount,
            hashCount: prefilter.hashCount,
            murmurSeed: prefilter.murmurSeed
        )
    }
}
