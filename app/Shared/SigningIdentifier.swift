//
//  SigningIdentifier.swift
//  wDNS
//
//  The code signing identifier per-app rules match on: the bundle ID for
//  most apps, the identifier a command-line tool was signed with otherwise.
//

import Foundation
import os
import Security

enum SigningIdentifier {
    private static let cache = OSAllocatedUnfairLock(initialState: [Data: String]())

    /// The identifier of the process behind an audit token, cached.
    static func of(auditToken: Data) -> String? {
        if let known = cache.withLock({ $0[auditToken] }) { return known }
        var guest: SecCode?
        let attributes = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess, let guest else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(guest, [], &staticCode) == errSecSuccess, let staticCode,
              let identifier = of(staticCode)
        else { return nil }
        cache.withLock { cache in
            if cache.count > 2048 { cache.removeAll() }
            cache[auditToken] = identifier
        }
        return identifier
    }

    /// The identifier of the app bundle or executable at `url`.
    static func of(url: URL) -> String? {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        return of(staticCode)
    }

    private static func of(_ code: SecStaticCode) -> String? {
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return nil }
        return (info as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String
    }
}
