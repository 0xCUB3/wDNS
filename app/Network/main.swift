//
//  main.swift
//  wDNS Network
//
//  The system extension: a DNS proxy and a content filter in one process.
//

import Foundation
import NetworkExtension

autoreleasepool {
    NEProvider.startSystemExtensionMode()
    IPCServer.shared.start()
}

dispatchMain()
