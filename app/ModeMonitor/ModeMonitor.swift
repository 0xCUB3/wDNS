//
//  ModeMonitor.swift
//  wDNS Mode Monitor
//
//  Woken by DeviceActivity when a mode that was on for a while runs out
//  (ModeShields), with wDNS closed: applies the shields again, which lifts
//  the mode's.
//

import DeviceActivity
import Foundation

final class ModeMonitor: DeviceActivityMonitor {
    override func intervalDidEnd(for activity: DeviceActivityName) {
        super.intervalDidEnd(for: activity)
        ModeShields().apply(Settings.load())
    }
}
