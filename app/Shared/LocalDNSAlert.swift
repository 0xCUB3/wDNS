import Foundation
import NetworkExtension

/// An ordinary network change or idle stop may last until the next lookup.
/// Alert only for failures or a lost configuration, never on a routine restart.
enum LocalDNSAlert {
    static let delay: TimeInterval = 8

    static func problem(for reason: NEProviderStopReason, wanted: Bool, alerts: Bool) -> ProtectionState.Problem? {
        guard wanted, alerts else { return nil }
        if #available(iOS 18.1, macOS 15.1, *), reason == .internalError { return .filterNotLoaded }
        switch reason {
        case .superceded: return .replacedByVPN
        case .userInitiated, .configurationDisabled, .configurationRemoved, .providerDisabled,
             .configurationFailed, .providerFailed, .connectionFailed: return .filterNotLoaded
        default: return nil
        }
    }

    /// A brief interruption is neither Off nor a confirmed failure.
    enum Loss { case reconnecting, stopped }
    static func loss(wanted: Bool, enabled: Bool, status: NEVPNStatus, rechecked: Bool) -> Loss? {
        guard wanted, !enabled || ![.connected, .connecting, .reasserting].contains(status) else { return nil }
        return rechecked ? .stopped : .reconnecting
    }
}

#if os(iOS)
import UserNotifications

extension LocalDNSAlert {
    static let wanted = Saved<Bool>("localDNSOn")
    private static let identifier = "localDNSStopped"

    static func clear() {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [identifier])
        center.removeDeliveredNotifications(withIdentifiers: [identifier])
    }

    /// Let iOS own the timer. The provider can exit as soon as the request
    /// is registered. A successful start cancels it even if the app is closed.
    static func schedule(for reason: NEProviderStopReason, completion: @escaping () -> Void) {
        let settings = Settings.load()
        guard let problem = problem(for: reason, wanted: wanted.load() == true,
                                    alerts: settings.localOnly && settings.localDNSAlerts) else {
            completion()
            return
        }
        let content = UNMutableNotificationContent()
        content.title = String(localized: "wDNS stopped blocking")
        content.body = problem.reason
        content.sound = .default
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: delay, repeats: false)
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: trigger)
        UNUserNotificationCenter.current().add(request) { error in
            if let error {
                ProviderLog.append("local dns alert failed: \((error as NSError).code)")
            } else if wanted.load() != true || !Settings.load().localDNSAlerts {
                clear()
            }
            completion()
        }
    }
}
#endif
