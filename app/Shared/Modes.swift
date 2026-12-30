//
//  Modes.swift
//  wDNS
//
//  A mode is a named set of things to block for a while: Work blocks
//  social sites, Sleep blocks games. It turns on by hand, on a schedule
//  (Mac), with a Focus, or from Shortcuts, and blocks on top of everything
//  else; while it's on, nothing it blocks can be allowed.
//

import Foundation
import WDNSCore

struct Schedule: Codable, Hashable, Sendable {
    /// Bit 0 Sunday … bit 6 Saturday: the days the window starts on.
    var days: UInt8 = 0b0111110
    /// Minutes of the day. An end at or before the start runs past midnight.
    var start: UInt16 = 9 * 60
    var end: UInt16 = 17 * 60

    /// When the window covering `date` ends, if one does.
    func windowEnd(after date: Date, calendar: Calendar = .current) -> Date? {
        guard covers(date, calendar: calendar) else { return nil }
        var t = date
        // Minute steps; a window lasts at most a day.
        for _ in 0..<(24 * 60 + 1) where covers(t, calendar: calendar) { t.addTimeInterval(60) }
        return calendar.date(bySetting: .second, value: 0, of: t) ?? t
    }

    /// "Weekdays 9:00–17:00", for lists.
    var summary: String {
        let names = Calendar.current.shortWeekdaySymbols
        let dayText: String = switch days {
        case 0b1111111: String(localized: "Every day")
        case 0b0111110: String(localized: "Weekdays")
        case 0b1000001: String(localized: "Weekends")
        default: (0..<7).filter { days & (1 << $0) != 0 }.map { names[$0] }.joined(separator: " ")
        }
        let f = { (m: UInt16) -> String in
            var style = Date.FormatStyle(date: .omitted, time: .shortened)
            style.timeZone = TimeZone(identifier: "UTC")!
            return Date(timeIntervalSinceReferenceDate: 0).addingTimeInterval(TimeInterval(m) * 60).formatted(style)
        }
        return "\(dayText) \(f(start))–\(f(end))"
    }

    func covers(_ date: Date, calendar: Calendar = .current) -> Bool {
        let c = calendar.dateComponents([.weekday, .hour, .minute], from: date)
        return Core.scheduleActive(days: days, start: start, end: end,
                                   weekday: UInt8((c.weekday ?? 1) - 1), minute: UInt16((c.hour ?? 0) * 60 + (c.minute ?? 0)))
    }
}

struct Mode: Codable, Hashable, Sendable, Identifiable {
    var id = UUID().uuidString
    var name: String
    var symbol = "moon"
    /// Domains (and their subdomains) blocked while on.
    var domains: [String] = []
    /// Mac: apps cut off the internet while on (signing identifiers). The
    /// iPhone keeps its apps as Screen Time tokens (ScreenTime.swift).
    var apps: [String] = []
    /// Mac: on during this weekly window.
    var schedule: Schedule?
    /// Unix seconds it was turned on by hand until; 0 when not.
    var onUntil: UInt64 = 0
    /// On because a Focus with this mode as its filter is on.
    var focus = false
    /// Turned off by hand until then (Unix seconds), schedule or not.
    var offUntil: UInt64 = 0

    /// On by hand, by a Focus, or by its schedule unless turned off for
    /// the window (core policy.rs ModeState, proven in core/proofs).
    /// Schedules are Mac-only so a synced Mac schedule can never lock iPhone apps.
    func isOn(at date: Date = .now) -> Bool {
        var s = state
        #if os(iOS)
        let scheduled = false
        #else
        let scheduled = schedule?.covers(date) == true
        #endif
        return wdns_mode_is_on(&s, Self.seconds(date), scheduled)
    }

    /// Next time this mode's active status changes after `date` (manual expiry or Mac schedule boundary).
    func nextTransition(after date: Date = .now, calendar: Calendar = .current) -> Date? {
        var candidates: [Date] = []
        if let end = endsAt(after: date) { candidates.append(end) }
        let nowSec = Self.seconds(date)
        if offUntil > nowSec { candidates.append(Date(timeIntervalSince1970: TimeInterval(offUntil))) }
        #if !os(iOS)
        if let schedule {
            let currently = schedule.covers(date, calendar: calendar)
            var t = calendar.date(bySetting: .second, value: 0, of: date)?.addingTimeInterval(60) ?? date.addingTimeInterval(60)
            // Search up to 7 days in 1-minute steps (bounded at 10,080 iterations; typically exits quickly).
            for _ in 0..<(7 * 24 * 60) {
                if schedule.covers(t, calendar: calendar) != currently {
                    candidates.append(t)
                    break
                }
                t.addTimeInterval(60)
            }
        }
        #endif
        return candidates.filter { $0 > date }.min()
    }

    /// On for `seconds`, or until turned off when nil.
    mutating func turnOn(at date: Date = .now, for seconds: TimeInterval? = nil) {
        var s = state
        wdns_mode_turn_on(&s, Self.seconds(date), UInt64(max(0, seconds ?? 0)))
        state = s
    }

    /// Off now; a schedule stays off until the window covering now ends.
    mutating func turnOff(at date: Date = .now) {
        var s = state
        wdns_mode_turn_off(&s, Self.seconds(date), schedule?.windowEnd(after: date).map(Self.seconds) ?? 0)
        state = s
    }

    /// When a mode turned on for a while turns off; nil when it's off or
    /// on until turned off.
    func endsAt(after date: Date = .now) -> Date? {
        let now = Self.seconds(date)
        guard onUntil > now, onUntil < now + 365 * 86_400 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(onUntil))
    }

    private var state: WdnsModeState {
        get { WdnsModeState(on_until: onUntil, focus: focus, off_until: offUntil) }
        set { (onUntil, focus, offUntil) = (newValue.on_until, newValue.focus, newValue.off_until) }
    }

    private static func seconds(_ date: Date) -> UInt64 { UInt64(max(0, date.timeIntervalSince1970)) }

    /// Ready-made modes to start from.
    static let suggestions: [Mode] = [
        Mode(name: String(localized: "Social"), symbol: "bubble.left.and.bubble.right",
             domains: ["facebook.com", "instagram.com", "tiktok.com", "x.com", "twitter.com", "reddit.com", "threads.net", "snapchat.com", "bsky.app"]),
        Mode(name: String(localized: "Video"), symbol: "play.rectangle",
             domains: ["youtube.com", "netflix.com", "twitch.tv", "hulu.com", "disneyplus.com", "primevideo.com"]),
        Mode(name: String(localized: "News"), symbol: "newspaper",
             domains: ["news.ycombinator.com", "cnn.com", "nytimes.com", "theguardian.com", "foxnews.com", "bbc.com", "news.google.com"]),
        Mode(name: String(localized: "Shopping"), symbol: "cart",
             domains: ["amazon.com", "ebay.com", "etsy.com", "temu.com", "shein.com", "aliexpress.com"]),
    ]
}

extension Settings {
    func activeModes(at date: Date = .now) -> [Mode] { modes.filter { $0.isOn(at: date) } }

    /// Earliest upcoming time when pause, a temporary allow, or any Focus Mode changes state.
    func nextTransition(after date: Date = .now, calendar: Calendar = .current) -> Date? {
        let nowSec = UInt64(max(0, date.timeIntervalSince1970))
        var candidates: [Date] = []
        if pausedUntil > nowSec { candidates.append(Date(timeIntervalSince1970: TimeInterval(pausedUntil))) }
        for until in allowedUntil.values where until > nowSec {
            candidates.append(Date(timeIntervalSince1970: TimeInterval(until)))
        }
        for mode in modes {
            if let t = mode.nextTransition(after: date, calendar: calendar) { candidates.append(t) }
        }
        return candidates.filter { $0 > date }.min()
    }

    mutating func saveMode(_ mode: Mode) {
        if let i = modes.firstIndex(where: { $0.id == mode.id }) { modes[i] = mode } else { modes.append(mode) }
    }

    mutating func removeMode(_ id: String) { modes.removeAll { $0.id == id } }

    /// Turns a mode on for `seconds` (nil: until turned off), or off now.
    /// The apps, Shortcuts, widgets and controls all turn modes on and off
    /// through here.
    mutating func setMode(_ id: String, on: Bool, for seconds: TimeInterval? = nil, at date: Date = .now) {
        guard let i = modes.firstIndex(where: { $0.id == id }) else { return }
        if on { modes[i].turnOn(at: date, for: seconds) } else { modes[i].turnOff(at: date) }
    }

    /// The mode a Focus turned on; nil when the Focus ended.
    mutating func setFocusMode(_ id: String?) {
        for i in modes.indices { modes[i].focus = modes[i].id == id }
    }
}
