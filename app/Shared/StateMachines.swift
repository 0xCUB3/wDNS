//
//  StateMachines.swift
//  wDNS
//
//  Formally verified state machines checked with `gdp-wired`.
//  ProtectionState, ProtectionAlert, PlanRule, and Settings delegate
//  directly to these kernels so runtime behavior matches the proven laws.
//

/// Priority order for Home and the menu bar, shared by iPhone and Mac.
/// Ranks:
/// 0 = needsApproval, 1 = working, 2 = needsPlan, 3 = pausingSoon, 4 = paused,
/// 5 = conflict, 6 = off, 7 = offOnNetwork, 8 = changesPending,
/// 9 = notBlocking, 10 = protected.
struct ProtectionStateKernel: Sendable {
    // gdp: law rank is always valid: result >= 0 && result <= 10
    // gdp: law approval always wins: !needsApproval || result == 0
    // gdp: law working beats everything after approval: needsApproval || !hasWorking || result == 1
    // gdp: law missing plan beats pause conflict and off: needsApproval || hasWorking || !needsPlan || result == 2
    // gdp: law pausing soon beats paused and conflict: needsApproval || hasWorking || needsPlan || !pausingSoon || result == 3
    // gdp: law paused beats conflict and off: needsApproval || hasWorking || needsPlan || pausingSoon || !paused || result == 4
    // gdp: law conflict beats off: needsApproval || hasWorking || needsPlan || pausingSoon || paused || !conflict || result == 5
    // gdp: law off when inactive and no higher blocker: needsApproval || hasWorking || needsPlan || pausingSoon || paused || conflict || on || result == 6
    // gdp: law off never claims protected or active error: on || result <= 6
    // gdp: law off on network when active without higher blockers: needsApproval || hasWorking || needsPlan || pausingSoon || paused || conflict || !on || !hasOffNetwork || result == 7
    // gdp: law changes pending when active without higher blockers: needsApproval || hasWorking || needsPlan || pausingSoon || paused || conflict || !on || hasOffNetwork || !changesPending || result == 8
    // gdp: law problem when active without higher blockers: needsApproval || hasWorking || needsPlan || pausingSoon || paused || conflict || !on || hasOffNetwork || changesPending || !hasProblem || result == 9
    // gdp: law problem never claims protected: !hasProblem || result != 10
    // gdp: law pending changes never claims protected: !changesPending || result != 10
    // gdp: law protected when clean and active: needsApproval || hasWorking || needsPlan || pausingSoon || paused || conflict || !on || hasOffNetwork || changesPending || hasProblem || result == 10
    // gdp: law protected requires clean active state: result != 10 || (on && !needsApproval && !hasWorking && !needsPlan && !pausingSoon && !paused && !conflict && !hasOffNetwork && !changesPending && !hasProblem)
    func resolve(
        needsApproval: Bool,
        hasWorking: Bool,
        needsPlan: Bool,
        pausingSoon: Bool,
        paused: Bool,
        conflict: Bool,
        on: Bool,
        hasOffNetwork: Bool,
        changesPending: Bool,
        hasProblem: Bool
    ) -> Int {
        if needsApproval { return 0 }
        if hasWorking { return 1 }
        if needsPlan { return 2 }
        if pausingSoon { return 3 }
        if paused { return 4 }
        if conflict { return 5 }
        if !on { return 6 }
        if hasOffNetwork { return 7 }
        if changesPending { return 8 }
        if hasProblem { return 9 }
        return 10
    }
}

/// Fires one notification when protection stops unexpectedly after running,
/// and clears it once blocking recovers or the user turns wDNS off or pauses.
/// Kinds: 0 = protected, 1 = intentional stop/disarm, 2 = transient, 3 = failure.
/// Events: 0 = none, 1 = notify, 2 = clear.
struct ProtectionAlertKernel: Equatable, Sendable {
    var armed: Bool = false
    var alerted: Bool = false

    // gdp: law alerted implies armed: !alerted || armed
    // gdp: law event is valid: result >= 0 && result <= 2
    // gdp: law notify only on failure: result != 1 || kind == 3
    // gdp: law notify sets alerted: result != 1 || (armed && alerted)
    // gdp: law clear only on recovery or disarm: result != 2 || kind == 0 || kind == 1
    // gdp: law clear resets alerted: result != 2 || !alerted
    // gdp: law transient emits nothing: kind != 2 || result == 0
    // gdp: law disarm resets both flags: kind != 1 || (!armed && !alerted)
    // gdp: law recovery arms and clears alert: kind != 0 || (armed && !alerted)
    mutating func step(kind: Int) -> Int {
        let event = ProtectionAlertTransitionKernel().eventFor(wasArmed: armed, wasAlerted: alerted, kind: kind)
        let next = ProtectionAlertTransitionKernel().nextState(wasArmed: armed, wasAlerted: alerted, kind: kind)
        armed = next >= 1
        alerted = next == 2
        return event
    }
}

/// Pure transition evaluator proving alert emission, deduplication, clearing,
/// and strict state preservation across transient states.
/// Encoded state: 0 = (!armed, !alerted), 1 = (armed, !alerted), 2 = (armed, alerted).
struct ProtectionAlertTransitionKernel: Sendable {
    // gdp: law failure when armed and unalerted always notifies: !(wasArmed && !wasAlerted && kind == 3) || result == 1
    // gdp: law repeated failure never notifies twice: !(wasAlerted && kind == 3) || result == 0
    // gdp: law unarmed failure never notifies: !(!wasArmed && kind == 3) || result == 0
    // gdp: law recovery after alert always clears: !(wasAlerted && kind == 0) || result == 2
    // gdp: law disarm after alert always clears: !(wasAlerted && kind == 1) || result == 2
    // gdp: law recovery without alert emits nothing: !(!wasAlerted && kind == 0) || result == 0
    func eventFor(wasArmed: Bool, wasAlerted: Bool, kind: Int) -> Int {
        if kind == 0 || kind == 1 { return wasAlerted ? 2 : 0 }
        if kind == 3 { return (wasArmed && !wasAlerted) ? 1 : 0 }
        return 0
    }

    // gdp: law next state is valid: result >= 0 && result <= 2
    // gdp: law recovery always arms without alert: kind != 0 || result == 1
    // gdp: law disarm always resets to unarmed: kind != 1 || result == 0
    // gdp: law transient preserves unarmed: !(kind == 2 && !wasArmed) || result == 0
    // gdp: law transient preserves armed unalerted: !(kind == 2 && wasArmed && !wasAlerted) || result == 1
    // gdp: law transient preserves alerted: !(kind == 2 && wasArmed && wasAlerted) || result == 2
    // gdp: law armed failure moves to alerted: !(kind == 3 && wasArmed) || result == 2
    // gdp: law unarmed failure stays unarmed: !(kind == 3 && !wasArmed) || result == 0
    func nextState(wasArmed: Bool, wasAlerted: Bool, kind: Int) -> Int {
        if kind == 0 { return 1 }
        if kind == 1 { return 0 }
        if kind == 3 { return wasArmed ? 2 : 0 }
        if !wasArmed { return 0 }
        return wasAlerted ? 2 : 1
    }
}

/// Subscription access rule for Apple's URL filter.
struct PlanAccessKernel: Sendable {
    // gdp: law free build always allowed: required || result
    // gdp: law active entitlement always allowed: !entitled || result
    // gdp: law preview allows while active: !hasPreviewUntil || now >= previewUntil || result
    // gdp: law offline leeway allows unrevoked renewal window: !(hasPaidUntil && !revoked && now < paidUntil + leeway) || result
    // gdp: law revoked denied without entitlement or preview: !required || entitled || !revoked || (hasPreviewUntil && now < previewUntil) || !result
    // gdp: law expired past leeway denied: !required || entitled || (hasPreviewUntil && now < previewUntil) || (hasPaidUntil && !revoked && now < paidUntil + leeway) || !result
    func allows(
        required: Bool,
        entitled: Bool,
        revoked: Bool,
        hasPaidUntil: Bool,
        paidUntil: Int,
        hasPreviewUntil: Bool,
        previewUntil: Int,
        now: Int,
        leeway: Int
    ) -> Bool {
        if !required || entitled { return true }
        if hasPreviewUntil && now < previewUntil { return true }
        if revoked || !hasPaidUntil { return false }
        return now < paidUntil + leeway
    }
}

/// Stacking state machine for running wDNS Everywhere alongside the native app.
/// Stages:
/// 0 = hidden (unpaid or not in URL-filter-only mode)
/// 1 = opt-in in Settings only (paid URL-filter-only, standalone)
/// 2 = active stacked mode (paid URL-filter-only + user opted in)
struct EverywhereStackingKernel: Sendable {
    // gdp: law disabled feature never shows stacking ui: featureEnabled || result == 0
    // gdp: law unpaid never sees stacking ui: planAllowed || result == 0
    // gdp: law non url filter never sees stacking ui: isURLFilterOnly || result == 0
    // gdp: law eligible standalone offers opt in: !(featureEnabled && planAllowed && isURLFilterOnly && !everywhereEnabled) || result == 1
    // gdp: law eligible opted in activates stacking: !(featureEnabled && planAllowed && isURLFilterOnly && everywhereEnabled) || result == 2
    // gdp: law standalone url filter hides active stacking ui: everywhereEnabled || result != 2
    // gdp: law active stage requires paid url filter and opt in: result != 2 || (featureEnabled && planAllowed && isURLFilterOnly && everywhereEnabled)
    // gdp: law stage always bounded: result >= 0 && result <= 2
    func stage(featureEnabled: Bool, planAllowed: Bool, isURLFilterOnly: Bool, everywhereEnabled: Bool) -> Int {
        if !featureEnabled { return 0 }
        if !planAllowed { return 0 }
        if !isURLFilterOnly { return 0 }
        if everywhereEnabled { return 2 }
        return 1
    }

    // gdp: law inactive stacking preserves selection: stackingActive || result == selected
    // gdp: law active stacking skips catalog dns lists: !stackingActive || !isCatalogDNS || !result
    // gdp: law active stacking keeps non catalog lists as selected: !stackingActive || isCatalogDNS || result == selected
    func includesList(isCatalogDNS: Bool, stackingActive: Bool, selected: Bool) -> Bool {
        if !stackingActive { return selected }
        if isCatalogDNS { return false }
        return selected
    }
}
