# wDNS Engineering & Cross-Platform Parity Guide

## Cross-Platform UI & State Machine Parity (iOS & macOS)

iOS (`app/iOS/`) and macOS (`app/wDNS/`) must share the same mental model, tab structure, terminology, and protection state priority. Whenever you change UI structure, wording, or state transitions on one platform, check the other platform before finishing.

### 1. Three-Tab Structure (Same on Both Platforms)
- **Home**:
  - Top status hero driven by the shared `ProtectionState` (`app/Shared/ProtectionState.swift`).
  - Clickable stats cards (`StatsCardsView`) that navigate to **Filters**.
  - **Focus Modes** (`ModesSection`, editable directly from Home on both platforms; shown whenever `!modes.isEmpty || enabled/on`, with a 1-line empty-state explanation).
  - `HelpSection` while wDNS is on: `Still Seeing Ads?` and `Something Not Working?`, which loads a page privately and lists what's blocked on it.
  - macOS adds **Recent Blocks** / **Activity** below Modes, unless `Work with VPNs` is on.
- **Filters**:
  - **Lists**: `RecommendedListsButton` + featured lists (`recommended || isSelected`) + `All Lists` (`CatalogListInfoSheet` for info on both platforms).
  - **Your Rules**: Site/path check + block/allow rules (`Blocked Sites` / `Allowed Sites` on iOS, merged rules on macOS).
  - **Apps**: Per-app blocking (`Blocked Apps` via Screen Time on iOS; `Apps` internet blocking on macOS, with a clear note pointing to Settings while `Work with VPNs` is on).
- **Settings**:
  - `Blocking` (`LevelRows`: `Block Ad Sites` or `Block More Ads`, plus a `Work with VPNs` switch on macOS, and the comparison).
  - General preferences, How wDNS Works, Sync with iCloud, Credits, **wDNS Everywhere** (alpha, links to wdns.app/everywhere), and Advanced (specialist lists, diagnostics, import and export).

### Names
The two choices say what they do, **Block Ad Sites** (free) and **Block More Ads** (paid). Elsewhere say "the free version", "the paid version", or "your plan". Don't invent tier names (Plus, Standard, and Enhanced were all dropped), and don't say anything is free in the alpha. wDNS Everywhere is separate. `Local DNS` and `URL Filter` are names for code and docs (`FilterMethod`: `.local` is the free version, `.localAndURLPaths` is the paid version on Mac, `.urlFilterOnly` is the paid version on iPhone, and on Mac with `Work with VPNs` on). Never promise "every app". `WDNS_IPHONE_FREE=NO` builds the iPhone app without the free version, so don't mention it on iPhone without checking `Plan.hasFree`.

### No nagging
Never remind people they're on the free version: no badge on Home, no upgrade row or banner. `PlanView` opens only when they pick `Block More Ads` or keep it after setup's test. What the paid version adds is said once, in Settings > Blocking.

### Visuals over text
Keep explanations minimal and concrete. `app/SharedUI/Pictures.swift` has `VersionExplainer` (one clean grouped card with an `Off` / `Free` / `Paid` segmented picker and readable example addresses) used in Setup, `FreeAndWhy`, `PlanView`, and `HowItWorks`; Settings > Blocking (`LevelRows`) uses plain native text rows with checkmarks and no miniature illustrations. The live test just says `Ad blocked` and `Website loaded`. Say each fact in one place, and give a control a footer only if someone would get stuck without it. The quiz in `AdvancedModeSheet` stays.

### VPN wording
Never say "VPN" without saying why. The free version on iPhone uses iOS's VPN permission because that's how an app can check site names. There's no VPN server, and only site name lookups go through it. The paid version isn't a VPN. `SetupScreen` has the wording.

### Storage
Choices live in `Settings`. Small things kept between launches use `Saved` (`app/Shared/Saved.swift`), one JSON file each in the app group. Don't use `UserDefaults` or `@AppStorage`. `app/PrivacyInfo.xcprivacy` ships in every bundle; update it when you use another API Apple wants a reason for, or send the server something new. `CloudSync` syncs lists, rules, and modes only, never a device's own state.

### 2. One State Machine (`ProtectionState`)
`app/Shared/ProtectionState.swift` decides what Home and the menu bar say, on both platforms. Each app's `state` (`IOSModel.state`, `AppModel.state`) only reports `Facts`; titles, reasons, symbols, and the one button come from the shared type. Never write state names or recovery buttons in a view. The first match wins:
1. `needsApproval` (Mac): `Open System Settings`
2. `working`: no buttons
3. `needsPlan` (the URL filter was in use, but there's no plan): `Use Free Version`, or `See Options` in a build without it
4. `pausingSoon`: `Cancel`
5. `paused`: `Resume`
6. `conflict` (another VPN or DNS app): `How to Fix`
7. `off`: `Turn On`
8. `offOnNetwork` (Mac)
9. `changesPending` (the old filter still blocks): `Apply Changes`
10. `notBlocking(problem)`: `Fix`, or the one step that helps
11. `protected`

There is one repair button, `Fix`. Don't add `Retry`, `Reload`, `Load Now`, or `Check Again`. A new problem is a new `Problem` case with a reason and an action; `testProtectionStateForEveryCombinationOfFacts` covers every combination. Keep `Pause` and `Turn Off` side by side.

### One filtering method (`FilterMethod`)
`Settings.filterMethod` (`app/Shared/Settings.swift`) is the only answer to how wDNS filters and what it tells the server: `asksServer` (private checks) and `sendsAdditions` (sites and lists the user adds). Copy about privacy derives from it, as in `HowItWorks`; don't pass a separate flag. Keep `site/public/privacy.html` in step.

### Local DNS on iPhone stays on
iOS ends the tunnel when it likes, so it runs with VPN On Demand and comes back the next time anything uses the network. `LocalDNS.stop` turns On Demand off before it stops the tunnel. In any other order `Turn Off` and `Pause` don't stick. If it's gone for 8 seconds without wDNS having stopped it, Home says why and offers `Fix`, and the tunnel sends a notification when another VPN takes over. Diagnostics shows each start and stop.

### Setup and the live test
Setup's first page compares the two in `VersionExplainer` (an `Off` / `Free` / `Paid` segmented control above one grouped card with plain-English rows and readable example addresses), with a button for each of the same size and its price below, and `Set Up Later` below. It has to fit one iPhone screen. The next page draws iOS's prompt and says why it appears, while it builds the filter and checks for conflicts (`SetupGate`). Then it shows `LiveTestView`. Saying it works needs the system to have refused a site that's on one of the user's lists. With no plan, a passed test offers `Choose a Plan` and `Use Free Version`; a failed one never leads to the paywall. The filter runs for up to 15 minutes before there's a plan. That's how it works inside, so the screen shows the real offer instead. Buying switches to the paid version. Home's site check (`SiteTestSection`) is a single headerless row that tests any site (or runs a 1-tap `Test` showing "Blocking is working" with a dismiss button). After `Set Up Later`, Home's `Turn On` opens setup, until wDNS has been on or a level was picked in Settings; `Run Setup Again` is in Settings while wDNS is off (`Setup` in `app/Shared/LiveTest.swift`). Setup never touches lists or rules.

### 3. Shared UI Primitives
Prefer adding reusable components and tokens to `app/SharedUI/DesignSystem.swift` (`StatusHeader`, `StatsCardsView`, `StatCard`, `CatalogListInfoSheet`, `RecommendedListsButton`, `ModeBadge`, `IconBadge`, `glassButtonStyleCompat`) instead of duplicating views per platform. Never name third-party consumer apps in UI or site copy.

## Translations
Every string ships in all 17 languages, on both platforms. A new or reworded one fails the build of both apps until it's translated. Translating it is part of the change, whichever agent makes it: build both apps, then `python3 app/scripts/localize.py todo`, `add`, and `prune`. Never get past the build by copying the English, marking a string untranslatable, or leaving `WDNS_UNTRANSLATED=allow` on.

## Verification
- Translations: `python3 app/scripts/localize.py check` (both builds below also run it, with the compiler's list of strings)
- Rust core: `cd core && cargo test --lib`
- macOS app & unit tests: `xcodebuild -project app/wDNS.xcodeproj -scheme wDNS -destination 'platform=macOS' -derivedDataPath /tmp/wdns-review-dd test CODE_SIGNING_ALLOWED=NO`
- iOS Simulator build: `xcodebuild -project app/wDNS.xcodeproj -scheme wDNS-iOS -destination 'generic/platform=iOS Simulator' -derivedDataPath /tmp/wdns-review-dd build CODE_SIGNING_ALLOWED=NO`

## Release Announcements
- Use concise bullet points for TestFlight release notes and Discord release announcements.

## AI Disclosure
- For any AI-assisted pull request, issue, or comment on this repository, end the text with a footer naming the exact model that generated it (for example, `Generated with <model name>`). Automated coding agents contributing to this repo must include that footer in every PR description, issue, and commit message they write.
