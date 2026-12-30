# Contributing to wDNS

Thanks for being interested in contributing to wDNS! We welcome PRs for any of our projects, including the Mac and iPhone apps, the Rust core which powers them, our filter catalog, some of the scripts that we use to run our servers, and translations of our apps.

If you are contemplating a large change or the addition of a new feature, please first open an issue discussing it, so that we can have some idea of what you are thinking of doing before you write a lot of code.

If you would like to report a site which is broken by wDNS, an advertisement which is not blocked, or a first-party host/path to be added to the catalog/url-paths-curated.txt list, please use the appropriate issue template.

## License

By submitting a pull request to wDNS, you agree to license your changes under the same license as wDNS itself (currently AGPL-3.0; see the LICENSE file) and also give the maintainer of wDNS permission to distribute your changes via the Apple App Store.

Note that any entries you add to catalog/url-paths-curated.txt, as well as the compiled filter lists, are licensed under the GPL-3.0.

## Development workflow

Because both iOS and macOS share the ProtectionState state machine as well as many UI primitives in app/Shared/ and app/SharedUI/, you will want to check both platforms if you are making a change that affects the behavior or wording of something.

If you need to edit the Xcode project (app/wDNS.xcodeproj), please edit app/project.yml instead of editing the project by hand and then run XcodeGen to regenerate the project.

If you make any changes that affect the parsing or matching of domains, the implementation of Bloom filters, or the logic of a particular policy, you will want to run the tests of the Rust library in core/.

```sh
# Rust core tests
cd core && cargo test --lib

# Regenerate Xcode project after editing app/project.yml
xcodegen generate --spec app/project.yml --project app

# Build and test macOS app (unsigned)
xcodebuild -project app/wDNS.xcodeproj -scheme wDNS -destination 'platform=macOS' -derivedDataPath /tmp/wdns-dd test CODE_SIGNING_ALLOWED=NO

# Build iOS Simulator target (unsigned)
xcodebuild -project app/wDNS.xcodeproj -scheme wDNS-iOS -destination 'generic/platform=iOS Simulator' -derivedDataPath /tmp/wdns-dd build CODE_SIGNING_ALLOWED=NO
```

## Translations

All user-visible strings are provided in English and 17 other languages. Both the app and its tests will fail to build if a string is missing in any language or if a placeholder is used incorrectly in any language.

Please do not copy the English value of a string into another language, mark a string that is used in the UI as being untranslatable, or attempt to modify the .xcstrings files by hand when the provided script can do so. Please only use the WDNS_UNTRANSLATED=allow for a quick local Debug build and be sure to remove it before opening a PR.

Some names such as wDNS, wBlock, iCloud, Safari, DNS, and VPN should generally be left untranslated. However, some such as 'Block Ad Sites' and 'Block More Ads' are actions which should be translated.

```sh
# 1. Build both apps so Xcode emits any missing strings
# 2. Export untranslated keys to app/build/localize/todo.json
python3 app/scripts/localize.py todo

# 3. Validate and merge a JSON file shaped like {"de": {"English key": "..."}, ...}
python3 app/scripts/localize.py add path/to/translations.json

# 4. Drop unused keys and verify everything passes
python3 app/scripts/localize.py prune
python3 app/scripts/localize.py check
```

- Keep every placeholder (`%@`, `%lld`, numbered `%1$@ ... %2$lld`), `**bold**`, line break, and link intact.
- For English `^[%lld app](inflect: true)` phrases, write wording that works across counts (for example `Apps: %lld`).
- Use Apple's own terms for Private Relay, Focus, Screen Time, System Settings, and Family Sharing.
- Keep `Work with VPNs` consistent wherever other strings reference it.
- Siri phrases live in `app/Localization/AppShortcuts.xcstrings` and are edited directly when `app/Shared/Intents.swift` changes.
- To add a new language, append its code to `LANGUAGES` in `app/scripts/localize.py`, run `todo`, and translate the generated entries.

## Pull requests

Please keep each PR to a single change and describe how you have tested the change (either on device, in the simulator, or via the CLI).

Please write all UI copy and documentation in plain American English. Do not use em dashes or colons in labels in your prose.

Please be sure to strip out any secrets/tokens/etc. as well as any personally identifying information such as IP addresses or unredacted diagnostic information before you commit and post.

If you had an AI model or coding agent assist you in writing a pull request, issue, or comment, you are expected to disclose this fact by adding a brief statement at the end of the contribution indicating which particular model was used to generate the contribution, e.g. 'Generated with <model name>'.

If an automated coding agent is making contributions to this repo, it is required to include such a statement in the description of every PR, issue, and commit message that it writes.
