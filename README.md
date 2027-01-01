# wDNS

wDNS is an ad and tracker blocker which is open source and licensed under the AGPL-3.0. It runs on iPhone, iPad, and Mac and is built on a common core written in Rust. There are also some experimental builds for these platforms which you can build locally for use on Linux, Windows, and Android.

wDNS (the free version) is an ad and tracker blocker that works on your device by using local DNS filtering to block ads and trackers. wDNS+ additionally uses Apple's URL Filter and Private Information Retrieval via Apple's OHTTP relay to block specific ad paths (ie. site.example/ads) without having to replace your DNS or use a VPN.

wDNS Everywhere is a separate, hosted DNS that you can use on your TV, router, game console, as well as on Android, Windows, and Linux. (This is currently in alpha.)

The website for wDNS is https://wdns.app. The privacy statement is at https://wdns.app/privacy and the terms of use are at https://wdns.app/terms.

## How it works and privacy

wDNS does not have accounts, ads, or analytics. It does not install a root certificate or otherwise attempt to decrypt your HTTPS connections on any platform.

In the free version of wDNS, all of the filtering is done on your device, and any DNS lookups that are allowed by the filtering are sent directly to the DNS provider of your choice. In wDNS+, your device will check against some prefilter lists that are stored on your device containing known ad URLs. If there is a potential match, your device will perform a Private Information Retrieval to check against the server, via Apple's OHTTP relay. Neither Apple nor the server will be able to see what you are checking for, and the server will never see your IP address.

On iPhone and iPad, the free version of wDNS requests Apple's VPN permission in order to perform per-domain name filtering on your device (no VPN server is involved). The paid version of wDNS is not a VPN.

Custom blocked rules and custom list URLs that you add in the URL Filter mode of operation are sent to the wDNS nightly build and stored without your IP address or any device identifying information so that they can be added to the shared database of ad sites for your device to consult to confirm matches against ad sites. Allowed rules are never sent.

On the Mac, the Work with VPNs option of wDNS switches to the URL Filter mode of operation so that wDNS can run alongside either Private Relay or a VPN.

For cosmetic ad cleanup in Safari, my free companion extension wBlock (at https://github.com/0xCUB3/wBlock) works well in conjunction with wDNS.

## Repository layout

| Path | What lives here |
|---|---|
| `core/` | Shared Rust filter engine (`wdns-core`), C ABI (`ffi/`), daemon (`daemon/`), Android JNI (`android/`), and formal proofs (`proofs/`) |
| `app/` | SwiftUI apps and extensions for macOS, iOS, and iPadOS (`app/project.yml` via XcodeGen) |
| `catalog/` | Block list catalogs (`dns-lists.json`, `url-lists.json`), curated first-party paths (`url-paths-curated.txt`), exceptions, and license texts |
| `server/` | Self-hosting scripts and Docker Compose stacks for the PIR backend (`server/pir/`, `server/deploy/`) and wDNS Everywhere (`server/hosted/`, `server/deploy/hosted/`) |
| `site/` | Static website source for `wdns.app` |
| `android/` | Experimental Android app (Gradle and Compose) |
| `packaging/` | Packaging metadata (Homebrew cask) |

## Building and testing

If you are hacking on the grammar, matcher, Bloom filter, or policy rules, then you will probably want to run the tests of the Rust core in core/ first.

For the Mac and iPhone apps, we use XcodeGen to generate the app/wDNS.xcodeproj so we don't have to check in our edits to the Xcode project. If you fork these apps, you will want to change WDNS_BUNDLE_ID and DEVELOPMENT_TEAM in app/project.yml so that the bundle IDs, app groups, and the use case for the iOS URL filter are for your Apple Developer team.

Every one of these strings is localized into English and 17 other languages and both of our app builds will fail until this localization check passes.

### Rust core

```sh
cd core && cargo test --lib
cargo test --workspace
```

### macOS and iOS apps

```sh
xcodegen generate --spec app/project.yml --project app
xcodebuild -project app/wDNS.xcodeproj -scheme wDNS -destination 'platform=macOS' -derivedDataPath /tmp/wdns-dd build CODE_SIGNING_ALLOWED=NO
xcodebuild -project app/wDNS.xcodeproj -scheme wDNS-iOS -destination 'generic/platform=iOS Simulator' -derivedDataPath /tmp/wdns-dd build CODE_SIGNING_ALLOWED=NO
```

### Localization check

```sh
python3 app/scripts/localize.py check
```

## Self-hosting

On a Mac, you can use the free local mode without running a wDNS server. You simply point it at any DNS over HTTPS, DNS over TLS, or plain DNS server that you already have running.

If you would like to self-host the backend for the iPhone URL filter, server/pir/ contains our patched version of Apple's PIR tools and server/deploy/compose.yaml contains a Caddy web server, the OHTTP gateway, the PIRService, and the submission service which can all be run with Docker Compose. Development builds of the app which are signed from Xcode will bypass Apple's relay and talk directly to a PIR server that you are running locally over HTTP. If you would like to use production builds of the app which will go through Apple's relay, you will need to use your own bundle ID, your own hostnames for your servers, and be approved by Apple to use their URL filter.

For wDNS Everywhere, server/hosted/ and server/deploy/hosted/compose.yaml contain the standalone hosted DNS server which can be run with Docker Compose.

```sh
# PIR backend (after filling out server/deploy/.env and building an initial database)
docker compose -f server/deploy/compose.yaml up -d

# wDNS Everywhere DNS server (after filling out server/deploy/hosted/.env)
docker compose -f server/deploy/hosted/compose.yaml up -d
```

## Contributing, licenses, and support

Please read CONTRIBUTING.md before sending a pull request. If you would like to report a vulnerability in a private manner, please read SECURITY.md.

The code of wDNS is licensed under the AGPL-3.0. The compiled filter lists as well as the file catalog/url-paths-curated.txt are licensed under the GPL-3.0. Each of the upstream block list is licensed under its respective license which can be found in the catalog/dns-lists.json or catalog/url-lists.json.

Some of the lists we use are maintained by the following: HaGeZi, oisd, Dandelion Sprout, EasyList, EasyPrivacy, AdGuard, and uAssets. We also use the list of companies known to be involved in tracking on Mac from AdGuard's companiesdb which is licensed under CC BY-SA 4.0.

If you need help or have any questions, please open an issue on this GitHub or send an email to support@wdns.app. You can also come to our Discord at https://discord.gg/Y3yTFPpbXr.
