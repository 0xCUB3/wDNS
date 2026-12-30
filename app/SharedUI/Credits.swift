//
//  Credits.swift
//  wDNS
//
//  Credits and licenses, the same on Mac and iPhone: list maintainers with
//  their license's full text (the rest are in each list's info), and wDNS's.
//

import SwiftUI

/// Form sections; put inside a Form.
struct CreditsSections: View {
    /// Credited in their lists' info instead, with the license text.
    private static let creditedInListInfo: Set = ["badmojr"]

    var body: some View {
        Section {
            ForEach(Catalog.allMaintainers.filter { !Self.creditedInListInfo.contains($0.name) }, id: \.name) { maintainer in
                if let first = maintainer.lists.first {
                    NavigationLink {
                        LicenseText(title: maintainer.name, license: first.license, website: first.homepage)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(maintainer.name)
                            Text("\(maintainer.lists.map(\.name).joined(separator: ", ")) · \(first.license)")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        } header: {
            Text("Lists")
        } footer: {
            Text("Lists are used under their licenses and credited to their maintainers. Filters built from them carry the same licenses. Each list’s info in Filters shows its maintainer and license.")
        }
        #if os(macOS)
        Section {
            NavigationLink {
                LicenseText(
                    title: "AdGuard companiesdb",
                    license: "CC-BY-SA-4.0",
                    website: URL(string: "https://github.com/AdguardTeam/companiesdb")
                )
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: "AdGuard companiesdb")
                    Text("Tracker companies in Activity → Apps · CC BY-SA 4.0").font(.footnote).foregroundStyle(.secondary)
                }
            }
        } header: {
            Text("Data")
        }
        #endif
        Section {
            NavigationLink {
                LicenseText(title: "wDNS", license: "AGPL-3.0")
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: "wDNS")
                    Text("Free software under the AGPL 3.0").font(.footnote).foregroundStyle(.secondary)
                }
            }
        }
    }
}

struct LicenseText: View {
    private let title: String
    private let license: String
    private let website: URL?
    private let paragraphs: [LicenseParagraph]

    init(title: String, license: String, website: URL? = nil) {
        self.title = title
        self.license = license
        self.website = website
        paragraphs = LicenseParagraph.read(Catalog.licenseText(license) ?? String(localized: "The license text is missing from this build."))
    }

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 10) {
                if let website {
                    Link(destination: website) {
                        Label("Website", systemImage: "safari")
                    }
                    .padding(.bottom, 6)
                }
                ForEach(Array(paragraphs.enumerated()), id: \.offset) { _, paragraph in
                    Text(paragraph.styled)
                        .font(paragraph.isHeading ? .headline : .footnote)
                        .padding(.top, paragraph.isHeading ? 8 : 0)
                        .padding(.leading, CGFloat(paragraph.indent) * 16)
                }
            }
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
        }
        .navigationTitle(Text(verbatim: "\(title) · \(license)"))
    }
}

/// The free version and the paid version, and what only the Mac does. Sections of a Form.
struct FreeAndWhy: View {
    static var title: LocalizedStringKey { Plan.hasFree ? "Compare Free and Paid" : "About the Paid Version" }

    var body: some View {
        Section {
            VersionExplainer(inCard: false)
                .padding(.vertical, 4)
        }
        Section {
            IconRow("eye.fill", "See what each app contacts")
            IconRow("network.slash", "Cut an app off from the internet")
            IconRow("bell.fill", "Get alerts about new trackers")
            IconRow("wifi.slash", "Turn off on Wi-Fi networks you pick")
        } header: { SectionHeaderText("Only on Mac") } footer: {
            Text("The first three are off while Work with VPNs is on.")
        }
    }
}

/// "Resumes in 4:59" (or "1:02:03" past an hour), with optional trailing detail.
struct PauseCountdown: View {
    let until: Date
    var detail: String? = nil

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let left = max(0, Int(until.timeIntervalSince(context.date).rounded(.up)))
            let text = Self.format(left)
            if let detail, !detail.isEmpty {
                Text("Resumes in \(text), \(detail).")
            } else {
                Text("Resumes in \(text).")
            }
        }
    }

    private static func format(_ seconds: Int) -> String {
        let h = seconds / 3600
        let m = (seconds % 3600) / 60
        let s = seconds % 60
        return h > 0 ? String(format: "%d:%02d:%02d", h, m, s) : String(format: "%d:%02d", m, s)
    }
}
