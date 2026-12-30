//
//  LicenseParagraph.swift
//  wDNS
//

import Foundation

/// A paragraph of a license. The files are wrapped for an 80-column terminal,
/// so on a phone every line would wrap twice; this joins the lines back
/// together. The words stay as they are.
struct LicenseParagraph: Equatable {
    var text: String
    var isHeading = false
    /// 0 to 3.
    var indent = 0
    var isMarkdown = false

    /// With bold and links where the license is written in Markdown.
    var styled: AttributedString {
        let options = AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        return (isMarkdown ? try? AttributedString(markdown: text, options: options) : nil) ?? AttributedString(text)
    }

    static func read(_ license: String) -> [LicenseParagraph] {
        // Markdown isn't wrapped: each line is a paragraph.
        let markdown = license.hasPrefix("# ")
        var result: [LicenseParagraph] = []
        var open = false // the next line goes on with the last paragraph
        for raw in license.components(separatedBy: .newlines) {
            var line = raw
            // The Mozilla license draws boxes out of asterisks.
            if !markdown, line.count > 60, line.hasPrefix("*"), line.hasSuffix("*") { line = String(line.dropFirst().dropLast()) }
            let text = line.trimmingCharacters(in: .whitespaces)
            if text.allSatisfy({ "=-*—".contains($0) }) {
                // A line drawn under a single line makes that a heading.
                if open, !text.isEmpty { result[result.count - 1].isHeading = true }
                open = false
                continue
            }
            let depth = line.prefix { $0 == " " }.count
            let isItem = text.prefixMatch(of: #/\([a-z]\) |[a-z]{1,4}[.)] /#) != nil
            if markdown {
                result.append(readMarkdown(text))
            } else if depth >= 10, !open, !isItem {
                result.append(.init(text: text, isHeading: true)) // centered
                open = false
            } else if open, !text.hasPrefix("Everyone is permitted") {
                result[result.count - 1].text += " " + text
            } else {
                result.append(.init(text: text, indent: depth >= 10 ? 3 : depth >= 5 ? 2 : depth >= 3 || isItem ? 1 : 0))
                open = true
            }
        }
        for i in result.indices where !markdown && result[i].text.count < 90 {
            if i == 0 || result[i].text.prefixMatch(of: #/(\d+\.(\d+\.)?|Section \d+ --) [A-Z]/#) != nil && result[i].indent == 0 { result[i].isHeading = true }
        }
        return result
    }

    private static func readMarkdown(_ line: String) -> LicenseParagraph {
        if line.hasPrefix("#") { return .init(text: line.drop { $0 == "#" }.trimmingCharacters(in: .whitespaces), isHeading: true) }
        var text = Substring(line), indent = 0
        while text.hasPrefix("* ") { text = text.dropFirst(2); indent += 1 }
        return .init(text: (indent > 0 ? "• " : "") + text.replacingOccurrences(of: "<br>", with: ""), indent: max(0, min(2, indent) - 1), isMarkdown: true)
    }
}
