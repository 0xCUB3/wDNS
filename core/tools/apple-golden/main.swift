// Writes Apple-format Bloom filter plists with SwiftBloomFilter from Apple's
// "Filtering traffic by URL" sample, compiled into this tool by generate.sh.
// Usage: golden <input-file> <tolerance> <seed> <output.plist>
import Foundation

let args = CommandLine.arguments
let lines = try String(contentsOfFile: args[1], encoding: .utf8)
    .split(whereSeparator: \.isNewline)
    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
    .filter { !$0.isEmpty }
let filter = try BloomFilter(items: lines, falsePositiveTolerance: Double(args[2])!, murmurSeed: UInt32(args[3])!)
let encoder = PropertyListEncoder()
encoder.outputFormat = .xml
try encoder.encode(filter).write(to: URL(fileURLWithPath: args[4]), options: [.atomic])
