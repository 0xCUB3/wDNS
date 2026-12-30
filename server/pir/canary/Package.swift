// swift-tools-version: 6.0
// The wDNS PIR canary: queries a running PIRService the way a device does
// (Privacy Pass tokens, keyword PIR) for hosts that must and must not be in
// the database. Sources/Canary vendors Apple's PIRServiceTesting client
// (Apache-2.0, pir-service-example) with a URLSession transport in place of
// Hummingbird's test client, which can't reach a remote server.
import PackageDescription

let package = Package(
    name: "canary",
    platforms: [.macOS(.v15)],
    dependencies: [
        .package(path: "../../.deps/pir-service-example"),
        .package(url: "https://github.com/apple/swift-homomorphic-encryption", branch: "release/1.1"),
        .package(url: "https://github.com/apple/swift-http-types.git", from: "1.4.0"),
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.86.0"),
        .package(url: "https://github.com/apple/swift-protobuf", from: "1.38.1"),
    ],
    targets: [
        .executableTarget(
            name: "Canary",
            dependencies: [
                .product(name: "PrivacyPass", package: "pir-service-example"),
                .product(name: "Util", package: "pir-service-example"),
                .product(name: "HomomorphicEncryption", package: "swift-homomorphic-encryption"),
                .product(name: "PrivateInformationRetrieval", package: "swift-homomorphic-encryption"),
                .product(name: "PrivateInformationRetrievalProtobuf", package: "swift-homomorphic-encryption"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOFoundationCompat", package: "swift-nio"),
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ]),
    ])
