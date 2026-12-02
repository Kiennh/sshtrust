// swift-tools-version: 6.1
import PackageDescription

// Phiên SSH tương tác nhúng trong app (không UI, không UIKit): `swift test` chạy được trên macOS.
// NIOSSH lấy từ bản vendor `../Vendor/swift-nio-ssh` (swift-nio-ssh 0.15.2 + một bản vá host certificate,
// xem ../Vendor/swift-nio-ssh/SSHTRUST-PATCH.md). SwiftTerm (UI) nằm ở target app, không ở đây.
let package = Package(
    name: "SSHTrustTerminal",
    defaultLocalization: "vi",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "SSHTrustTerminal", targets: ["SSHTrustTerminal"])],
    dependencies: [
        .package(path: "../../SSHTrustKit"),
        .package(path: "../Vendor/swift-nio-ssh"),
        .package(url: "https://github.com/apple/swift-nio.git", exact: "2.105.2"),
    ],
    targets: [
        .target(
            name: "SSHTrustTerminal",
            dependencies: [
                .product(name: "SSHTrustKit", package: "SSHTrustKit"),
                .product(name: "NIOSSH", package: "swift-nio-ssh"),
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
                .product(name: "NIOConcurrencyHelpers", package: "swift-nio"),
            ],
            resources: [.process("Resources")],
            swiftSettings: [.swiftLanguageMode(.v5)]),
        .testTarget(
            name: "SSHTrustTerminalTests",
            dependencies: [
                "SSHTrustTerminal",
                .product(name: "SSHTrustKit", package: "SSHTrustKit"),
                .product(name: "NIOSSH", package: "swift-nio-ssh"),
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
                .product(name: "NIOEmbedded", package: "swift-nio"),
            ],
            swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
