// swift-tools-version: 6.0
import PackageDescription

// App menu bar macOS. Dựng thành .app bằng build-app.sh (SPM chỉ ra executable trần).
let package = Package(
    name: "SSHTrustMac",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "SSHTrust", targets: ["SSHTrust"]),
        .library(name: "SSHTrustMacCore", targets: ["SSHTrustMacCore"]),
        // Binary phụ cho CLI Go (khóa Secure Enclave qua stdin/stdout). Dựng bằng build-helper.sh.
        .executable(name: "sshtrust-se", targets: ["sshtrust-se"]),
        // Lõi của sshtrust-se; project Xcode (project.yml) dựng binary phụ từ library này để nhúng vào .app.
        .library(name: "SSHTrustSEHelper", targets: ["SSHTrustSEHelper"]),
    ],
    dependencies: [
        .package(path: "../SSHTrustKit"),
    ],
    targets: [
        // Logic không phụ thuộc UI: state machine, dựng lệnh ssh, cache, backend.
        .target(
            name: "SSHTrustMacCore",
            dependencies: [.product(name: "SSHTrustKit", package: "SSHTrustKit")],
            resources: [.process("Resources")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        // Lõi của sshtrust-se (tách khỏi main.swift để test được); chỉ phụ thuộc SSHTrustKit.
        .target(
            name: "SSHTrustSEHelper",
            dependencies: [.product(name: "SSHTrustKit", package: "SSHTrustKit")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .executableTarget(
            name: "sshtrust-se",
            dependencies: ["SSHTrustSEHelper", .product(name: "SSHTrustKit", package: "SSHTrustKit")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .executableTarget(
            name: "SSHTrust",
            dependencies: ["SSHTrustMacCore", .product(name: "SSHTrustKit", package: "SSHTrustKit")],
            resources: [.process("Resources")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "SSHTrustSEHelperTests",
            dependencies: ["SSHTrustSEHelper", .product(name: "SSHTrustKit", package: "SSHTrustKit")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "SSHTrustMacCoreTests",
            dependencies: ["SSHTrustMacCore", .product(name: "SSHTrustKit", package: "SSHTrustKit")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
