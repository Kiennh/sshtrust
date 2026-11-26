// swift-tools-version: 6.0
import PackageDescription

// App menu bar macOS. Dựng thành .app bằng build-app.sh (SPM chỉ ra executable trần).
let package = Package(
    name: "SSHTrustMac",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "SSHTrust", targets: ["SSHTrust"]),
        .library(name: "SSHTrustMacCore", targets: ["SSHTrustMacCore"]),
    ],
    dependencies: [
        .package(path: "../SSHTrustKit"),
    ],
    targets: [
        // Logic không phụ thuộc UI: state machine, dựng lệnh ssh, cache, backend.
        .target(
            name: "SSHTrustMacCore",
            dependencies: [.product(name: "SSHTrustKit", package: "SSHTrustKit")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .executableTarget(
            name: "SSHTrust",
            dependencies: ["SSHTrustMacCore", .product(name: "SSHTrustKit", package: "SSHTrustKit")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "SSHTrustMacCoreTests",
            dependencies: ["SSHTrustMacCore", .product(name: "SSHTrustKit", package: "SSHTrustKit")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
