// swift-tools-version: 6.0
import PackageDescription

// Logic không-UI của app iOS (state machine, backend, xuất khóa/chứng chỉ). Không import UIKit,
// nên `swift test` chạy được trên macOS.
let package = Package(
    name: "SSHTrustiOSCore",
    defaultLocalization: "vi",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "SSHTrustiOSCore", targets: ["SSHTrustiOSCore"])],
    dependencies: [.package(path: "../../SSHTrustKit"), .package(path: "../SSHTrustTerminal")],
    targets: [
        .target(name: "SSHTrustiOSCore",
                dependencies: [.product(name: "SSHTrustKit", package: "SSHTrustKit"),
                               .product(name: "SSHTrustTerminal", package: "SSHTrustTerminal")],
                resources: [.process("Resources")],
                swiftSettings: [.swiftLanguageMode(.v5)]),
        .testTarget(name: "SSHTrustiOSCoreTests",
                    dependencies: ["SSHTrustiOSCore", .product(name: "SSHTrustKit", package: "SSHTrustKit"), .product(name: "SSHTrustTerminal", package: "SSHTrustTerminal")],
                    swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
