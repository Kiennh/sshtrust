// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SSHTrustKit",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [
        .library(name: "SSHTrustKit", targets: ["SSHTrustKit"]),
    ],
    targets: [
        .target(name: "SSHTrustKit"),
        .testTarget(
            name: "SSHTrustKitTests",
            dependencies: ["SSHTrustKit"],
            resources: [.copy("Resources")]
        ),
    ]
)
