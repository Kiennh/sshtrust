// swift-tools-version:6.1
import PackageDescription

// Bản vendor của apple/swift-nio-ssh 0.15.2 (commit e8de09a26d3d0a6ecf509fe0554bd27a6f9ee3d0) kèm MỘT bản vá
// nhỏ của SSHTrust (xem SSHTRUST-PATCH.md). Chỉ giữ target NIOSSH; bỏ ví dụ, benchmark, test của upstream.
// Phụ thuộc ghim đúng phiên bản (kiểm chứng ở Package.resolved của SSHTrustTerminal) để bản dựng lặp lại được,
// kể cả trong project Xcode sinh bởi XcodeGen (không có Package.resolved được commit).
let package = Package(
    name: "swift-nio-ssh",
    platforms: [
        .macOS(.v10_15),
        .iOS(.v13),
    ],
    products: [
        .library(name: "NIOSSH", targets: ["NIOSSH"])
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", exact: "2.105.2"),
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "5.2.0"),
        .package(url: "https://github.com/apple/swift-atomics.git", exact: "1.3.1"),
    ],
    targets: [
        .target(
            name: "NIOSSH",
            dependencies: [
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOConcurrencyHelpers", package: "swift-nio"),
                .product(name: "NIOFoundationCompat", package: "swift-nio"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "Atomics", package: "swift-atomics"),
            ]
        )
    ]
)
