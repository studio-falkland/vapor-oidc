// swift-tools-version: 6.4
import PackageDescription

let package = Package(
    name: "vapor-oidc",
    platforms: [
        .macOS("26.2"),
    ],
    products: [
        .library(name: "VaporOIDC", targets: ["VaporOIDC"]),
        .library(name: "VaporOIDCCore", targets: ["VaporOIDCCore"]),
        .library(name: "VaporOIDCMock", targets: ["VaporOIDCMock"]),
    ],
    dependencies: [
        .package(url: "https://github.com/vapor/vapor.git", from: "5.0.0-beta.4"),
        .package(url: "https://github.com/vapor/routing-kit.git", from: "5.0.0-beta.3"),
        .package(url: "https://github.com/vapor/jwt-kit.git", from: "5.0.0"),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.14.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "4.0.0"),
        .package(url: "https://github.com/apple/swift-http-types.git", from: "1.7.0"),
        .package(url: "https://github.com/swift-extras/swift-extras-base64.git", from: "1.2.0"),
    ],
    targets: [
        .target(
            name: "VaporOIDCCore",
            dependencies: [
                .product(name: "JWTKit", package: "jwt-kit"),
                .product(name: "Logging", package: "swift-log"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "Vapor", package: "vapor"),
                .product(name: "ExtrasBase64", package: "swift-extras-base64"),
            ]
        ),
        .target(
            name: "VaporOIDC",
            dependencies: [
                "VaporOIDCCore",
                .product(name: "Vapor", package: "vapor"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
                .product(name: "Logging", package: "swift-log"),
            ]
        ),
        .target(
            name: "VaporOIDCMock",
            dependencies: [
                "VaporOIDCCore",
                .product(name: "Vapor", package: "vapor"),
                .product(name: "RoutingKit", package: "routing-kit"),
                .product(name: "JWTKit", package: "jwt-kit"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
                .product(name: "Logging", package: "swift-log"),
            ]
        ),
        .testTarget(
            name: "VaporOIDCCoreTests",
            dependencies: ["VaporOIDCCore"]
        ),
        .testTarget(
            name: "VaporOIDCTests",
            dependencies: [
                "VaporOIDC",
                .product(name: "Vapor", package: "vapor"),
                .product(name: "VaporTesting", package: "vapor"),
            ]
        ),
        .testTarget(
            name: "VaporOIDCMockTests",
            dependencies: [
                "VaporOIDCMock",
                "VaporOIDCCore",
                .product(name: "Vapor", package: "vapor"),
                .product(name: "VaporTesting", package: "vapor"),
                .product(name: "JWTKit", package: "jwt-kit"),
            ]
        ),
    ]
)
