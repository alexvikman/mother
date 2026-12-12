// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Mother",
    platforms: [.macOS(.v15)],
    targets: [
        // Pure logic with no UI dependencies. Will be shared with the system extension later.
        .target(name: "MotherCore"),
        // Where real traffic comes from.
        .target(name: "MotherCapture", dependencies: ["MotherCore"]),
        .executableTarget(name: "Mother", dependencies: ["MotherCore", "MotherCapture"]),
        .testTarget(name: "MotherCoreTests", dependencies: ["MotherCore", "MotherCapture"]),
    ]
)
