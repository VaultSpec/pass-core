// swift-tools-version:5.9
// pass-core for the Apple apps: the Rust core (prebuilt, from this repository's releases) and its Swift bindings. Add
// this repository as a package dependency and pin a version. The Apple release workflow sets the URL and checksum.
// To build against a local scripts/build-apple.sh build instead, set PASS_CORE_XCFRAMEWORK to its path (relative to
// this folder), e.g. dist/apple/VaultSpecPassCoreFFI.xcframework.
import PackageDescription

let ffi: Target = Context.environment["PASS_CORE_XCFRAMEWORK"].map {
    .binaryTarget(name: "VaultSpecPassCoreFFI", path: $0)
} ?? .binaryTarget(
    name: "VaultSpecPassCoreFFI",
    url: "https://github.com/VaultSpec/pass-core/releases/download/v0.8.0/VaultSpecPassCoreFFI.xcframework.zip",
    checksum: "fa615fdaee0ca1375bea498b6d15666906e58fae6075e3f07eeeb6ec67d2085e"
)

let package = Package(
    name: "VaultSpecPassCore",
    platforms: [.iOS(.v17), .macOS(.v13)],
    products: [.library(name: "VaultSpecPassCore", targets: ["VaultSpecPassCore"])],
    targets: [
        ffi,
        .target(
            name: "VaultSpecPassCore",
            dependencies: ["VaultSpecPassCoreFFI"],
            path: "ffi/swift/Generated",
            exclude: ["VaultSpecPassCoreFFI.h", "VaultSpecPassCoreFFI.modulemap"],
            sources: ["VaultSpecPassCore.swift"]
        ),
        // The same checks as ffi/swift-check/run.sh on Linux, against the XCFramework: swift run swift-check
        .executableTarget(
            name: "swift-check",
            dependencies: ["VaultSpecPassCore"],
            path: "ffi/swift-check",
            exclude: ["run.sh", "obj"],
            sources: ["SwiftCheck.swift"]
        ),
    ]
)
