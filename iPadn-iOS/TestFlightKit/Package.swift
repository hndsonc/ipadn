// swift-tools-version: 5.9
import PackageDescription

// Wires TestFlightKit to AppleAuth (apple-auth/apple-auth v0.1.5,
// vendored in ../Packages/AppleAuth) so the public fork can build
// the TestFlight sign-in flow.
let package = Package(
    name: "TestFlightKit",
    platforms: [.iOS(.v16)],
    products: [.library(name: "TestFlightKit", targets: ["TestFlightKit"])],
    dependencies: [.package(path: "../Packages/AppleAuth")],
    targets: [
        .target(name: "TestFlightKit",
                dependencies: [.product(name: "AppleAuth", package: "AppleAuth")],
                path: ".")
    ]
)
