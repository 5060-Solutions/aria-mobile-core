#!/bin/bash
# Build aria-mobile-core for iOS and update the iOS app.
#
# Prerequisites:
#   rustup target add aarch64-apple-ios aarch64-apple-ios-sim \
#       aarch64-apple-watchos aarch64-apple-watchos-sim
#   Xcode + xcodegen installed
#
# Usage:
#   ./build-ios.sh [debug|release]
#
# Environment overrides:
#   IOS_DIR   aria-ios checkout to update (default: ../aria-ios)
#   IPHONEOS_DEPLOYMENT_TARGET, IPHONESIMULATOR_DEPLOYMENT_TARGET,
#   WATCHOS_DEPLOYMENT_TARGET, WATCHOS_SIMULATOR_DEPLOYMENT_TARGET (default 26.0)

set -euo pipefail

MODE="${1:-release}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
IOS_DIR="${IOS_DIR:-$SCRIPT_DIR/../aria-ios}"
BRIDGE_DIR="$IOS_DIR/AriaSoftphone/Bridge"
FRAMEWORK_DIR="$IOS_DIR/AriaMobileCore.xcframework"

CARGO_FLAGS=""
TARGET_DIR="debug"
if [ "$MODE" = "release" ]; then
    CARGO_FLAGS="--release"
    TARGET_DIR="release"
fi

# Deployment targets (match aria-ios build-rust.sh); the C dependencies (including aws-lc)
# read these through the cc crate. Each slice sees only its own platform's
# variables: clang refuses to compile at all when both IPHONEOS_ and
# WATCHOS_DEPLOYMENT_TARGET are in the environment ("conflicting deployment
# targets"), which is what the iOS and watchOS builds would otherwise share.
IOS_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-26.0}"
IOS_SIM_TARGET="${IPHONESIMULATOR_DEPLOYMENT_TARGET:-$IOS_TARGET}"
WATCH_TARGET="${WATCHOS_DEPLOYMENT_TARGET:-26.0}"
WATCH_SIM_TARGET="${WATCHOS_SIMULATOR_DEPLOYMENT_TARGET:-$WATCH_TARGET}"
unset IPHONEOS_DEPLOYMENT_TARGET IPHONESIMULATOR_DEPLOYMENT_TARGET \
    WATCHOS_DEPLOYMENT_TARGET WATCHOS_SIMULATOR_DEPLOYMENT_TARGET

ios_env() {
    env IPHONEOS_DEPLOYMENT_TARGET="$IOS_TARGET" \
        IPHONESIMULATOR_DEPLOYMENT_TARGET="$IOS_SIM_TARGET" "$@"
}
watch_env() {
    env WATCHOS_DEPLOYMENT_TARGET="$WATCH_TARGET" \
        WATCHOS_SIMULATOR_DEPLOYMENT_TARGET="$WATCH_SIM_TARGET" "$@"
}

cd "$SCRIPT_DIR"

echo "=== Building aria-mobile-core for iOS ($MODE) ==="

# Build device library
echo "Building aarch64-apple-ios (device)..."
ios_env cargo rustc $CARGO_FLAGS --target aarch64-apple-ios --lib --crate-type staticlib

# Build simulator library
echo "Building aarch64-apple-ios-sim (simulator)..."
ios_env cargo rustc $CARGO_FLAGS --target aarch64-apple-ios-sim --lib --crate-type staticlib

# Build watchOS libraries (no `ai` features)
echo "Building aarch64-apple-watchos (device)..."
watch_env cargo rustc $CARGO_FLAGS --target aarch64-apple-watchos --lib --crate-type staticlib

echo "Building aarch64-apple-watchos-sim (simulator)..."
watch_env cargo rustc $CARGO_FLAGS --target aarch64-apple-watchos-sim --lib --crate-type staticlib

# Universal simulator lib (just arm64 sim for now)
SIM_LIB="target/universal-ios-sim/$TARGET_DIR"
mkdir -p "$SIM_LIB"
cp "target/aarch64-apple-ios-sim/$TARGET_DIR/libaria_mobile_core.a" "$SIM_LIB/libaria_mobile_core.a"

# Generate Swift bindings
echo "Generating UniFFI Swift bindings..."
cargo run --features uniffi/cli -- generate src/aria_mobile.udl \
    --language swift \
    --out-dir "$BRIDGE_DIR"

# Prepare headers for xcframework (C header + modulemap only)
HEADERS_DIR="target/xcframework-headers"
rm -rf "$HEADERS_DIR"
mkdir -p "$HEADERS_DIR"
cp "$BRIDGE_DIR/aria_mobileFFI.h" "$HEADERS_DIR/"
cp "$BRIDGE_DIR/aria_mobileFFI.modulemap" "$HEADERS_DIR/module.modulemap"

# Create xcframework
echo "Creating XCFramework..."
rm -rf "$FRAMEWORK_DIR"
xcodebuild -create-xcframework \
    -library "target/aarch64-apple-ios/$TARGET_DIR/libaria_mobile_core.a" \
    -headers "$HEADERS_DIR" \
    -library "$SIM_LIB/libaria_mobile_core.a" \
    -headers "$HEADERS_DIR" \
    -library "target/aarch64-apple-watchos/$TARGET_DIR/libaria_mobile_core.a" \
    -headers "$HEADERS_DIR" \
    -library "target/aarch64-apple-watchos-sim/$TARGET_DIR/libaria_mobile_core.a" \
    -headers "$HEADERS_DIR" \
    -output "$FRAMEWORK_DIR"

# Regenerate Xcode project if xcodegen is available
if command -v xcodegen &>/dev/null && [ -f "$IOS_DIR/project.yml" ]; then
    echo "Regenerating Xcode project..."
    cd "$IOS_DIR" && xcodegen generate
fi

echo ""
echo "=== Done ==="
echo "XCFramework: $FRAMEWORK_DIR"
echo "Swift bindings: $BRIDGE_DIR/aria_mobile.swift"
echo ""
echo "Now build in Xcode or:"
echo "  cd $IOS_DIR"
echo "  xcodebuild -project AriaSoftphone.xcodeproj -scheme AriaSoftphone \\"
echo "    -destination 'platform=iOS Simulator,name=iPhone 17 Pro' \\"
echo "    -sdk iphonesimulator build"
