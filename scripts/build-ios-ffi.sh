#!/usr/bin/env bash
# 一键构建 AA4C iOS UniFFI Swift 绑定与 XCFramework，或运行本机 macOS Swift→Rust 冒烟实测。
#
# 用法：
#   ./scripts/build-ios-ffi.sh --host-smoke   # 本机 macOS：编 dylib + 生成 Swift 绑定 + swiftc 实编译并运行冒烟测试
#   ./scripts/build-ios-ffi.sh                # 完整 iOS：交叉编译 aarch64-apple-ios / aarch64-apple-ios-sim 并打包 XCFramework
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IOS_DIR="$ROOT_DIR/apps/aa4c-ios"
GEN_DIR="$IOS_DIR/Generated"
mkdir -p "$GEN_DIR"

if [[ "${1:-}" == "--host-smoke" ]]; then
  echo "[1/3] Building host libaa4c_mobile.dylib..."
  cargo build --manifest-path "$ROOT_DIR/Cargo.toml" -p aa4c-mobile

  echo "[2/3] Generating UniFFI Swift bindings..."
  cargo run --manifest-path "$ROOT_DIR/Cargo.toml" -p aa4c-mobile --features bindgen-cli --bin uniffi-bindgen -- \
    generate --library "$ROOT_DIR/target/debug/libaa4c_mobile.dylib" \
    --language swift \
    --out-dir "$GEN_DIR"

  echo "[3/3] Compiling & running Swift 6 AA4CCore + FFI smoke executable..."
  BUILD_DIR="$IOS_DIR/.build"
  mkdir -p "$BUILD_DIR"
  swiftc -swift-version 6 \
    -parse-as-library \
    -I "$GEN_DIR" \
    -import-objc-header "$GEN_DIR/aa4c_mobileFFI.h" \
    "$GEN_DIR/aa4c_mobile.swift" \
    "$IOS_DIR/Sources/AA4CCore/IosProximityBridge.swift" \
    "$IOS_DIR/Sources/AA4CCore/Aa4cEngineController.swift" \
    "$IOS_DIR/Tests/SwiftFfiSmokeMain.swift" \
    -L "$ROOT_DIR/target/debug" \
    -laa4c_mobile \
    -Xlinker -rpath -Xlinker "$ROOT_DIR/target/debug" \
    -o "$BUILD_DIR/aa4c-swift-smoke"

  "$BUILD_DIR/aa4c-swift-smoke"

  IOS_SIM_SDK="/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator.sdk"
  if [[ -d "$IOS_SIM_SDK" ]]; then
    echo "[4/4] Typechecking iOS 16+ SwiftUI App & ShareExtension with Swift 6 (-warnings-as-errors)..."
    swiftc -typecheck -warnings-as-errors -swift-version 6 \
      -sdk "$IOS_SIM_SDK" -target arm64-apple-ios16.0-simulator \
      -I "$GEN_DIR" -import-objc-header "$GEN_DIR/aa4c_mobileFFI.h" \
      "$GEN_DIR/aa4c_mobile.swift" \
      "$IOS_DIR/Sources/AA4CCore/IosProximityBridge.swift" \
      "$IOS_DIR/Sources/AA4CCore/Aa4cEngineController.swift" \
      "$IOS_DIR/Sources/AA4CApp/IosSystemPresenters.swift" \
      "$IOS_DIR/Sources/AA4CApp/AA4CApp.swift" \
      "$IOS_DIR/Sources/AA4CApp/ContentView.swift"
    swiftc -typecheck -warnings-as-errors -swift-version 6 \
      -sdk "$IOS_SIM_SDK" -target arm64-apple-ios16.0-simulator \
      "$IOS_DIR/ShareExtension/ShareViewController.swift"
    echo "iOS 16+ Swift 6 typecheck passed."
  fi
  exit 0
fi

echo "[1/4] Checking Rust iOS targets (aarch64-apple-ios & aarch64-apple-ios-sim)..."
for target in aarch64-apple-ios aarch64-apple-ios-sim; do
  if ! rustup target list --installed | grep -qx "$target"; then
    echo "Installing missing Rust target: $target"
    rustup target add "$target"
  fi
done

echo "[2/4] Cross-compiling libaa4c_mobile.a for iOS device & Apple Silicon simulator..."
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" -p aa4c-mobile --release --target aarch64-apple-ios
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" -p aa4c-mobile --release --target aarch64-apple-ios-sim

echo "[3/4] Generating UniFFI Swift bindings..."
cargo run --manifest-path "$ROOT_DIR/Cargo.toml" -p aa4c-mobile --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library "$ROOT_DIR/target/aarch64-apple-ios/release/libaa4c_mobile.a" \
  --language swift \
  --out-dir "$GEN_DIR"

echo "[4/4] Packaging AA4CMobileFFI.xcframework..."
HEADERS_DIR="$IOS_DIR/.build/xcframework-headers"
rm -rf "$HEADERS_DIR" "$IOS_DIR/AA4CMobileFFI.xcframework"
mkdir -p "$HEADERS_DIR"
cp "$GEN_DIR/aa4c_mobileFFI.h" "$HEADERS_DIR/"
cp "$GEN_DIR/aa4c_mobileFFI.modulemap" "$HEADERS_DIR/module.modulemap"

xcodebuild -create-xcframework \
  -library "$ROOT_DIR/target/aarch64-apple-ios/release/libaa4c_mobile.a" -headers "$HEADERS_DIR" \
  -library "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libaa4c_mobile.a" -headers "$HEADERS_DIR" \
  -output "$IOS_DIR/AA4CMobileFFI.xcframework"

echo "iOS FFI build complete:"
echo "  swift:       $GEN_DIR/aa4c_mobile.swift"
echo "  xcframework: $IOS_DIR/AA4CMobileFFI.xcframework"
