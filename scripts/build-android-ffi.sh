#!/usr/bin/env bash
# 一键交叉编译 AA4C Android Rust 动态库（libaa4c_mobile.so）并生成 UniFFI Kotlin 绑定。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ANDROID_HOME="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
NDK_DIR="${ANDROID_NDK_HOME:-$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -n 1)}"
if [[ -z "${NDK_DIR:-}" || ! -d "$NDK_DIR" ]]; then
  echo "error: Android NDK not found under $ANDROID_HOME/ndk" >&2
  exit 1
fi

HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
HOST_ARCH="$(uname -m)"
if [[ "$HOST_OS" == "darwin" ]]; then
  PREBUILT="darwin-x86_64"
else
  PREBUILT="linux-x86_64"
fi
TOOLCHAIN="$NDK_DIR/toolchains/llvm/prebuilt/$PREBUILT/bin"
API_LEVEL="${AA4C_ANDROID_API:-26}"

OUT_JNI="$ROOT_DIR/apps/aa4c-android/app/src/main/jniLibs"
OUT_KT="$ROOT_DIR/apps/aa4c-android/app/src/main/java"
mkdir -p "$OUT_JNI/arm64-v8a" "$OUT_KT"

# 1. 交叉编译 arm64-v8a 动态库
export CC_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android${API_LEVEL}-clang"
export AR_aarch64_linux_android="$TOOLCHAIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/aarch64-linux-android${API_LEVEL}-clang"

cargo build --manifest-path "$ROOT_DIR/Cargo.toml" -p aa4c-mobile --release --target aarch64-linux-android
cp "$ROOT_DIR/target/aarch64-linux-android/release/libaa4c_mobile.so" "$OUT_JNI/arm64-v8a/libaa4c_mobile.so"

# 2. 用同版本内置 uniffi-bindgen 生成 Kotlin 绑定
cargo run --manifest-path "$ROOT_DIR/Cargo.toml" -p aa4c-mobile --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library "$ROOT_DIR/target/aarch64-linux-android/release/libaa4c_mobile.so" \
  --language kotlin \
  --out-dir "$OUT_KT"

echo "Android FFI build complete:"
echo "  so: $OUT_JNI/arm64-v8a/libaa4c_mobile.so"
echo "  kt: $OUT_KT/uniffi/aa4c_mobile/aa4c_mobile.kt"
