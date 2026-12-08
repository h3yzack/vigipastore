#!/usr/bin/env bash
set -euo pipefail

mobile_dir="$(cd "$(dirname "$0")" && pwd)"
output="$1"
sdk="${ANDROID_HOME:?Set ANDROID_HOME to your Android SDK directory}"
ndk="$sdk/ndk/27.1.12297006"
case "$(uname -s)" in
  Darwin) host=darwin-x86_64 ;;
  Linux) host=linux-x86_64 ;;
  *) echo "Building the Android Rust library requires macOS or Linux." >&2; exit 1 ;;
esac
toolchain="$ndk/toolchains/llvm/prebuilt/$host/bin"
manifest="$mobile_dir/native/Cargo.toml"
export CARGO_TARGET_DIR="$output/cargo"
cargo build --locked --manifest-path "$manifest" --lib --release
case "$(uname -s)" in Darwin) extension=dylib ;; Linux) extension=so ;; esac
mkdir -p "$output/kotlin" "$output/jniLibs/arm64-v8a"
cargo run --locked --manifest-path "$manifest" --features bindgen --bin bindgen -- \
  generate --library "$CARGO_TARGET_DIR/release/libvigipastore_mobile.$extension" \
  --language kotlin --out-dir "$output/kotlin" --no-format
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$toolchain/aarch64-linux-android24-clang"
export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
export AR_aarch64_linux_android="$toolchain/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
cargo build --locked --manifest-path "$manifest" --lib --release --target aarch64-linux-android
cp "$CARGO_TARGET_DIR/aarch64-linux-android/release/libvigipastore_mobile.so" "$output/jniLibs/arm64-v8a/"
