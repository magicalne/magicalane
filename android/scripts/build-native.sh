#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ANDROID_DIR="$ROOT_DIR/android"
JNI_OUT="$ANDROID_DIR/app/src/main/jniLibs"
ABIS="arm64-v8a,armeabi-v7a,x86_64"
SKIP_GO=0
SKIP_RUST=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --abis) ABIS="$2"; shift 2 ;;
    --skip-go) SKIP_GO=1; shift ;;
    --skip-rust) SKIP_RUST=1; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

# Locate Android NDK
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [[ -z "$NDK" ]]; then
  SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
  if [[ -d "$SDK/ndk" ]]; then
    NDK="$(ls -1d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
  fi
fi
if [[ -z "$NDK" || ! -d "$NDK" ]]; then
  echo "Android NDK not found. Set ANDROID_NDK_HOME or install ndk;27.2.12479018." >&2
  exit 1
fi
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
if [[ ! -d "$TOOLCHAIN" ]]; then
  TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin"
fi
if [[ ! -d "$TOOLCHAIN" ]]; then
  echo "NDK LLVM toolchain not found under $NDK" >&2
  exit 1
fi
echo "Using NDK: $NDK"

API=26
IFS=',' read -r -a ABI_LIST <<< "$ABIS"

for ABI in "${ABI_LIST[@]}"; do
  case "$ABI" in
    arm64-v8a)
      RUST_TARGET="aarch64-linux-android"
      GO_ARCH="arm64"
      CC="$TOOLCHAIN/aarch64-linux-android${API}-clang"
      ;;
    armeabi-v7a)
      RUST_TARGET="armv7-linux-androideabi"
      GO_ARCH="arm"
      CC="$TOOLCHAIN/armv7a-linux-androideabi${API}-clang"
      ;;
    x86_64)
      RUST_TARGET="x86_64-linux-android"
      GO_ARCH="amd64"
      CC="$TOOLCHAIN/x86_64-linux-android${API}-clang"
      ;;
    *)
      echo "Unsupported ABI: $ABI" >&2
      exit 1
      ;;
  esac
  OUT_DIR="$JNI_OUT/$ABI"
  mkdir -p "$OUT_DIR"

  if [[ "$SKIP_RUST" -eq 0 ]]; then
    echo "=== Building libmagicalane_android.so for $ABI ($RUST_TARGET) ==="
    AR="$TOOLCHAIN/llvm-ar"
    RANLIB="$TOOLCHAIN/llvm-ranlib"
    LINKER_ENV="CARGO_TARGET_$(echo "$RUST_TARGET" | tr 'a-z-' 'A-Z_')_LINKER"
    RUSTFLAGS_ENV="CARGO_TARGET_$(echo "$RUST_TARGET" | tr 'a-z-' 'A-Z_')_RUSTFLAGS"
    CC_ENV="CC_$(echo "$RUST_TARGET" | tr '-' '_')"
    AR_ENV="AR_$(echo "$RUST_TARGET" | tr '-' '_')"
    RANLIB_ENV="RANLIB_$(echo "$RUST_TARGET" | tr '-' '_')"
    (
      export "$LINKER_ENV=$CC"
      export "$RUSTFLAGS_ENV=-C link-arg=-Wl,-z,max-page-size=16384"
      export "$CC_ENV=$CC"
      export "$AR_ENV=$AR"
      export "$RANLIB_ENV=$RANLIB"
      cargo build --manifest-path "$ANDROID_DIR/rust/Cargo.toml" --release --target "$RUST_TARGET"
    )
    cp "$ANDROID_DIR/rust/target/$RUST_TARGET/release/libmagicalane_android.so" "$OUT_DIR/libmagicalane_android.so"
    "$TOOLCHAIN/llvm-strip" --strip-unneeded "$OUT_DIR/libmagicalane_android.so" || true
  fi

  if [[ "$SKIP_GO" -eq 0 ]]; then
    echo "=== Building libtsnet.so for $ABI (android/$GO_ARCH) ==="
    (
      cd "$ANDROID_DIR/tailscale"
      export CGO_ENABLED=1
      export GOOS=android
      export GOARCH="$GO_ARCH"
      if [[ "$GO_ARCH" == "arm" ]]; then
        export GOARM=7
      fi
      export CC="$CC"
      export CGO_LDFLAGS="-Wl,-z,max-page-size=16384"
      go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o "$OUT_DIR/libtsnet.so" .
      rm -f "$OUT_DIR/libtsnet.h"
    )
  fi

  echo "=== Output $OUT_DIR ==="
  ls -lh "$OUT_DIR"
  file "$OUT_DIR"/*.so || true
done
