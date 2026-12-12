#!/usr/bin/env bash
# Produce only prebuilt Flutter example artifacts in dist/mpc-phone-example/native.
set -euo pipefail
cd "$(dirname "$0")/.."
host=$(rustc -vV | sed -n 's/^host: //p')
build_root=${CARGO_TARGET_DIR:-target}
out=dist/mpc-phone-example/native
if (( $# == 0 )); then
  set -- "$host" aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
  if [[ "$host" == *-apple-darwin ]]; then
    set -- "$@" aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
  fi
fi

build_target() (
  target=$1
  args=(--lib)
  case "$target" in
    aarch64-linux-android|armv7-linux-androideabi|x86_64-linux-android)
      ndk=${ANDROID_NDK_HOME:-${ANDROID_HOME:-$HOME/Library/Android/sdk}/ndk/28.2.13676358}
      case "$(uname -s)" in
        Darwin) prebuilt=darwin-x86_64 ;;
        Linux) prebuilt=linux-x86_64 ;;
        *) echo "Unsupported NDK build host" >&2; exit 1 ;;
      esac
      bin="$ndk/toolchains/llvm/prebuilt/$prebuilt/bin"
      compiler="$bin/${target/armv7-/armv7a-}${ANDROID_API_LEVEL:-24}-clang"
      [[ -x "$compiler" ]] || { echo "Missing NDK compiler: $compiler (set ANDROID_NDK_HOME)" >&2; exit 1; }
      suffix=${target//-/_}
      upper=$(printf %s "$suffix" | tr '[:lower:]' '[:upper:]')
      export "CC_$suffix=$compiler" "AR_$suffix=$bin/llvm-ar" "CARGO_TARGET_${upper}_LINKER=$compiler"
      ext=so ;;
    aarch64-apple-ios|aarch64-apple-ios-sim|x86_64-apple-ios)
      ext=dylib ;;
    aarch64-apple-darwin|x86_64-apple-darwin)
      ext=dylib
      args+=(--bin hardware-a) ;;
    x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu)
      ext=so
      args+=(--bin hardware-a) ;;
    *) echo "Unsupported target: $target" >&2; exit 1 ;;
  esac
  cargo build --locked --release --target "$target" -p mpc_phone_demo "${args[@]}"
  files=("libmpc_phone_demo.$ext")
  if (( ${#args[@]} > 1 )); then files+=(hardware-a); fi
  mkdir -p "$out/$target"
  for name in "${files[@]}"; do cp "$build_root/$target/release/$name" "$out/$target/$name"; done
  (cd "$out/$target" && shasum -a 256 "${files[@]}" > SHA256SUMS)
)

./scripts/generate-phone-header.sh --verify
for target in "$@"; do build_target "$target"; done
mkdir -p "$out/include"
cp include/cndt_mpc_phone_demo.h "$out/include/"
printf 'Artifacts: %s/%s\n' "$PWD" "$out"
