#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
generator=${CBINDGEN:-target/sdk-tools/bin/cbindgen}
if [ "$("$generator" --version)" != "cbindgen 0.29.2" ]; then
  echo "Install cbindgen 0.29.2 as described in README.md" >&2
  exit 1
fi
"$generator" --config cbindgen.toml --crate mpc-ffi --output include/cndt_mpc.h
cd bindings/dart
"${DART:-dart}" run ffigen --config ffigen.yaml
