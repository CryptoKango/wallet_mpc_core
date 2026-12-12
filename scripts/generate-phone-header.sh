#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
generator=${CBINDGEN:-target/sdk-tools/bin/cbindgen}
if [ "$("$generator" --version)" != "cbindgen 0.29.2" ]; then
  echo 'Install cbindgen with: cargo install --locked --version 0.29.2 --root target/sdk-tools cbindgen' >&2
  exit 1
fi
exec "$generator" --crate mpc_phone_demo --config tools/mpc-phone-demo/cbindgen.toml \
  --output include/cndt_mpc_phone_demo.h "$@"
