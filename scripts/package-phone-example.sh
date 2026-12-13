#!/usr/bin/env bash
# Preserve the existing Flutter example entry point and output layout.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 -B scripts/package_phone_example.py "$@"
