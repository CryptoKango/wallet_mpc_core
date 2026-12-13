#!/usr/bin/env bash
# Only a standalone test binary. Never link this musl target into a uClibc process.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(./scripts/sdk-version.py --check)
target=armv7-unknown-linux-musleabihf
out="dist/rv1106-tests-$version"
readelf=${READELF:-arm-linux-musleabihf-readelf}
command -v "$readelf" >/dev/null || { echo 'Set READELF to llvm-readelf or ARM readelf' >&2; exit 1; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/cndt-cross.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cargo test --locked --no-run --release -p mpc-host-sdk --test lifecycle --target "$target" \
    --message-format=json-render-diagnostics > "$tmp/build.json"
exe=$(python3 - "$tmp/build.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    files = [m['executable'] for m in map(json.loads,stream)
             if m.get('executable') and m['target']['name']=='lifecycle' and m['profile']['test']]
if len(files)!=1:
    raise SystemExit("Expected a single lifecycle test")
print(files[0])
PY
)
"$readelf" -h -l -d -A "$exe" > "$tmp/ELF.txt"
python3 - "$exe" "$tmp/ELF.txt" <<'PY'
import pathlib,struct,sys
with open(sys.argv[1],'rb') as stream:
    h=stream.read(52)
flags=struct.unpack_from('<I',h,36)[0]
if (h[:6]!=b'\x7fELF\x01\x01' or struct.unpack_from('<H',h,18)[0]!=40
    or flags & 0xff000600 != 0x05000400):
    raise SystemExit('Expected ARM little-endian ELF32 EABI5 hard-float')
info=pathlib.Path(sys.argv[2]).read_text()
if 'INTERP' in info or 'NEEDED' in info:
    raise SystemExit('Expected a self-contained musl executable')
PY
mkdir -p "$out"
cp "$exe" "$out/mpc-lifecycle"
cp "$tmp/ELF.txt" "$out/"
{ echo "SDK_VERSION=$version"; echo "TARGET=$target"; rustc -vV; cargo -V; shasum -a 256 Cargo.lock; } > "$out/BUILD.txt"
(cd "$out" && shasum -a 256 mpc-lifecycle ELF.txt BUILD.txt > SHA256SUMS)
echo "$out/mpc-lifecycle"
