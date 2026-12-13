#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
version=$(./scripts/sdk-version.py)
host=$(rustc -vV | sed -n 's/^host: //p')
case "$host" in
  *-apple-darwin)
      extension=dylib
      # Keep cc-rs native objects and rustc on the same deployment target.
      default_min=$(rustc --print deployment-target | cut -d= -f2)
      export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-$default_min}
      ;;
  *-linux-*) extension=so ;;
  *) echo "Unix host required" >&2; exit 1 ;;
esac
generator=${CBINDGEN:-target/sdk-tools/bin/cbindgen}
test "$("$generator" --version)" = "cbindgen 0.29.2"
features=$(cargo tree --locked --target "$host" -e normal,build,features -p mpc-host-ffi)
if printf '%s\n' "$features" | grep -q demo-share-view; then
    echo "Refusing to package inspection features in the host SDK" >&2
    exit 1
fi
cargo build --release --locked --target "$host" -p mpc-host-ffi
mkdir -p dist
work=$(mktemp -d "${TMPDIR:-/tmp}/cndt-package.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
name="cndt-mpc-host-sdk-$version-$host"
pkg="$work/$name"
mkdir -p "$pkg/include" "$pkg/lib" "$pkg/rust" "$pkg/examples"
"$generator" --config crates/mpc-host-ffi/cbindgen.toml --crate mpc-host-ffi --output "$pkg/include/cndt_mpc_host.h"
cmp include/cndt_mpc_host.h "$pkg/include/cndt_mpc_host.h"
build_root=${CARGO_TARGET_DIR:-target}
cp "$build_root/$host/release/libcndt_mpc_host.a" "$build_root/$host/release/libcndt_mpc_host.$extension" "$pkg/lib/"
if [ "$extension" = dylib ]; then
    otool -D "$pkg/lib/libcndt_mpc_host.dylib" | grep -qx '@rpath/libcndt_mpc_host.dylib'
fi
mkdir -p "$pkg/docs"
sed -e 's|](../crates/|](rust/crates/|g' -e 's|](../include/|](include/|g' \
    -e 's|](mpc-api-and-device-protocol-v0.1.md)|](docs/mpc-api-and-device-protocol-v0.1.md)|g' \
    docs/host-sdk.md > "$pkg/README.md"
sed -E -e 's@\]\(host-sdk\.md@](../README.md@g' \
    -e 's@\[([^]]+)\]\((mpc-core-architecture-v0\.1\.md|mpc-wallet-technical-design-v0\.2\.md)\)@\1（源仓库 docs/\2）@g' \
    docs/mpc-api-and-device-protocol-v0.1.md > "$pkg/docs/mpc-api-and-device-protocol-v0.1.md"
printf "%s\n" "$version" > "$pkg/SDK_VERSION"
cp tests/interop/host_lifecycle.c tests/interop/check_host.sh "$pkg/examples/"
cp Cargo.toml Cargo.lock rust-toolchain.toml "$pkg/rust/"
cp -R crates tools "$pkg/rust/"
{ rustc -vV; cargo -V; cc --version; if [ "$extension" = dylib ]; then sw_vers; xcrun --sdk macosx --show-sdk-version; echo "MACOSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET"; fi; file "$pkg/lib/libcndt_mpc_host.$extension" | sed 's|.*/||'; } > "$pkg/BUILD.txt"
printf '%s\n' "$features" > "$pkg/FEATURES.txt"
cargo metadata --locked --format-version 1 --filter-platform "$host" > "$work/meta.json"
python3 - "$work/meta.json" "$pkg" <<'PY'
import hashlib, json, pathlib, shutil, sys
meta = json.loads(pathlib.Path(sys.argv[1]).read_text())
pkg = pathlib.Path(sys.argv[2])
by_id = {p['id']: p for p in meta['packages']}
edges = {n['id']: n['deps'] for n in meta['resolve']['nodes']}
todo = [p['id'] for p in meta['packages'] if p['name'] == 'mpc-host-ffi']
seen = set()
while todo:
    item = todo.pop()
    if item not in seen:
        seen.add(item)
        todo.extend(d['pkg'] for d in edges[item] if any(k['kind'] in (None,'build') for k in d['dep_kinds']))
rows = ['name\tversion\tlicense\tsource']
for entry in sorted((by_id[i] for i in seen),key=lambda p:(p['name'],p['version'])):
    name, version = entry['name'], entry['version']
    rows.append('\t'.join([name, version, entry['license'] or 'see source', entry['source'] or 'workspace']))
    if entry['source']:
        root = pathlib.Path(entry['manifest_path']).parent
        for path in sorted(root.iterdir()):
            if path.is_file() and path.name.upper().startswith(('LICENCE','LICENSE','COPYING','NOTICE')):
                dest = pkg/'notices'/f'{name}-{version}'/path.name
                dest.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(path,dest)
(pkg/'DEPENDENCIES.tsv').write_text('\n'.join(rows)+'\n')
files = sorted(p for p in pkg.rglob('*') if p.is_file())
(pkg/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(pkg)}\n' for p in files))
PY
COPYFILE_DISABLE=1 tar -C "$work" -czf "$work/$name.tar.gz" "$name"
mv "$work/$name.tar.gz" "dist/$name.tar.gz"
(cd dist && shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256")
echo "dist/$name.tar.gz"
