#!/bin/sh
# 从解包后的 SDK 运行。可用 OPENSSL_PREFIX 指向 OpenSSL 3 的安装目录。
# 无参数；全部 12 个场景通过返回 0，任一命令失败立即退出。
set -eu
cd "$(dirname "$0")/.."
sdk=$(pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/cndt-interop.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
shasum -a 256 -c SHA256SUMS > "$work/checksums.log"
if [ -n "${OPENSSL_PREFIX:-}" ]; then
    set -- "-I$OPENSSL_PREFIX/include" "-L$OPENSSL_PREFIX/lib" -lcrypto
else
    crypto_flags=$(pkg-config --cflags --libs libcrypto)
    set -- $crypto_flags
fi
cc -std=c11 -Wall -Wextra -Werror -Iinclude examples/host_lifecycle.c \
   -Llib -Wl,-rpath,"$sdk/lib" -lcndt_mpc_host "$@" -o "$work/host_lifecycle"
for profile in 1 2 3 4 5 6; do
    for lost in 1 2; do
        "$work/host_lifecycle" "$work/$profile-$lost" "$profile" "$lost"
    done
done
