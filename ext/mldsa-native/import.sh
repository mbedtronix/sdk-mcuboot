#!/bin/sh
#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 mbedtronix
#
# Copy the part of mldsa-native that MCUboot builds into this directory.
#
# Usage: import.sh MLDSA_NATIVE_DIR
#
# MLDSA_NATIVE_DIR is a checkout of https://github.com/pq-code-package/mldsa-native
# at the release to import. Update the version and commit in README.md
# afterwards.

set -eu

src=${1:?usage: $0 MLDSA_NATIVE_DIR}
dst=$(cd "$(dirname "$0")" && pwd)

if [ ! -f "$src/mldsa/mldsa_native.c" ]; then
    echo "$src is not an mldsa-native checkout" >&2
    exit 1
fi

rm -rf "$dst/mldsa"
mkdir -p "$dst/mldsa/src/fips202"

cp "$src/LICENSE" "$dst/LICENSE"
cp "$src/mldsa/mldsa_native.c" "$src/mldsa/mldsa_native.h" "$dst/mldsa/"
cp "$src"/mldsa/src/*.c "$src"/mldsa/src/*.h "$src"/mldsa/src/*.inc "$dst/mldsa/src/"
cp "$src"/mldsa/src/fips202/*.c "$src"/mldsa/src/fips202/*.h "$dst/mldsa/src/fips202/"

# The native (assembly and intrinsics) backends under src/native and
# src/fips202/native are left out: MCUboot builds the portable C code only.

echo "Imported mldsa-native $(git -C "$src" describe --tags --always) ($(git -C "$src" rev-parse HEAD))"
