#!/bin/sh
# Check that every locked package has a hashed wheel for one architecture.
# Runs inside the pinned Python image: check_python_lock.sh ARCH LOCK_FILE
# Resolves wheels only; it does not run them on the target architecture.
set -eu
arch=$1 lock=$2
glibc=$(python -c 'import os; print(os.confstr("CS_GNU_LIBC_VERSION").split(".")[1])')
set -- --platform "manylinux2014_$arch"
n=17
while [ "$n" -le "$glibc" ]; do set -- "$@" --platform "manylinux_2_${n}_$arch"; n=$((n + 1)); done
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
pip download -q --disable-pip-version-check --no-cache-dir --no-deps --require-hashes --only-binary=:all: \
  --implementation cp --python-version 3.12 --abi cp312 --abi abi3 --abi none "$@" -d "$dir" -r "$lock"
want=$(grep -cE '^[a-z0-9_.-]+==' "$lock")
got=$(find "$dir" -name '*.whl' | wc -l)
other=$(find "$dir" -type f ! -name "*_$arch.whl" ! -name '*-any.whl' | wc -l)
native=$(find "$dir" -name "*_$arch.whl" | wc -l)
echo "lock $lock $arch: packages=$want wheels=$got native=$native unexpected=$other glibc=2.$glibc"
[ "$want" -gt 0 ] && [ "$got" -eq "$want" ] && [ "$other" -eq 0 ]
