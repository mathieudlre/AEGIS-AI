#!/usr/bin/env bash
# Regenerate the hashed Python locks in the image used by ai/Dockerfile.
# The container sees only ai/requirements*. Wheels only: no package code is built.
# Existing pins are kept; pass "--upgrade-package NAME" to move one of them.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../../ai"
image=$(sed -nE 's/^FROM (python:[^ ]+@sha256:[0-9a-f]{64}) AS base\r?$/\1/p' Dockerfile)
[ -n "$image" ] || { echo "lock: pinned Python image not found" >&2; exit 1; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/lock.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
cp requirements*.in "$tmp/"
for f in requirements requirements-dev requirements-audit; do
  # An unhashed file is the pre-lock format: resolve from scratch.
  if grep -qs -- '--hash=' "$f.txt"; then cp "$f.txt" "$tmp/"; fi
done
host_tmp=$(cd "$tmp" && { pwd -W 2> /dev/null || pwd; })
docker run --rm --cap-drop ALL --security-opt no-new-privileges -v "$host_tmp:/ai" -w /ai \
  -e CUSTOM_COMPILE_COMMAND=scripts/ci/lock_python.sh "$image" sh -euc '
  pip install -q --root-user-action=ignore --disable-pip-version-check --only-binary=:all: pip-tools==7.7.0
  for f in requirements requirements-dev requirements-audit; do
    pip-compile -q --generate-hashes --strip-extras --allow-unsafe --no-emit-index-url --no-emit-trusted-host \
      --pip-args="--only-binary=:all:" "$@" -o "$f.txt" "$f.in"
  done' _ "$@"
for f in requirements requirements-dev requirements-audit; do
  grep -q -- '--hash=' "$tmp/$f.txt" || { echo "lock: $f.txt has no hash" >&2; exit 1; }
  tr -d '\r' < "$tmp/$f.txt" > "$f.txt"
done
grep -cE '^[a-z0-9_.-]+==' requirements.txt requirements-dev.txt requirements-audit.txt
