#!/usr/bin/env bash
# Scan the full Git history, including changes made only in merge commits, then
# the working tree. Usage: scan_secrets.sh REPOSITORY GITLEAKS_IMAGE
# Remerge diffs need a writable object store, so history is scanned in a mirror.
# Native Git on Windows does not understand /tmp paths, hence host_tmp.
set -euo pipefail
export MSYS_NO_PATHCONV=1
repo=$(cd "$1" && { pwd -W 2> /dev/null || pwd; }) image=$2
label=(); [ -z "${LABEL:-}" ] || label=(--label "$LABEL")
tmp=$(mktemp -d "${SCAN_TMP:-${TMPDIR:-/tmp}}/scan.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
host_tmp=$(cd "$tmp" && { pwd -W 2> /dev/null || pwd; })

[ "$(git -C "$repo" rev-parse --is-shallow-repository)" = false ] || { echo "scan: shallow history" >&2; exit 2; }
git clone -q --mirror --no-hardlinks "$repo" "$host_tmp/mirror.git"
if [ -n "$(git -C "$host_tmp/mirror.git" rev-list --all --min-parents=3)" ]; then
  echo "scan: a merge with more than two parents cannot be checked" >&2; exit 2
fi
ignore=(); [ ! -f "$repo/.gitleaksignore" ] || ignore=(--gitleaks-ignore-path /repo/.gitleaksignore)

# run NAME ARGS...: fail on findings, on scanner errors and on an empty scan.
run() {
  local name=$1 rc=0 log="$tmp/$1.log" bytes; shift
  docker run --rm --pull="${PULL:-never}" --network none "${label[@]}" -v "$repo:/repo:ro" \
    -v "$host_tmp/mirror.git:/mirror.git" "$image" "$@" "${ignore[@]}" --redact --no-banner > "$log" 2>&1 || rc=$?
  sed -i 's/\x1b\[[0-9;]*m//g' "$log"
  bytes=$(sed -nE 's/.*scanned ~([0-9]+) bytes.*/\1/p' "$log" | tail -1)
  commits=$(sed -nE 's/.* ([0-9]+) commits scanned.*/\1/p' "$log" | tail -1)
  echo "scan $name: exit=$rc bytes=${bytes:-0} commits=${commits:-n/a}"
  if [ "$rc" -ne 0 ]; then cat "$log" >&2; return 1; fi
  if grep -qE ' (ERR|FTL) ' "$log"; then cat "$log" >&2; return 1; fi
  [ "${bytes:-0}" -gt 0 ] || { echo "scan $name: nothing was scanned" >&2; return 1; }
}
status=0
run history git /mirror.git --log-opts="--all --full-history --no-renames --diff-merges=remerge" || status=1
[ "${commits:-0}" -gt 0 ] || { echo "scan history: no commit was scanned" >&2; status=1; }
run tree dir /repo || status=1
exit "$status"
