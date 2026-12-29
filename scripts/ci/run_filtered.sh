#!/bin/sh
# Run a test command without showing event contents.
# Usage: run_filtered.sh cargo|vector|status -- COMMAND...
# Raw output stays in a temporary folder (/raw tmpfs in containers) and is always
# deleted. Only allowlisted lines are printed. The exit code is preserved.
set -u
mode=${1:?mode}; shift
[ "${1:-}" = "--" ] && shift
[ $# -gt 0 ] || { echo "run_filtered: no command" >&2; exit 2; }

umask 077
if [ -d /raw ] && [ -w /raw ]; then dir=$(mktemp -d /raw/run.XXXXXX); else dir=$(mktemp -d); fi || exit 2
pid=
trap 'rm -rf "$dir"' EXIT
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; exit 143' INT TERM HUP

"$@" > "$dir/raw" 2>&1 &
pid=$!
wait "$pid"
rc=$?
pid=

esc=$(printf '\033')
sed "s/${esc}\[[0-9;]*m//g" "$dir/raw" | tr -d '\r' > "$dir/out"

case $mode in
  cargo)
    allow='^test [A-Za-z0-9_:]+( - should panic)? \.\.\. (ok|FAILED|ignored)$|^running [0-9]+ tests?$|^test result: (ok|FAILED)\. [0-9]+ passed; [0-9]+ failed; [0-9]+ ignored; [0-9]+ measured; [0-9]+ filtered out; finished in [0-9.]+s$'
    grep -E "$allow" "$dir/out" > "$dir/shown"
    # Location only: the panic message on the next lines is never printed.
    grep -oE "panicked at [A-Za-z0-9_./-]+:[0-9]+:[0-9]+" "$dir/out" >> "$dir/shown"
    grep -oE '^error\[E[0-9]+\]' "$dir/out" | sort | uniq -c >> "$dir/shown"
    pass=$(sed -nE 's/^test result: .* ([0-9]+) passed; .*/\1/p' "$dir/out" | awk '{ n += $1 } END { print n + 0 }')
    fail=$(sed -nE 's/^test result: .* ([0-9]+) failed; .*/\1/p' "$dir/out" | awk '{ n += $1 } END { print n + 0 }')
    ;;
  vector)
    grep -E '^test .{1,200} \.\.\. (passed|failed)$' "$dir/out" > "$dir/shown"
    pass=$(grep -c ' \.\.\. passed$' "$dir/shown")
    fail=$(grep -c ' \.\.\. failed$' "$dir/shown")
    ;;
  status)
    : > "$dir/shown"; pass=; fail=0
    ;;
  *) echo "run_filtered: unknown mode $mode" >&2; exit 2 ;;
esac

cat "$dir/shown"
echo "filtered: exit=$rc passed=${pass:-n/a} failed=$fail raw_lines=$(wc -l < "$dir/out" | tr -d ' ')"
[ "$rc" -eq 0 ] || exit "$rc"
[ "$fail" -eq 0 ] || { echo "filtered: failures reported with exit code 0" >&2; exit 4; }
if [ "$mode" != status ] && [ "$pass" -eq 0 ]; then
  echo "filtered: no test ran" >&2
  exit 3
fi
exit 0
