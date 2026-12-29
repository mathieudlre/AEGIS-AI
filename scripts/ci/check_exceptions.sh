#!/usr/bin/env bash
# Security exceptions must be approved, unexpired, at most 90 days long, and
# matched to deny.toml for Rust or the single dated Python exception.
# Usage: check_exceptions.sh REGISTER DENY_TOML [TODAY as YYYY-MM-DD]
set -euo pipefail
register=$1 deny=$2 today=${3:-$(date -u +%F)}
errors=0
err() { echo "exceptions: $*" >&2; errors=$((errors + 1)); }
days() { date -u -d "$1" +%s 2> /dev/null | awk '{ print $1 / 86400 }'; }
is_date() { [[ $1 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && [ -n "$(days "$1")" ]; }

is_date "$today" || { echo "exceptions: invalid date $today" >&2; exit 2; }
ids=
pillow=0
while IFS=$'\t' read -r id tool component approved expires extra || [ -n "$id" ]; do
  [ -n "$id" ] || continue
  if [ "$id" = CVE-2026-137940 ]; then
    [ "$tool:$component:$approved:$expires" = pip-audit:pillow==13.0.0:2026-12-29:2027-01-05 ] || err "$id: wrong scope or dates"
    [ "$pillow" -eq 0 ] || err "$id: duplicate"
    pillow=1
  else
    [[ $id =~ ^RUSTSEC-[0-9]{4}-[0-9]{4}$ ]] || err "$id: unsupported identifier"
    [ "$tool" = cargo-deny ] || err "$id: unsupported tool '$tool'"
  fi
  [ -n "$component" ] && [ -z "$extra" ] || err "$id: malformed line"
  if is_date "$approved" && is_date "$expires"; then
    length=$(($(days "$expires") - $(days "$approved")))
    [ "$length" -gt 0 ] && [ "$length" -le 90 ] || err "$id: lasts $length days, allowed 1 to 90"
    [ "$(days "$approved")" -le "$(days "$today")" ] || err "$id: approval date is in the future"
    [ "$(days "$today")" -lt "$(days "$expires")" ] || err "$id: expired on $expires"
  else
    err "$id: invalid dates"
  fi
  [ "$tool" != cargo-deny ] || ids+="$id"$'\n'
done < <(tail -n +2 "$register" | tr -d '\r')

ignored=$(sed 's/#.*//' "$deny" | grep -oE '(RUSTSEC-[0-9]{4}-[0-9]{4}|GHSA(-[0-9a-z]{4}){3}|CVE-[0-9]{4}-[0-9]+)' | sort || true)
[ "$(printf '%s' "$ids" | sort)" = "$ignored" ] || err "register and deny.toml list different identifiers"
[ "$errors" -eq 0 ] || exit 1
echo "exceptions: $(printf '%s' "$ids" | grep -c . || true) Rust, $pillow Python valid on $today"
