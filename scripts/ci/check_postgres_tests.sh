#!/usr/bin/env bash
# Prove that every database test of siem-api really used PostgreSQL. Without a
# database these tests return early and Cargo still reports them as "ok".
# Usage: check_postgres_tests.sh PG_CONTAINER ENGINE_DIR TEST_LIST -- CARGO_COMMAND...
set -euo pipefail
export MSYS_NO_PATHCONV=1
pg=$1 engine=$2 list=$3; shift 4
mapfile -t tests < <(tr -d '\r' < "$list")
sites=$(grep -rhoE 'TestDb::new\(\)\.await' --include='*.rs' "$engine/crates" | wc -l)
if [ "${#tests[@]}" -eq 0 ] || [ "$sites" -ne "${#tests[@]}" ] ||
  [ "$(printf '%s\n' "${tests[@]}" | sort -u | wc -l)" -ne "${#tests[@]}" ]; then
  echo "postgres: ${#tests[@]} tests listed, $sites found in the source" >&2; exit 2
fi

ready=false
for _ in $(seq 60); do
  if docker exec "$pg" pg_isready -q -h 127.0.0.1 -U postgres; then ready=true; break; fi
  sleep 1
done
$ready || { echo "postgres: server not ready" >&2; exit 2; }
docker exec "$pg" psql -q -U postgres -c "ALTER SYSTEM SET log_statement = 'ddl'" -c "SELECT pg_reload_conf()" > /dev/null
sleep 1

out=$(mktemp); trap 'rm -f "$out"' EXIT
# sqlx uses prepared statements, logged as "execute NAME: ..." instead of "statement: ...".
count() { docker logs "$pg" 2>&1 | grep -cE "LOG:  (statement|execute [^:]+): $1 DATABASE siem_test_" || true; }
failed=0
printf 'test\tresult\texit\tcreated\tdropped\tskipped\n'
for t in "${tests[@]}"; do
  c0=$(count CREATE) d0=$(count DROP) rc=0
  "$@" test --offline --locked -p siem-api -- --exact "$t" --show-output > "$out" 2>&1 || rc=$?
  for _ in 1 2 3 4 5; do
    created=$(($(count CREATE) - c0)) dropped=$(($(count DROP) - d0))
    [ "$dropped" -lt 1 ] || break
    sleep 0.2
  done
  skipped=$(grep -c 'SIEM_TEST_DATABASE_URL absente' "$out" || true)
  result=FAIL
  if [ "$rc" -eq 0 ] && grep -qxF "test $t ... ok" "$out" && grep -qE '^test result: ok\. 1 passed; 0 failed; 0 ignored' "$out" &&
    [ "$created" -eq 1 ] && [ "$dropped" -eq 1 ] && [ "$skipped" -eq 0 ]; then result=ok; else failed=$((failed + 1)); fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$t" "$result" "$rc" "$created" "$dropped" "$skipped"
done
echo "postgres: $((${#tests[@]} - failed)) of ${#tests[@]} proven"
[ "$failed" -eq 0 ]
