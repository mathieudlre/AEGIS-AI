#!/usr/bin/env bash
# Self-test of the control scripts on synthetic data only. No imported code, no
# network, no image download. Usage: selftest.sh WORK_ROOT
# Images can be overridden with VECTOR_IMAGE and GITLEAKS_IMAGE, Python with PYTHON.
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && { pwd -W 2> /dev/null || pwd; })
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"
VECTOR_IMAGE=${VECTOR_IMAGE:-timberio/vector:0.64.0-debian@sha256:7082f74b3b403057f75fdde4233a61e91c665b3c94106cd1792b86c2a5042a63}
GITLEAKS_IMAGE=${GITLEAKS_IMAGE:-ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f}
ROOT="$1/$RID"; mkdir -p "$ROOT/results"
CANARY="CANARY-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
RUN=(docker run --rm --pull=never --network none --label "$LABEL" --cap-drop ALL --security-opt no-new-privileges)

# expect GROUP NAME WANTED_CODE COMMAND...: compare the exit code (N = non-zero).
expect() {
  local group=$1 name=$2 want=$3 rc=0 verdict=FAIL; shift 3
  "$@" > "$ROOT/results/$group.out" 2>&1 || rc=$?
  if [ "$want" = N ]; then [ "$rc" -eq 0 ] || verdict=ok; else [ "$rc" -ne "$want" ] || verdict=ok; fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$verdict" "$group" "$name" "$want" "$rc" >> "$ROOT/results/$group.tsv"
}
# because GROUP PATTERN: the previous check must have failed for this reason.
because() {
  local verdict=FAIL
  ! grep -qE -- "$2" "$ROOT/results/$1.out" || verdict=ok
  printf '%s\t%s\t  reason: %s\tmatch\t%s\n' "$verdict" "$1" "$2" "$verdict" >> "$ROOT/results/$1.tsv"
}
absent() { ! grep -qF -- "$2" "$1"; }

t_vector() {
  local d="$ROOT/vector" k
  for k in good bad; do
    mkdir -p "$d/$k/conf.d" "$d/$k/tests"
    cat > "$d/$k/conf.d/main.yaml" <<Y
sources: { in: { type: demo_logs, format: json } }
transforms: { up: { type: remap, inputs: [in], source: '.out = upcase(string!(.message))' } }
sinks: { null_out: { type: blackhole, inputs: [up] } }
Y
  done
  cat > "$d/good/tests/t.yaml" <<Y
tests:
  - name: synthetic pass one
    inputs: [{ insert_at: up, type: log, log_fields: { message: abc } }]
    outputs: [{ extract_from: up, conditions: [{ type: vrl, source: 'assert_eq!(.out, "ABC")' }] }]
  - name: synthetic pass two
    inputs: [{ insert_at: up, type: log, log_fields: { message: def } }]
    outputs: [{ extract_from: up, conditions: [{ type: vrl, source: 'assert_eq!(.out, "DEF")' }] }]
Y
  sed -e "s/message: def/message: \"$CANARY\"/" "$d/good/tests/t.yaml" > "$d/bad/tests/t.yaml"
  local v=("${RUN[@]}" --tmpfs /raw --tmpfs /run/secrets -v "$here:/tools:ro")
  expect vector "passing suite" 0 "${v[@]}" -v "$d/good:/etc/vector:ro" --entrypoint sh "$VECTOR_IMAGE" /tools/vector_step.sh test
  cp "$ROOT/results/vector.out" "$d/good.txt"
  expect vector "passing suite counts exactly 2 tests" 0 grep -q 'passed=2 failed=0' "$d/good.txt"
  expect vector "valid configuration" 0 "${v[@]}" -v "$d/good:/etc/vector:ro" --entrypoint sh "$VECTOR_IMAGE" /tools/vector_step.sh validate
  expect vector "raw output of a failing test leaks the canary" 0 sh -c \
    "\"\$@\" | grep -qF '$CANARY'" _ sh -c '"$@" 2>&1 || true' _ "${v[@]}" -v "$d/bad:/etc/vector:ro" --entrypoint vector "$VECTOR_IMAGE" test '/etc/vector/conf.d/*.yaml' '/etc/vector/tests/*.yaml'
  expect vector "failing suite keeps a failure code" N "${v[@]}" -v "$d/bad:/etc/vector:ro" --entrypoint sh "$VECTOR_IMAGE" /tools/vector_step.sh test
  cp "$ROOT/results/vector.out" "$d/bad.txt"
  expect vector "filtered output hides the canary" 0 absent "$d/bad.txt" "$CANARY"
  expect vector "filtered output keeps name and counts" 0 sh -c "grep -q '^test synthetic pass two ... failed' '$d/bad.txt' && grep -q 'passed=1 failed=1' '$d/bad.txt'"
  mkdir -p "$d/broken/conf.d"; echo 'sinks: { x: { type: nonexistent, inputs: [y] } }' > "$d/broken/conf.d/main.yaml"
  expect vector "invalid configuration is rejected" N "${v[@]}" -v "$d/broken:/etc/vector:ro" --entrypoint sh "$VECTOR_IMAGE" /tools/vector_step.sh validate
  because vector "exit=78"
}

t_cargo() {
  local d="$ROOT/cargo" ok='test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s'
  mkdir -p "$d"
  printf 'echo "running 2 tests"; echo "test a::b ... ok"; echo "test a::c ... ok"; echo "%s"\n' "$ok" > "$d/pass.sh"
  cat > "$d/fail.sh" <<X
echo "running 2 tests"; echo "test a::b ... ok"; echo "test a::c ... FAILED"
echo "thread 'a::c' (7) panicked at crates/x/src/lib.rs:10:5:"; echo '{"command_line":"$CANARY"}'
echo "test $CANARY extra words ... ok"
echo "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s"; exit 101
X
  sed 's/exit 101/exit 0/' "$d/fail.sh" > "$d/masked.sh"
  expect cargo "passing suite" 0 sh "$here/run_filtered.sh" cargo -- sh "$d/pass.sh"
  expect cargo "failing suite keeps code 101" 101 sh "$here/run_filtered.sh" cargo -- sh "$d/fail.sh"
  cp "$ROOT/results/cargo.out" "$d/fail.txt"
  expect cargo "filtered output hides the canary" 0 absent "$d/fail.txt" "$CANARY"
  expect cargo "filtered output keeps name, counts and location" 0 sh -c "grep -q '^test a::c ... FAILED' '$d/fail.txt' && grep -q 'passed=1 failed=1' '$d/fail.txt' && grep -q 'lib.rs:10:5' '$d/fail.txt'"
  expect cargo "failures reported with exit code 0 are refused" 4 sh "$here/run_filtered.sh" cargo -- sh "$d/masked.sh"
  because cargo "failures reported with exit code 0"
  expect cargo "zero test is refused" 3 sh "$here/run_filtered.sh" cargo -- true
  because cargo "no test ran"
}

t_interrupt() {
  local c="$RID-interrupt"
  docker run -d --pull=never --network none --label "$LABEL" --name "$c" --tmpfs /raw -v "$here:/tools:ro" --entrypoint sh "$VECTOR_IMAGE" -c \
    "sh /tools/run_filtered.sh cargo -- sh -c 'echo $CANARY; exec sleep 60' & echo \$! > /tmp/pid; wait; sleep 60" > /dev/null
  sleep 2
  expect interrupt "raw log exists while the command runs" 0 docker exec "$c" sh -c 'grep -rq CANARY /raw'
  docker exec "$c" sh -c 'kill -TERM $(cat /tmp/pid)'; sleep 1
  expect interrupt "raw log is deleted after interruption" 0 docker exec "$c" sh -c '[ -z "$(ls -A /raw)" ]'
  docker logs "$c" > "$ROOT/interrupt.txt" 2>&1
  expect interrupt "docker logs do not contain the canary" 0 absent "$ROOT/interrupt.txt" "$CANARY"
}

t_step() {
  # Each scenario uses its own results file.
  scenario() { W="$ROOT/step-$1"; mkdir -p "$W/logs"; shift; "$@"; }
  both_ok() { step fmt true; step clippy true; finish; }
  rust_masked() { step fmt sh -c 'exit 1'; step clippy true; finish; }
  vector_masked() {
    local v=("${RUN[@]}" --tmpfs /raw --tmpfs /run/secrets -v "$here:/tools:ro")
    step vector-test "${v[@]}" -v "$ROOT/step-cfg:/etc/vector:ro" --entrypoint sh "$VECTOR_IMAGE" -c 'exec sh /tools/run_filtered.sh vector -- sh -c "echo test x ... failed; exit 78"'
    step vector-validate "${v[@]}" --entrypoint sh "$VECTOR_IMAGE" -c 'exec sh /tools/run_filtered.sh status -- true'
    grep -qxF "vector-test"$'\t'78 "$W/results.tsv" || return 99
    finish
  }
  old_form() { "${RUN[@]}" --entrypoint sh "$VECTOR_IMAGE" -c 'sh -c "exit 1"; echo "fmt=$?"; true; echo "clippy=$?"'; }
  not_run() { step a true; skip b "missing prerequisite"; finish; }
  nothing() { finish; }
  mkdir -p "$ROOT/step-cfg"
  expect step "two successes pass" 0 scenario 1 both_ok
  expect step "old form with a final echo hides the failure" 0 old_form
  expect step "Rust form: failure then success fails" 1 scenario 2 rust_masked
  because step "checks=2 not-passed=1"
  expect step "Vector form: failure then success fails" 1 scenario 3 vector_masked
  because step "checks=2 not-passed=1"
  expect step "a check that did not run fails" 1 scenario 4 not_run
  because step "checks=2 not-passed=1"
  expect step "a run without checks fails" 1 scenario 5 nothing
}

t_exceptions() {
  local d="$ROOT/exc" reg="$here/../../.github/security-exceptions.tsv"
  local deny="$here/../../engine/deny.toml" h=$'id\ttool\tcomponent\tapproved\texpires\n'
  mkdir -p "$d"; printf '# RUSTSEC-2026-9999\nignore = [ { id = "RUSTSEC-2026-0001" } ]\n' > "$d/deny.toml"
  row() { printf '%s%s\tcargo-deny\tdemo\t%s\t%s\n' "$h" "${3:-RUSTSEC-2026-0001}" "$1" "$2" > "$d/r.tsv"; }
  local c="$here/check_exceptions.sh"
  expect exceptions "repository register is valid today" 0 bash "$c" "$reg" "$deny"
  expect exceptions "last day of Pillow exception" 0 bash "$c" "$reg" "$deny" 2027-01-04
  expect exceptions "Pillow exception expires" 1 bash "$c" "$reg" "$deny" 2027-01-05
  because exceptions "137940: expired on 2027-01-05"
  grep -v '^CVE-2026-137940' "$reg" > "$d/rust.tsv"
  local pillow
  pillow=$(grep '^CVE-2026-137940' "$reg")
  sed 's/pillow==13.0.0/pillow==12.0.0/' "$reg" > "$d/wrong-version.tsv"
  expect exceptions "different Pillow version refused" 1 bash "$c" "$d/wrong-version.tsv" "$deny" 2027-01-04
  because exceptions "137940: wrong scope or dates"
  { cat "$d/rust.tsv"; printf '%s' "${pillow/2027-01-05/2027-01-06}"; } > "$d/extended.tsv"
  expect exceptions "extended expiry without final newline refused" 1 bash "$c" "$d/extended.tsv" "$deny" 2027-01-04
  because exceptions "137940: wrong scope or dates"
  { cat "$reg"; printf '%s\n' "$pillow"; } > "$d/duplicate.tsv"
  expect exceptions "duplicate Pillow exception refused" 1 bash "$c" "$d/duplicate.tsv" "$deny" 2027-01-04
  because exceptions "137940: duplicate"
  expect exceptions "Rust register valid on 2027-02-28" 0 bash "$c" "$d/rust.tsv" "$deny" 2027-02-28
  expect exceptions "repository register fails on 2027-03-01" 1 bash "$c" "$reg" "$deny" 2027-03-01
  because exceptions "0543: expired on 2027-03-01"; because exceptions "0620: expired on 2027-03-01"
  row 2026-01-01 2026-04-01; expect exceptions "90 days accepted" 0 bash "$c" "$d/r.tsv" "$d/deny.toml" 2026-02-01
  row 2026-01-01 2026-04-02; expect exceptions "91 days refused" 1 bash "$c" "$d/r.tsv" "$d/deny.toml" 2026-02-01
  because exceptions "lasts 91 days"
  row 2026-01-01 2026-02-30; expect exceptions "invalid date refused" 1 bash "$c" "$d/r.tsv" "$d/deny.toml" 2026-01-02
  because exceptions "invalid dates"
  row 2026-01-01 2026-03-01 RUSTSEC-2026-0002; expect exceptions "different identifiers refused" 1 bash "$c" "$d/r.tsv" "$d/deny.toml" 2026-02-01
  because exceptions "list different identifiers"
  printf '%s' "$h" > "$d/r.tsv"; expect exceptions "undeclared exception refused" 1 bash "$c" "$d/r.tsv" "$d/deny.toml" 2026-02-01
  because exceptions "list different identifiers"
}

t_gitleaks() {
  local d="$ROOT/leaks" secret g k; mkdir -p "$d/tmp"; export SCAN_TMP="$d/tmp" LABEL
  # Generated at run time and never valid; built in two parts so that scanners ignore this file.
  secret="ghp""_$(od -An -N64 -tx1 /dev/urandom | tr -d ' \n' | cut -c1-36)"
  for k in clean evil; do
    g=(git -C "$d/$k" -c user.name=synthetic -c user.email=synthetic@example.invalid -c commit.gpgsign=false -c core.autocrlf=false)
    git init -q -b main "$d/$k"
    echo one > "$d/$k/a.txt"; "${g[@]}" add .; "${g[@]}" commit -qm base
    "${g[@]}" switch -qc side; echo two > "$d/$k/b.txt"; "${g[@]}" add .; "${g[@]}" commit -qm side
    "${g[@]}" switch -q main; echo three > "$d/$k/c.txt"; "${g[@]}" add .; "${g[@]}" commit -qm main
    "${g[@]}" merge -q --no-ff --no-commit side
    [ "$k" = clean ] || { echo "token = \"$secret\"" > "$d/$k/c.txt"; "${g[@]}" add .; }
    "${g[@]}" commit -qm merge
    echo three > "$d/$k/c.txt"; echo end >> "$d/$k/a.txt"; "${g[@]}" add .; "${g[@]}" commit -qm after
  done
  git init -q "$d/empty"
  expect gitleaks "clean repository passes" 0 bash "$here/scan_secrets.sh" "$d/clean" "$GITLEAKS_IMAGE"
  cp "$ROOT/results/gitleaks.out" "$d/clean.txt"
  expect gitleaks "previous options miss the merge-only secret" 0 "${RUN[@]}" -v "$d/evil:/repo:ro" "$GITLEAKS_IMAGE" git /repo --log-opts="--all --full-history --no-renames" --redact --no-banner
  expect gitleaks "tree scan misses the removed secret" 0 "${RUN[@]}" -v "$d/evil:/repo:ro" "$GITLEAKS_IMAGE" dir /repo --redact --no-banner
  expect gitleaks "new scan refuses the merge-only secret" 1 bash "$here/scan_secrets.sh" "$d/evil" "$GITLEAKS_IMAGE"
  cp "$ROOT/results/gitleaks.out" "$d/evil.txt"
  expect gitleaks "the finding is reported as a leak" 0 grep -q 'leaks found: 1' "$d/evil.txt"
  expect gitleaks "the secret is redacted" 0 absent "$d/evil.txt" "$secret"
  expect gitleaks "empty repository is refused" N bash "$here/scan_secrets.sh" "$d/empty" "$GITLEAKS_IMAGE"
  because gitleaks "no commit was scanned|nothing was scanned"
  expect gitleaks "mirror clones are deleted" 0 sh -c "[ -z \"\$(ls -A '$d/tmp')\" ]"
  expect gitleaks "default temporary folder works" 0 env -u SCAN_TMP bash "$here/scan_secrets.sh" "$d/clean" "$GITLEAKS_IMAGE"
}

t_postgres() {
  local d="$ROOT/pg" i; mkdir -p "$d/bin" "$d/engine/crates"; : > "$d/server.log"
  for i in $(seq 14); do echo "t::case_$i"; echo "let Some(db) = TestDb::new().await" >> "$d/engine/crates/x.rs"; done > "$d/list.txt"
  # Fake docker: only "logs" and "exec". Fake cargo: simulates one test.
  printf '#!/bin/sh\n[ "$1" = logs ] && cat "%s/server.log"\nexit 0\n' "$d" > "$d/bin/docker"
  cat > "$d/bin/cargo" <<X
#!/bin/sh
for a; do case \$a in t::case_*) t=\$a ;; esac; done
echo "test \$t ... ok"; echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 48 filtered out; finished in 0.1s"
[ "\$t" = "\$ERRCTX" ] && { echo "STATEMENT:  CREATE DATABASE siem_test_x" >> "$d/server.log"; exit 0; }
[ "\$t" = "\$SKIP" ] && { echo "SIEM_TEST_DATABASE_URL absente"; exit 0; }
echo "LOG:  execute sqlx_s_1: CREATE DATABASE siem_test_\$\$" >> "$d/server.log"
[ "\$t" = "\$NODROP" ] || echo "LOG:  execute sqlx_s_2: DROP DATABASE siem_test_\$\$" >> "$d/server.log"
X
  chmod +x "$d/bin/docker" "$d/bin/cargo"
  local c=(env "PATH=$(cd "$d/bin" && pwd):$PATH" bash "$here/check_postgres_tests.sh" fake "$d/engine" "$d/list.txt" -- cargo)
  SKIP='' NODROP='' expect postgres "14 proven tests pass (simulated)" 0 "${c[@]}"
  SKIP=t::case_3 NODROP='' expect postgres "a silently skipped test is refused" 1 "${c[@]}"
  because postgres "^t::case_3.FAIL.0.0.0.1$"; because postgres "13 of 14 proven"
  SKIP='' NODROP=t::case_5 expect postgres "a database that is not dropped is refused" 1 "${c[@]}"
  because postgres "^t::case_5.FAIL.0.1.0.0$"; because postgres "13 of 14 proven"
  ERRCTX=t::case_7 SKIP='' NODROP='' expect postgres "an error context line is not a creation" 1 "${c[@]}"
  because postgres "^t::case_7.FAIL.0.0.0.0$"
  sed -i '$d' "$d/list.txt"
  SKIP='' NODROP='' expect postgres "an incomplete list is refused" 2 "${c[@]}"
  because postgres "13 tests listed, 14 found"
}

t_ownership() {
  local mine="$RID-mine" other="$RID-foreign" kind
  for kind in volume network; do
    docker "$kind" create --label "$LABEL" "$mine" > /dev/null
    docker "$kind" create --label "$LABEL_KEY=another-run" "$other" > /dev/null
    expect ownership "$kind of another run is refused" 1 remove_owned "$kind" "$other"
    because ownership "refused: .* does not belong"
    expect ownership "refused $kind still exists" 0 docker "$kind" inspect "$other"
    expect ownership "own $kind is removed" 0 remove_owned "$kind" "$mine"
    expect ownership "removed $kind is gone" N docker "$kind" inspect "$mine"
    # The test created this resource itself, under its own unique name.
    docker "$kind" rm "$other" > /dev/null
  done
  docker create --pull=never --network none --label "$LABEL_KEY=another-run" --name "$other" --entrypoint true "$VECTOR_IMAGE" > /dev/null
  expect ownership "container of another run is refused" 1 remove_owned container "$other"
    because ownership "refused: .* does not belong"
  expect ownership "refused container still exists" 0 docker container inspect "$other"
  docker container rm "$other" > /dev/null
}

t_compose() {
  local d="$ROOT/compose" c=("${PYTHON:-python3}" -I "$here/check_compose.py") n=0 name change; mkdir -p "$d"
  cat > "$d/good.json" <<J
{"name": "aegis",
 "services": {
  "a": {"image": "aegis/a:dev", "build": {}, "ports": [{"host_ip": "127.0.0.1", "published": "19200", "target": 9200}]},
  "b": {"image": "nats:2", "network_mode": "service:a", "ports": [{"host_ip": "127.0.0.1", "published": "14222", "target": 4222}]}},
 "networks": {"lab": {"name": "aegis_lab"}}, "volumes": {"data": {"name": "aegis_data"}}}
J
  check() { "${c[@]}" < "$1"; }
  # change PYTHON_STATEMENT: write a copy of the good configuration with one defect
  change() { "${PYTHON:-python3}" -I -c "import json, sys; c = json.load(sys.stdin); s = c['services']; $1; print(json.dumps(c))" < "$d/good.json" > "$d/bad.json"; }
  expect compose "isolated configuration passes" 0 check "$d/good.json"
  because compose "^services=2 violations=0"
  # One defect per line: name | expected reason | defect
  while IFS='|' read -r name reason change; do
    change "$change"; n=$((n + 1))
    expect compose "$name is refused" 1 check "$d/bad.json"
    because compose "$reason"
  done <<'D'
shared project name|project name: 'siem-lab'|c['name'] = 'siem-lab'
fixed container name|fixed container name|s['a']['container_name'] = 'siem-opensearch'
fixed network name|networks lab: name 'siem-lab'|c['networks']['lab']['name'] = 'siem-lab'
volume of the other stack|volumes data: name 'siem-lab_data'|c['volumes']['data']['name'] = 'siem-lab_data'
external volume|volumes data: name|c['volumes']['data']['external'] = True
image tag of the other stack|image 'siem-lab/a:dev'|s['a']['image'] = 'siem-lab/a:dev'
built image without the prefix|image 'other/a:dev'|s['a']['image'] = 'other/a:dev'
network of a foreign container|joins a container outside|s['b']['network_mode'] = 'container:siem-nats'
port of the other stack|port 9200 belongs to the other stack|s['a']['ports'][0]['published'] = '9200'
port on all interfaces|not limited to 127.0.0.1|del s['a']['ports'][0]['host_ip']
port used twice|port 19200 is already used by a|s['b']['ports'][0]['published'] = '19200'
host network|network_mode is the one of the host|s['b']['network_mode'] = 'host'
host processes|pid is the one of the host|s['a']['pid'] = 'host'
volumes of a foreign container|volumes of a container outside|s['a']['volumes_from'] = ['container:siem-opensearch']
privileged service|a: too many rights on the host|s['a']['privileged'] = True
all capabilities|a: too many rights on the host|s['a']['cap_add'] = ['ALL']
host device|a: too many rights on the host|s['a']['devices'] = [{'source': '/dev/sda'}]
Docker socket|a: can control Docker|s['a']['volumes'] = [{'source': '/var/run/docker.sock'}]
folder of the Docker socket|a: can control Docker|s['a']['volumes'] = [{'source': '/run/'}]
root of the host|a: can control Docker|s['a']['volumes'] = [{'source': '/'}]
random host port|not a single fixed port|del s['a']['ports'][0]['published']
D
  expect compose "all 21 defects were tried" 0 [ "$n" -eq 21 ]
  echo '{"name": "aegis", "services": {}}' > "$d/bad.json"; expect compose "no service is not a pass" 2 check "$d/bad.json"
  # Expected core, written here on purpose instead of being read from the script
  local core="certs-init nats opensearch pg-backup postgres prometheus siem-api siem-api-migrate siem-engine siem-init siem-notify siem-soar storage-init vector"
  profile() { # profile PROFILE SERVICE...: check a configuration that has these services
    local p=$1; shift
    "${PYTHON:-python3}" -I -c 'import json, sys; print(json.dumps({"name": "aegis", "services": {s: {} for s in sys.argv[1:]}}))' "$@" | "${c[@]}" "$p"
  }
  expect compose "core alone passes" 0 profile core $core
  expect compose "core plus ai passes" 0 profile ai $core siem-ai ollama
  for name in attacker suricata victim-linux mailpit grafana ollama unknown; do
    expect compose "$name in the default start is refused" 1 profile core $core $name
    because compose "$name: must not start with profile core"
  done
  expect compose "attacker in the ai profile is refused" 1 profile ai $core siem-ai ollama attacker
  because compose "attacker: must not start with profile ai"
  expect compose "core without its engine is refused" 1 profile core ${core/siem-engine/}
  because compose "siem-engine: missing from profile core"
  cat > "$d/lab.json" <<'J'
{"name": "aegis", "networks": {"lab": {"name": "aegis_lab", "internal": true}, "siem": {"name": "aegis_siem"}},
 "services": {"vector": {"networks": {"lab": null, "siem": null}}, "nats": {"networks": {"siem": null}},
  "victim-linux": {"networks": {"lab": null}}, "suricata": {"network_mode": "service:victim-linux"},
  "victim-web": {"network_mode": "service:victim-linux"}, "lab-firewall": {"network_mode": "service:victim-linux", "cap_add": ["NET_ADMIN"]}, "attacker": {"networks": {"lab": null}}}}
J
  lab() { "${PYTHON:-python3}" -I -c "import json, sys; c = json.load(sys.stdin); s = c['services']; $1; print(json.dumps(c))" < "$d/lab.json" | "${c[@]}" lab-network; }
  expect compose "isolated lab passes" 0 lab pass
  n=0
  while IFS='|' read -r name reason change; do
    n=$((n + 1)); expect compose "$name is refused" 1 lab "$change"
    because compose "$reason"
  done <<'D'
lab network with a gateway|networks lab: not internal|c['networks']['lab']['internal'] = False
attacker on the core network|attacker: must only use the lab network|s['attacker']['networks']['siem'] = None
sensor on the host network|suricata: must only use the lab network|s['suricata']['network_mode'] = 'host'
NATS on the lab network|nats: must not join the lab network|s['nats']['networks']['lab'] = None
lab port on the host|victim-linux: publishes a port|s['victim-linux']['ports'] = [{'host_ip': '127.0.0.1', 'published': '12222'}]
lab without its attacker|attacker: missing, so not checked|del s['attacker']
D
  expect compose "all 6 lab defects were tried" 0 [ "$n" -eq 6 ]
  expect compose "unknown profile is not a pass" 2 profile labo $core
  : > "$d/bad.json"; expect compose "empty input is not a pass" 2 check "$d/bad.json"
}

# Rules of the integration suite, without starting any service
t_suite() {
  local d="$ROOT/suite" name t="$here/../../tests/integration"; mkdir -p "$d"
  # In a subshell: a project accepted here must not change the label of this run
  project() { (compose_run "$1" && echo "label $LABEL"); }
  expect suite "disposable project is accepted" 0 project aegis-it-261228-0a1b2c
  because suite "^label com.docker.compose.project=aegis-it-261228-0a1b2c$"
  for name in siem-lab aegis aegis-it- aegis-it-1 "" "aegis-it-1-2 siem-lab"; do
    expect suite "project '$name' is refused" 1 project "$name"
    because suite "is not a disposable test project"
  done
  printf 'import unittest\nclass T(unittest.TestCase):\n' > "$d/head"
  : > "$d/t_none.py"
  { cat "$d/head"; echo '    def test_a(self): pass'; } > "$d/t_pass.py"
  { cat "$d/head"; echo '    def test_a(self): self.assertEqual(5, 4)'; } > "$d/t_fail.py"
  { cat "$d/head"; echo '    def test_a(self): self.skipTest("later")'; } > "$d/t_skip.py"
  { echo 'from siem import wait_until'; cat "$d/head"; echo '    def test_a(self): wait_until("five events", lambda: 4 == 5, timeout=1)'; } > "$d/t_lost.py"
  suite() { PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$d" "${PYTHON:-python3}" "$t/run.py" "$@"; }
  expect suite "passing test passes" 0 suite t_pass
  because suite "ran=1 not-passed=0"
  expect suite "zero test is a failure" 1 suite t_none
  because suite "ran=0"
  expect suite "failing test is a failure" 1 suite t_pass t_fail
  because suite "ran=2 not-passed=1"
  expect suite "skipped test is a failure" 1 suite t_pass t_skip
  because suite "ran=2 not-passed=1"
  expect suite "lost event is a failure" 1 suite t_lost
  because suite "timeout after 1s: five events"
  expect suite "missing module is a failure" 1 suite t_pass t_absent
}

siem_snapshot > "$ROOT/siem-before.txt"
groups="vector cargo interrupt step exceptions gitleaks postgres ownership compose suite"
for g in $groups; do (set +e; "t_$g") > "$ROOT/results/$g.trace" 2>&1 & done
wait
siem_snapshot > "$ROOT/siem-after.txt"

status=0
for g in $groups; do
  [ -s "$ROOT/results/$g.tsv" ] || { echo "FAIL $g: no result"; status=1; }
  [ ! -s "$ROOT/results/$g.trace" ] || { echo "note $g:"; head -5 "$ROOT/results/$g.trace"; }
done
cat "$ROOT"/results/*.tsv | awk -F'\t' '{ printf "%-4s %-10s %-52s want=%s got=%s\n", $1, $2, $3, $4, $5 }'
cat "$ROOT"/results/*.tsv | awk -F'\t' '$1 != "ok" { f++ } END { printf "selftest: %d checks, %d failed\n", NR, f; exit f > 0 }' || status=1
if cmp -s "$ROOT/siem-before.txt" "$ROOT/siem-after.txt"; then
  echo "siem-* containers: $(wc -l < "$ROOT/siem-before.txt") unchanged"
else
  echo "FAIL siem-* containers changed"; diff "$ROOT/siem-before.txt" "$ROOT/siem-after.txt" || true; status=1
fi
cleanup || status=1
echo "work folder: $ROOT"
exit "$status"
