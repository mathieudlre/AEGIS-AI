#!/usr/bin/env bash
# Start AEGIS in a disposable Compose project, test it, remove it. The core first,
# alone, then the mail server, the dashboards and part of the lab.
# Usage: integration.sh WORK_ROOT [ai]   (a folder outside the repository)
# "ai" also tests siem-ai, without the language model. Its image is about 1 GB.
# Needs Docker, about 4.5 GiB of memory and Python (override with PYTHON).
# Credentials are random and live only in WORK_ROOT/<run>, deleted at the end.
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && { pwd -W 2> /dev/null || pwd; })
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"
random() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
compose_run "aegis-it-$(date -u +%y%m%d%H%M%S)-$(random 3)"
repo=$(dirname "$(dirname "$here")")
mkdir -p "$1"
W=$(cd "$1" && { pwd -W 2> /dev/null || pwd -P; })/$RID
mkdir -m 700 "$W"
mkdir -p "$W/logs" "$W/data" "$W/private"
touch "$W/data/reference.json" "$W/data/addresses.txt"
cd "$repo"

# One random value per CHANGE_ME. A variable of the calling shell would win over
# the file, so they are removed first: no real key can reach the test stack.
unset AEGIS_TAG IT_DIR IT_USER IT_USER_PASSWORD IT_PYTHON_IMAGE COMPOSE_PROFILES
while IFS= read -r line || [ -n "$line" ]; do
  line=${line%$'\r'} key=${line%%=*}
  [[ $line =~ ^[A-Z0-9_]+= ]] || continue
  unset "$key"
  case $line in
    OPENSEARCH_ADMIN_PASSWORD=*) echo "$key=It-$(random 16)_7aB" ;;
    OPENSEARCH_HEAP=*) echo "$key=768m" ;;
    *=CHANGE_ME) echo "$key=$(random 24)" ;;
    *) echo "$line" ;;
  esac
done < .env.example > "$W/private/env"
cat >> "$W/private/env" << X
AEGIS_TAG=$RID
IT_DIR=$W
IT_USER=$(id -u):$(id -g)
IT_USER_PASSWORD=$(random 24)
IT_PYTHON_IMAGE=$(sed -nE 's/^FROM (python:[^ ]+@sha256:[0-9a-f]{64}) AS base$/\1/p' ai/Dockerfile)
X
# Former users file, imported once: legacy roles, and a token known only by its digest
echo 'users:' > "$W/users.yml"
for name in responder admin; do
  token=siem_$(random 32)
  echo "$token" > "$W/data/$name.token"
  printf '  - name: it-%s\n    role: %s\n    api_token_sha256: "%s"\n' \
    "$name" "$name" "$(printf %s "$token" | sha256sum | cut -d ' ' -f 1)" >> "$W/users.yml"
done
unset token
# Readable by the API user in its container; the parent folder is private
chmod 644 "$W/users.yml"

compose() {
  docker compose -p "$RID" --env-file "$W/private/env" \
    -f deploy/docker-compose.yml -f tests/integration/compose.test.yml "$@"
}

# redact: replace each secret of this run, on standard input
redact() {
  sed -E -f <(sed -nE 's/^[A-Z_]*(PASSWORD|TOKEN)=(.+)$/s|\2|***|g/p' "$W/private/env"
    sed -E 's/^(.+)$/s|\1|***|g/' "$W"/data/*.token 2> /dev/null || true)
}

owner_resources() {
  siem_snapshot
  docker volume ls -q --filter label=com.docker.compose.project=siem-lab | sort
}

on_exit() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM
  set +e
  if [ "$rc" -ne 0 ]; then
    { local name code
      while IFS=$'\t' read -r name code; do
        [ "$code" = 0 ] || { echo "== step $name: $code"; tail -80 "$W/logs/$name.log"; }
      done < "$W/results.tsv"
      compose ps -a --format 'table {{.Service}}\t{{.State}}\t{{.Health}}\t{{.ExitCode}}'
      compose logs --no-color --tail 40; } 2>&1 | redact > "$W/logs/diagnostics.log"
    echo "diagnostics (secrets removed): $W/logs/diagnostics.log"
    [ -z "${CI:-}" ] || cat "$W/logs/diagnostics.log"
  fi
  # Never on a refused configuration: Compose 5.8.1 skips the volumes of another
  # project, but this must not depend on its version.
  # cleanup checks the project label of each resource.
  if passed isolation; then compose --profile '*' down -v --remove-orphans > "$W/logs/down.log" 2>&1; fi
  cleanup || rc=1
  owner_resources > "$W/owner-after.txt"
  if ! diff "$W/owner-before.txt" "$W/owner-after.txt"; then echo "FAIL: siem-* resources changed" >&2; rc=1; fi
  rm -rf "$W/private" "$W/users.yml" "$W/data"
  echo "run $RID: exit $rc, logs in $W/logs"
  exit "$rc"
}
owner_resources > "$W/owner-before.txt"
trap 'exit 130' INT TERM
trap on_exit EXIT

# Every profile is checked before the first start. The lab services that are never
# started here are checked in the same way.
isolated() {
  local python=${PYTHON:-python3}
  compose config --format json | "$python" -I "$here/check_compose.py" core &&
    compose --profile '*' config --format json | "$python" -I "$here/check_compose.py" integration "$W" &&
    compose --profile lab config --format json | "$python" -I "$here/check_compose.py" lab-network
}
# Accounts live in PostgreSQL (AEGIS-006). The first command also starts the
# database and applies the migrations. Former roles come from the import, which
# must refuse to run twice; the others from the administration command.
add_accounts() {
  local name password
  password=$(sed -n 's/^IT_USER_PASSWORD=//p' "$W/private/env")
  compose run --rm -T --quiet-pull siem-account-import || return 1
  refused 'already exist' compose run --rm -T --no-deps siem-account-import || return 1
  for name in viewer analyst analyst2; do
    compose run --rm -T --no-deps siem-account add "it-$name" "${name%2}" --token --by integration \
      <<< "$password" > "$W/data/$name.token" || return 1
  done
  # Safe to run again on an existing volume
  compose exec -T postgres sh /docker-entrypoint-initdb.d/01-comptes.sh --identity-only
}
record_state() {
  compose ps -a --format json > "$W/data/ps.json"
  docker network ls -q --filter "label=$LABEL" | xargs docker network inspect --format '{{.Name}} {{.Internal}}' > "$W/data/networks.txt"
}
tests() { compose run --rm -T --no-deps runner "$@"; }
# insider_tests MODULE...: tests that need the NATS certificate or the log volumes
insider_tests() { compose run --rm -T --no-deps insider "$@"; }
# init_again SERVICE [OPTIONS...]: run an initialization service a second time
init_again() { local service=$1; shift; compose run --rm -T --no-deps "$@" "$service"; }
certificates() { compose run --rm -T --no-deps --entrypoint sh certs-init -c 'sha256sum /certs/*/*.crt'; }
same_certificates() {
  certificates > "$W/certs-before.txt" && init_again certs-init && certificates > "$W/certs-after.txt" &&
    [ "$(wc -l < "$W/certs-before.txt")" -ge 10 ] && diff "$W/certs-before.txt" "$W/certs-after.txt"
}
# refused REASON COMMAND...: the command must fail, and for this reason
refused() {
  local reason=$1 out; shift
  if out=$("$@" 2>&1); then echo "accepted: $*"; return 1; fi
  echo "$out" | redact
  grep -qi -- "$reason" <<< "$out"
}
restart_engine() {
  compose restart siem-engine && compose up -d --no-deps --wait --wait-timeout 60 siem-engine &&
    touch rules/sigma/correlation/corr_port_scan.yml # a new date is enough to trigger a reload
}
start_mail() { SMTP_URL=smtp://mailpit:1025 compose up -d --quiet-pull --no-deps --wait --wait-timeout 60 mailpit siem-notify; }
start_dashboards() {
  compose up -d --quiet-pull --no-deps --wait --wait-timeout 300 opensearch-dashboards grafana &&
    compose run --rm -T --no-deps dashboards-init
}
record_containers() {
  local service id write
  for service in siem-engine siem-notify siem-soar siem-api; do
    id=$(compose ps -q "$service") || return 1
    write=accepted
    if refused 'permission denied\|read-only' docker exec "$id" sh -c 'touch /usr/local/bin/x' > /dev/null; then write=refused; fi
    echo "$service $(docker inspect --format '{{json .HostConfig.CapDrop}} {{json .HostConfig.SecurityOpt}}' "$id") $(docker exec "$id" id -u) $write"
  done > "$W/data/containers.txt"
}
hardening() { record_containers && insider_tests test_hardening; }
# refuse_lines PATTERN PATH: no line may match; a grep error is a failure too
refuse_lines() { local rc=0; grep -rnE "$1" "$2" || rc=$?; [ "$rc" -eq 1 ]; }
# No setting of the stack turns TLS verification off
verified_tls() {
  compose --profile '*' config --no-interpolate > "$W/rendered.yml" && grep -q OPENSEARCH_CA_FILE "$W/rendered.yml" || return 1
  refuse_lines 'TLS_INSECURE[:=] ?"?(true|.*:-true)|VERIFICATIONMODE[:=] ?"?none' "$W/rendered.yml" &&
    refuse_lines 'verify_certificate:[[:space:]]*false' collectors/vector/conf.d
}

sql() { compose exec -T postgres psql -U "$1" -d "$2" -v ON_ERROR_STOP=1 -At -c "$3"; }
# denied SQL [ROLE]: only an explicit permissions failure counts.
denied() { refused 'permission denied\|ajout seul' sql "${2:-siem_api}" siem "$1"; }
engine_permissions() {
  denied 'SELECT snapshot FROM engine_checkpoint' &&
    denied 'SELECT actor FROM audit_log LIMIT 0' siem_engine &&
    denied 'SELECT alert_id FROM alert_state LIMIT 0' siem_engine &&
    denied 'CREATE TABLE engine_intruder (x int)' siem_engine &&
    denied 'UPDATE engine_receipt SET fingerprint=fingerprint WHERE false' siem_engine &&
    denied 'DELETE FROM engine_receipt WHERE false' siem_engine &&
    denied 'DELETE FROM engine_collision WHERE false' siem_engine &&
    denied 'DELETE FROM engine_checkpoint WHERE false' siem_engine
}
# siem_api reads accounts and cannot change them; siem_identity sees nothing else
identity_permissions() {
  [ "$(sql siem_identity siem 'SELECT count(*) FROM membership')" -ge 5 ] &&
    denied 'UPDATE membership SET roles=roles WHERE false' &&
    denied 'UPDATE app_user SET disabled_at=NULL WHERE false' &&
    denied 'INSERT INTO api_token SELECT * FROM api_token WHERE false' &&
    denied 'SELECT password_hash FROM app_user LIMIT 0' siem_identity &&
    denied 'SELECT token_sha256 FROM api_token LIMIT 0' siem_identity &&
    denied 'SELECT operator FROM account_event LIMIT 0' siem_identity &&
    denied 'DELETE FROM account_event WHERE false' siem_identity &&
    denied 'SELECT actor FROM audit_log LIMIT 0' siem_identity &&
    denied 'SELECT alert_id FROM alert_state LIMIT 0' siem_identity &&
    denied 'UPDATE app_user SET platform_admin=true WHERE false' siem_identity &&
    denied 'DELETE FROM app_user WHERE false' siem_identity &&
    denied 'CREATE TABLE identity_intruder (x int)' siem_identity
}
append_only() {
  [ "$(sql siem_engine siem 'SELECT count(*) FROM engine_receipt')" -ge 23 ] &&
    engine_permissions && identity_permissions &&
    denied "UPDATE audit_log SET actor = 'x'" && denied 'DELETE FROM audit_log' && denied 'DELETE FROM alert_state' &&
    denied 'CREATE TABLE intruder (x int)' && denied "UPDATE evidence SET sha256 = repeat('0', 64)" &&
    denied 'DELETE FROM incident_event' && denied 'DELETE FROM evidence'
}
# Every decision, refusal and incident step made by the tests is in the audit log
audited() {
  local wanted
  sql postgres siem "SELECT actor || ':' || action || ':' || (doc::json->>'outcome') FROM audit_log" | sort | uniq -c | tee "$W/audit.txt"
  for wanted in it-responder:soar.approve.request:success it-responder:soar.approve:failure it-viewer:authz.denied:denied \
    it-viewer:report.generate:success it-analyst:incident.transition:success it-analyst:incident.comment:success \
    it-analyst:incident.task_done:success it-analyst:incident.evidence_add:success \
    ':incident.create:' ':incident.alert_attach:' '^ *[0-9]* siem-soar:'; do
    grep -q -- "$wanted" "$W/audit.txt" || { echo "missing: $wanted"; return 1; }
  done
  [ "$(sql postgres siem 'SELECT count(*) FROM alert_state WHERE os_synced_version < version')" = 0 ] || { echo "alerts not copied to OpenSearch"; return 1; }
}
dumps() { compose exec -T pg-backup sh -c 'cd /backups && ls siem-*.dump | wc -l'; }
# A failed dump is reported and leaves no file
failed_backup() {
  local before; before=$(dumps) || return 1
  [ "$before" -ge 1 ] || { echo "no dump since the start"; return 1; }
  refused 'connection' compose exec -T -e PG_HOST=127.0.0.1 pg-backup /bin/sh /pg-backup.sh once || return 1
  refused 'CHEC de la sauvegarde' compose exec -T -e PG_HOST=127.0.0.1 -e PG_BACKUP_INTERVAL_SECS=60 pg-backup timeout 5 /bin/sh /pg-backup.sh || return 1
  [ "$(dumps)" = "$before" ]
}
restored_backup() {
  local content dump before
  content="SELECT (SELECT count(*) FROM alert_state) || '/' || (SELECT count(*) FROM audit_log) || '/' || (SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1)"
  before=$(sql postgres siem "$content") && dump=$(compose exec -T pg-backup /bin/sh /pg-backup.sh once) || return 1
  [[ $dump =~ ^/backups/siem-[0-9]{8}T[0-9]{6}Z\.dump$ ]] || { echo "unexpected name: $dump"; return 1; }
  compose exec -T postgres createdb -U postgres -O siem_migrate it_restored &&
    compose exec -T postgres pg_restore -U postgres -d it_restored --exit-on-error "$dump" || return 1
  echo "before: $before"
  [ "$(sql postgres it_restored "$content")" = "$before" ] || { echo "restored copy differs"; return 1; }
  [ "$(sql postgres it_restored "SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'audit_log_%'")" = 2 ] &&
    refused 'ajout seul' sql postgres it_restored "UPDATE audit_log SET actor = 'x'"
}
# Last test of the database: only a superuser can do this, and the chain must show it
tampered() {
  sql postgres siem "ALTER TABLE audit_log DISABLE TRIGGER USER; UPDATE audit_log SET doc = replace(doc, '\"actor\":\"', '\"actor\":\"evil-') WHERE seq = 2" && tests test_tampered
}
# Two lab services: the victim, with its agent, and its web server
start_lab() {
  compose up -d --quiet-pull --no-deps --wait --wait-timeout 60 victim-linux victim-web &&
    docker ps -q --filter "label=$LABEL" | xargs docker inspect --format \
      '{{index .Config.Labels "com.docker.compose.service"}}{{range .NetworkSettings.Networks}} {{.IPAddress}}{{end}}' |
    grep -E '^(opensearch|nats|postgres|siem-api|siem-engine|siem-notify|prometheus) ' > "$W/data/addresses.txt"
}
lab() {
  local routes; routes=$(compose exec -T victim-linux ip route) || return 1
  echo "$routes"
  if grep -q '^default' <<< "$routes"; then echo "the victim has a default route"; return 1; fi
  compose exec -T victim-linux logger -p authpriv.info -t sshd 'Failed password for it-lab from 192.0.2.90 port 50000 ssh2' &&
    compose run --rm -T --no-deps probe test_lab
}
# Optional AI profile, without the language model. Not part of the required checks.
start_ai() { compose up -d --no-deps --wait --wait-timeout 240 siem-ai; }
anomaly() {
  compose exec -T siem-ai python -m siem_ai publish-test | tail -1 > "$W/data/anomaly.txt" && tests test_ai
}
# Run last, on the disposable project only. Recreate EVENTS with PostgreSQL intact.
recovery_test() {
  compose run --rm -T --no-deps -e "RECOVERY_RUN=$RID" insider "test_recovery.Recovery.test_$1"
}
recovery() {
  local i frozen before
  [[ "$RID" =~ ^aegis-it-[0-9]{12}-[a-f0-9]{6}$ ]] && passed isolation || return 1
  echo "$RID" > "$W/data/recovery-run"
  recovery_test baseline | tee "$W/baseline.log" || return 1
  sed -nE 's/^.*baseline-alerts ([0-9]+)$/\1/p' "$W/baseline.log" > "$W/data/alert-count"
  [[ "$(cat "$W/data/alert-count")" =~ ^[0-9]+$ ]] || return 1
  before=$(sql postgres siem 'SELECT count(*) FROM engine_receipt') || return 1
  compose stop opensearch && recovery_test during_search_outage || return 1
  for ((i=0; i<60; i++)); do
    frozen=$(sql postgres siem "SELECT convert_from(pending,'UTF8')::jsonb #>> '{0,event,id}' FROM engine_checkpoint") || return 1
    [ -n "$frozen" ] && break
    sleep 1
  done
  [ -n "$frozen" ] || return 1
  echo "$frozen" > "$W/data/frozen-id"
  compose stop siem-engine && recovery_test replace_stream &&
    compose up -d --no-deps --wait --wait-timeout 240 opensearch &&
    compose up -d --no-deps --wait --wait-timeout 90 siem-engine &&
    recovery_test after_reset || return 1
  [ "$(sql postgres siem 'SELECT count(*) FROM engine_receipt')" = "$((before+2))" ] || return 1
  compose stop postgres && recovery_test during_database_outage &&
    compose stop siem-engine &&
    compose up -d --no-deps --wait --wait-timeout 120 postgres &&
    compose up -d --no-deps --wait --wait-timeout 120 siem-engine &&
    recovery_test after_database_restart &&
    [ "$(sql postgres siem 'SELECT count(*) FROM engine_receipt')" = "$((before+3))" ] &&
    recovery_test large_alerts &&
    [ "$(sql postgres siem 'SELECT pending IS NULL FROM engine_checkpoint')" = t ]
}

clean_stop() {
  compose --profile '*' stop -t 30
  docker ps -aq --filter "label=$LABEL" |
    xargs docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}' | sort |
    tee "$W/stop.txt"
  # 143: ended by SIGTERM. 137: killed after the delay.
  awk '$2 != "exited" || ($3 != 0 && $3 != 143) || $4 != "false" { bad++ } END { exit !(NR == expected && !bad) }' expected="$started" "$W/stop.txt"
}

step isolation isolated
passed isolation || { finish; exit 1; }
step build compose --profile test build
step build-lab compose --profile lab build victim-linux
step accounts add_accounts
passed build && passed accounts || { finish; exit 1; }
step start compose up -d --quiet-pull --wait --wait-timeout 300 \
  vector siem-engine siem-notify siem-soar siem-api pg-backup prometheus
passed start || { finish; exit 1; }
record_state
step core tests test_core
# Needs a stack without any event: runs before the other tests that send some
step bruteforce tests test_bruteforce
step init tests test_init
step init-again init_again siem-init
step certs-again same_certificates
step volumes-again init_again storage-init
step init-empty-password refused 'mot de passe vide pour siem-vector' init_again siem-init -e OPENSEARCH_VECTOR_PASSWORD=
step init-wrong-password refused 'authorization violation' init_again siem-init -e NATS_ADMIN_PASSWORD=wrong
step rerun tests test_rerun
# Slow to start: they do so while the next tests run, and are awaited later
step dashboards-launch compose up -d --quiet-pull --no-deps opensearch-dashboards grafana
step sources insider_tests test_sources
step ingestion insider_tests test_ingestion
step engine-state insider_tests test_engine_before
step engine-restart restart_engine
step engine-resume tests test_engine_after
step api tests test_api
step incidents tests test_incidents
step soar tests test_soar
step mail start_mail
step notify insider_tests test_notify
step hardening hardening
step verified-tls verified_tls
step append-only append_only
step audited audited
step snapshot tests test_backup
step failed-backup failed_backup
step restored-backup restored_backup
step dashboards start_dashboards
step observability tests test_observability
step lab-start start_lab
step lab lab
step lab-events tests test_lab_events
started=19 # core, mail server, dashboards and two lab services
if [ "${2:-}" = ai ]; then
  started=20
  step ai-build compose --profile ai build siem-ai
  step ai-start start_ai
  step ai-privileges compose exec -T siem-ai python - < tests/integration/ai_probe.py
  step ai-anomaly anomaly
fi
step recovery recovery
step tampered tampered
docker ps -q --filter "label=$LABEL" | xargs docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' > "$W/logs/memory.log"
step clean-stop clean_stop
finish
