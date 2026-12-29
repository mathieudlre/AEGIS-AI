#!/usr/bin/env bash
# Start the core profile in a disposable Compose project, test it, remove it.
# Usage: integration.sh WORK_ROOT   (a folder outside the repository)
# Needs Docker, about 4.5 GiB of memory and Python (override with PYTHON).
# Credentials are random and live only in WORK_ROOT/<run>, deleted at the end.
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && { pwd -W 2> /dev/null || pwd; })
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"
random() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
compose_run "aegis-it-$(date -u +%y%m%d%H%M%S)-$(random 3)"
repo=$(dirname "$(dirname "$here")")
W="$1/$RID"
mkdir -p "$W/logs" "$W/data" "$W/private"
chmod 700 "$W"
cd "$repo"

# One random value per CHANGE_ME. A variable of the calling shell would win over
# the file, so they are removed first: no real key can reach the test stack.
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
# Readable by the API user in its container; the parent folder is private
echo 'users: []' > "$W/users.yml"
chmod 644 "$W/users.yml"

compose() {
  docker compose -p "$RID" --env-file "$W/private/env" \
    -f deploy/docker-compose.yml -f tests/integration/compose.test.yml "$@"
}

# redact: replace each secret of this run, on standard input
redact() {
  sed -E -f <(sed -nE 's/^[A-Z_]*(PASSWORD|TOKEN)=(.+)$/s|\2|***|g/p' "$W/private/env"
    sed -E 's/^(.+)$/s|\1|***|g/' "$W/data/viewer.token" 2> /dev/null || true)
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
    { compose ps -a --format 'table {{.Service}}\t{{.State}}\t{{.Health}}\t{{.ExitCode}}'
      compose logs --no-color --tail 40; } 2>&1 | redact > "$W/logs/diagnostics.log"
    echo "diagnostics (secrets removed): $W/logs/diagnostics.log"
    [ -z "${CI:-}" ] || cat "$W/logs/diagnostics.log"
  fi
  # RID was accepted by compose_run: only this project is removed
  compose --profile '*' down -v --remove-orphans > "$W/logs/down.log" 2>&1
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

isolated() { compose config --format json | "${PYTHON:-python3}" -I "$here/check_compose.py" core; }
add_viewer() { compose run --rm -T --no-deps siemctl user add it-viewer --role viewer > "$W/data/viewer.token"; }
record_state() {
  compose ps -a --format json > "$W/data/ps.json"
  docker network ls -q --filter "label=$LABEL" | xargs docker network inspect --format '{{.Name}} {{.Internal}}' > "$W/data/networks.txt"
}
tests() { compose run --rm -T --no-deps runner "$@"; }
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
clean_stop() {
  compose stop -t 30
  docker ps -aq --filter "label=$LABEL" |
    xargs docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}' | sort |
    tee "$W/stop.txt"
  # 143: ended by SIGTERM. 137: killed after the delay.
  awk '$2 != "exited" || ($3 != 0 && $3 != 143) || $4 != "false" { bad++ } END { exit !(NR == 14 && !bad) }' "$W/stop.txt"
}

step isolation isolated
passed isolation || { finish; exit 1; }
step build compose --profile test build
step account add_viewer
passed build && passed account || { finish; exit 1; }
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
docker ps -q --filter "label=$LABEL" | xargs docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' > "$W/logs/memory.log"
step clean-stop clean_stop
finish
