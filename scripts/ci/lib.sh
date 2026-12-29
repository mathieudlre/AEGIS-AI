# shellcheck shell=bash
# Shared helpers for local AEGIS-003 runs. Source this file from bash.
# Every Docker resource carries a unique run label, checked again before removal.
set -euo pipefail
export MSYS_NO_PATHCONV=1

RID="${RID:-aegis003-$(date -u +%Y%m%d%H%M%S)-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')}"
LABEL_KEY="aegis003.run"
LABEL="$LABEL_KEY=$RID"

# step NAME COMMAND...: run one check and record its real exit code.
# Never stops the run; "finish" turns any recorded failure into a failed run.
step() {
  local name=$1 rc=0; shift
  "$@" > "$W/logs/$name.log" 2>&1 || rc=$?
  printf '%s\t%s\n' "$name" "$rc" >> "$W/results.tsv"
  printf '%-22s exit=%s\n' "$name" "$rc"
}

# skip NAME REASON: a check that could not run is never a pass.
skip() {
  printf '%s\tnot-run\n' "$1" >> "$W/results.tsv"
  printf '%-22s not run: %s\n' "$1" "$2"
}

# passed NAME: true only if this step ran and returned 0.
passed() { grep -qxF "$1"$'\t'0 "$W/results.tsv"; }

# finish: fail when no check ran, or when any check failed or did not run.
finish() {
  [ -s "$W/results.tsv" ] || { echo "finish: no check was recorded" >&2; return 1; }
  awk -F'\t' '$2 != "0" { bad++ } END { printf "checks=%d not-passed=%d\n", NR, bad; exit bad > 0 }' "$W/results.tsv"
}

# remove_owned KIND ID: remove a resource only if it carries this run's label.
remove_owned() {
  local kind=$1 id=$2 path=.Labels owner
  case $kind in container | image) path=.Config.Labels ;; esac
  owner=$(docker "$kind" inspect --format "{{index $path \"$LABEL_KEY\"}}" "$id" 2> /dev/null) || owner=
  if [ "$owner" != "$RID" ]; then
    echo "refused: $kind $id does not belong to $RID" >&2
    return 1
  fi
  case $kind in
    container) docker container rm -f "$id" > /dev/null ;;
    *) docker "$kind" rm "$id" > /dev/null ;;
  esac
}

owned() {
  case $1 in
    container) docker container ls -aq --no-trunc --filter "label=$LABEL" ;;
    image) docker image ls -q --no-trunc --filter "label=$LABEL" | sort -u ;;
    *) docker "$1" ls -q --filter "label=$LABEL" ;;
  esac
}

# cleanup: remove this run's resources, then report what is left (expected: 0).
cleanup() {
  local kind id left=0
  for kind in container network volume image; do
    for id in $(owned "$kind"); do remove_owned "$kind" "$id" || true; done
  done
  for kind in container network volume image; do left=$((left + $(owned "$kind" | wc -l))); done
  echo "cleanup $RID: $left Docker resource(s) left"
  [ "$left" -eq 0 ]
}

# siem_snapshot: identity, state and start time of the owner's siem-* containers.
siem_snapshot() {
  local ids
  ids=$(docker ps -aq --filter 'name=^siem-')
  # shellcheck disable=SC2086
  [ -z "$ids" ] || docker inspect --format '{{.Name}} {{.Id}} {{.State.Status}} {{.State.StartedAt}}' $ids | sort
}

# compose_run PROJECT: from now on, this run owns the resources of one disposable
# Compose project. Any other name is refused, above all "siem-lab" and "aegis".
compose_run() {
  if ! [[ $1 =~ ^aegis-it-[0-9a-f]+-[0-9a-f]+$ ]]; then
    echo "refused: '$1' is not a disposable test project" >&2
    return 1
  fi
  RID=$1 LABEL_KEY=com.docker.compose.project LABEL="com.docker.compose.project=$1"
}
