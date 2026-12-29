#!/usr/bin/env bash
# Build one image, scan it with Trivy and write its CycloneDX SBOM.
# Usage: build_image.sh NAME CONTEXT SBOM_DIR TRIVY_IMAGE [CARGO_BINARY]
# Blocking: any HIGH or CRITICAL vulnerability that has a fix. The scanner reads an
# exported archive, so it never gets access to the Docker socket.
set -euo pipefail
export MSYS_NO_PATHCONV=1
name=$1 context=$2 sbom=$3 trivy=$4 bin=${5:-}
label=(); [ -z "${LABEL:-}" ] || label=(--label "$LABEL")
tag="${IMAGE_PREFIX:-aegis-ci}/$name:scan"
args=(); [ -z "$bin" ] || args=(--build-arg "BIN=$bin")
# Local runs can isolate BuildKit cache mounts from other projects on the machine.
[ -z "${CACHE_NS:-}" ] || args+=(--no-cache --build-arg "BUILDKIT_CACHE_MOUNT_NS=$CACHE_NS")
mkdir -p "$sbom" "${TRIVY_CACHE:?folder for the Trivy database}"
tmp=$(mktemp -d "${SCAN_TMP:-${TMPDIR:-/tmp}}/image.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
host() { (cd "$1" && { pwd -W 2> /dev/null || pwd; }); }

docker build "${label[@]}" "${args[@]}" -t "$tag" "$context"
docker save -o "$(host "$tmp")/image.tar" "$tag"
scan() {
  docker run --rm "${label[@]}" -v "$(host "$tmp"):/in:ro" -v "$(host "$TRIVY_CACHE"):/root/.cache/trivy" \
    -v "$(host "$sbom"):/out" "$trivy" image --input /in/image.tar "$@"
}
scan --quiet --format cyclonedx --output "/out/$name.cdx.json"
packages=$(grep -c '"purl"' "$sbom/$name.cdx.json" || true)
echo "image $name: $packages packages in the SBOM"
[ "$packages" -gt 0 ] || { echo "image $name: nothing was scanned" >&2; exit 1; }
scan --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1
