# AEGIS Forge — DevSecOps

**Status:** future module; design brief only, outside Sentinel MVP.

## Mission
Aggregate defensive code, dependency, secret and container checks for owned repositories.

## Inputs
SARIF/JSON from approved CI scanners and synthetic repositories.

## Outputs
Normalized findings, SBOM references, deduplication by fingerprint; suggested fixes for review.

## Initial acceptance test
Import fixture twice without duplicates; correlate known vulnerable dependency and source location.

## Security boundary
Do not retain raw secrets; no scanning third-party repos without authorization; no automatic merging.

## Dependencies
Core findings schema and CI pipeline.

Before implementation: approve a detailed PRD, schema/API contract, threat model delta, resource budget and issue-level acceptance criteria. No placeholder UI presented as a working module.
