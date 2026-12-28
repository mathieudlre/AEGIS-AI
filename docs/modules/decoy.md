# AEGIS Decoy — Honeypot telemetry

**Status:** future module; design brief only, outside Sentinel MVP.

## Mission
Analyze sanitized decoy telemetry in an isolated defensive environment.

## Inputs
Synthetic or approved isolated honeypot log imports.

## Outputs
Classified events, evidence and aggregate trends for Sentinel.

## Initial acceptance test
Ingest safe fixture and correlate expected pattern without network interaction.

## Security boundary
No public decoy in MVP; no pivot routes, credentials or sensitive storage; review abuse and containment controls before deployment.

## Dependencies
Sentinel ingestion and lab isolation.

Before implementation: approve a detailed PRD, schema/API contract, threat model delta, resource budget and issue-level acceptance criteria. No placeholder UI presented as a working module.
