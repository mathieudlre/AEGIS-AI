# AEGIS Strike — Authorized Assessment Management

**Status:** future module; design brief only, outside Sentinel MVP.

## Mission
Manage authorized assessment scopes and ingest defensive vulnerability findings.

## Inputs
Owner-approved scope, asset inventory, imported scanner results.

## Outputs
Scope inventory, finding severity, remediation and review reports.

## Initial acceptance test
Reject an out-of-scope asset and import a synthetic in-scope finding.

## Security boundary
No automated exploitation; no unrestricted scanner execution; separate approval and isolated lab policy.

## Dependencies
Cloud inventory and Forge/Sentinel findings contracts.

Before implementation: approve a detailed PRD, schema/API contract, threat model delta, resource budget and issue-level acceptance criteria. No placeholder UI presented as a working module.
