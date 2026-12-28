# AEGIS Cloud — Cloud Security Posture

**Status:** future module; design brief only, outside Sentinel MVP.

## Mission
Read-only inventory and configuration posture for an explicitly authorized OCI tenancy.

## Inputs
Scoped read-only OCI identity or offline inventory fixtures.

## Outputs
Assets, findings and policy references; remediation suggestions, not mutation.

## Initial acceptance test
Fixture with public storage or broad IAM setting triggers expected finding; private fixture does not.

## Security boundary
No broad admin credentials; validate tenancy and compartment scope; no automatic changes.

## Dependencies
Core RBAC and audit, Sentinel findings integration.

Before implementation: approve a detailed PRD, schema/API contract, threat model delta, resource budget and issue-level acceptance criteria. No placeholder UI presented as a working module.
