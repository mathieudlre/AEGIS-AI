# AEGIS Hunter — Threat Intelligence

**Status:** future module; design brief only, outside Sentinel MVP.

## Mission
Enrich incidents with vetted IOC context and freshness, without treating reputation as proof.

## Inputs
Public or licensed feeds, approved user references and synthetic IOCs.

## Outputs
Deduplicated IOC records, source/time/confidence metadata, expiry and links to incidents.

## Initial acceptance test
Fixture with two conflicting feed records; retain both source claims and indicate uncertainty.

## Security boundary
No automatic network probing, no publication of private indicators; review licenses and egress.

## Dependencies
Sentinel evidence and AI Core; provider connectors.

Before implementation: approve a detailed PRD, schema/API contract, threat model delta, resource budget and issue-level acceptance criteria. No placeholder UI presented as a working module.
