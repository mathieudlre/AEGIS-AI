# Decisions requiring owner approval

- [ ] D01: Confirm project identity and repository name; check naming/trademark before public release.
- [ ] D02: Confirm Sentinel scope and whether existing SIEM code will be imported; inspect its license, tests and dependencies first.
- [ ] D03: Choose approved authentication provider, local dev identity method and role assignment.
- [ ] D04: Confirm OCI tenancy/region, available shape, cost ceiling/domain and authorized resources.
- [ ] D05: Confirm runtime LLM provider or fake-only; monthly spend cap, privacy and allowed data.
- [ ] D06: Choose PostgreSQL version, Python/Node releases, package manager, migration library; verify ARM64.
- [ ] D07: Confirm retention, backup destination, demo visibility and restore goals.
- [ ] D08: Confirm license for eventual publication; do not assume MIT or open-source rights.
- [ ] D09: Approve ADRs and initial backlog estimates.
- [ ] D10: Confirm permitted lab environments and prohibited external targets.

Until decisions are approved, use synthetic fixtures, no real deployment, no paid calls, no application implementation.
