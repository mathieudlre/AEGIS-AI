# Architecture decision records

All records are **ACCEPTED**. The owner approved them on 2026-12-28 (D09). Acceptance covers the design; each backlog issue still needs its own approval. Supersede accepted decisions; do not rewrite them silently.

ADR-001, 002 and 006 replace starter-kit proposals that were never accepted. The original text remains in Git history (commit `0a458f6`).

- [ADR-001: Rust SIEM foundation](001.md)
- [ADR-002: Storage and messaging](002.md)
- [ADR-003: Identity and authorization](003.md)
- [ADR-004: Local-first, provider-agnostic AI](004.md)
- [ADR-005: OCI Always Free and deployment profiles](005.md)
- [ADR-006: Elastic Common Schema](006.md)
- [ADR-007: Simulation-only response and isolated lab](007.md)
- [ADR-008: End-to-end tenant isolation](008.md)
- [ADR-009: SIEM snapshot import and provenance](009.md)
- [ADR-010: Private remote inference](010.md)
- [ADR-011: Static public demonstration](011.md)
- [ADR-012: Stable event and alert identity](012.md)

The SIEM has its own ADRs, numbered 0001 onward. They are archived under their original numbers as historical records, with a [mapping table](../legacy/siem/INDEX.md#decision-mapping). Write `SIEM-ADR-0001` for those and `AEGIS-ADR-001` for these. If they conflict with an accepted AEGIS ADR, the AEGIS ADR prevails.
