# UI/UX specification

The MVP keeps the existing SIEM interface: static files, strict CSP, text-only rendering. The specification below guides the redesign planned after backend stabilization (AEGIS-024).

Original interface, accessible, responsive, dense enough for analyst workflow without duplicating vendor interfaces. Dark or light theme is a preference, not a requirement. No fabricated threat metrics or decorative module badges.

| Screen | Content/actions | Acceptance |
|---|---|---|
| Overview | counts by status/severity, ingestion health, recent alerts | counts computed from scoped data; empty/loading/error states |
| Event explorer | time/type/asset filters, pagination, masked fields | query controls produce server-filtered results |
| Alert queue | rule, severity, evidence count, timestamps | click opens scoped alert |
| Case detail | title, state, evidence timeline, disposition, notes | authorized state transition and audit visible |
| Investigation panel | evidence-linked findings, uncertainty, queue status, usage | show unavailable/abstained rather than made-up result |
| Response actions | simulated action, reason, playbook, history | clear "simulation — no action executed" |
| Audit and configuration | redacted records, connector/role controls | appropriate role, denial feedback |
| Public demo | static synthetic cases with precomputed investigations | no login, API or model call; labeled synthetic |

Accessibility: keyboard navigation and visible focus, semantic labels, sufficient contrast, no severity-only color encoding, screen-reader status announcements. Show UTC or explicit local conversion consistently. User errors are actionable without revealing system internals. No fake buttons for future modules.
