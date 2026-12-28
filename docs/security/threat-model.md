# Threat model

Scope: AEGIS Sentinel in the Local and Cloud Lite profiles. The [legacy SIEM threat model](../legacy/siem/docs/THREAT_MODEL.md) remains a historical component-level reference. Other modules need a separate analysis.

## Trust boundaries
1. Internet to static demo and WireGuard port.
2. Analyst through the VPN to `siem-api`.
3. Connector to Vector.
4. Services to NATS, OpenSearch and PostgreSQL.
5. OCI VM to the owner's computer.
6. `siem-ai` to an external provider, disabled by default.
7. VM to backup storage.
8. Isolated lab to everything else: no connection allowed with Cloud Lite.
9. Repository, CI and coding agents to the source code.

## Threats

| ID | Threat | Mitigation | Verification | Issue |
|---|---|---|---|---|
| T01 | Stolen or replayed connector credential | Scoped, revocable credential; TLS; rate limit; stable identity | Revocation and replay tests | 007 |
| T02 | Forged tenant in event or request | Server-derived tenant, overwritten fields | Forged value tests | 007, 009 |
| T03 | Cross-tenant access to objects, counts, cache or jobs | [ADR-008](../adr/008.md) in every layer | Two-tenant matrix | 006–009, 012 |
| T04 | Service acts for the wrong tenant | Tenant in job and message, checked again before use | Mixed-tenant worker tests | 008, 012 |
| T05 | Row-level security bypass | Forced policies, non-owner role | Query without application filter | 006 |
| T06 | One tenant exhausts shared capacity | Quotas, bounded state, fair queueing | Noisy-neighbor load test | 008, 015 |
| T07 | Alert silently lost through ID collision | [ADR-012](../adr/012.md), collision counter | NATS rebuild test | 005 |
| T08 | Falsified event time evades correlation | Keep ingestion time; flag large skew | Late and future event tests | 007 |
| T09 | Session theft, fixation or CSRF | `Secure` cookies, rotation, revocation, required header | Session tests | 010 |
| T10 | Lockout used as denial of service | Trusted proxy handling, separate account and address limits | Shared-address test | 010 |
| T11 | Stored XSS or export injection from log content | Text-only rendering, strict CSP, escaped exports | Hostile event fixtures | 009, 024 |
| T12 | Audit altered or removed | Append-only roles, per-tenant chain, archived segments off the host | Tamper and purge tests | 023 |
| T13 | Prompt injection through logs | No tools, delimited data, output verification | Injection suite | 013 |
| T14 | Invented or misattributed AI evidence | Exact entity match, reference checks, visible sources | Near-match tests | 011 |
| T15 | Data sent to an external provider | Off by default, authorization, allowlist, egress blocked | Network capture in test | 011 |
| T16 | Unexpected AI cost | Zero cap, reservation before call, no paid fallback | Cap and concurrency tests | 011 |
| T17 | VM compromise reaches the home network | One allowed port, no routing, mTLS | Port scan across the test tunnel | 017 |
| T18 | Ollama exposed | Internal Docker network only | Port check from LAN and VPN | 017 |
| T19 | Service forges identity after CA key theft | CA key off the host, reissue procedure | Host inspection, renewal test | 022 |
| T20 | VM reclaimed or lost | Off-instance encrypted backup, scripted rebuild | Restore on an empty host | 016 |
| T21 | Backup stolen, deleted or unreadable | Asymmetric encryption, restricted deletion, restore tests | Restore with the stored key | 016 |
| T22 | SSRF to cloud metadata or internal services | Allowlisted outbound URLs, metadata access blocked for containers | Metadata request test | 011, 019 |
| T23 | Vulnerable or malicious dependency or image | Locked versions with hashes, scans, SBOM, dated exceptions | CI gates | 003, 014 |
| T24 | Secret or attribution leak at publication | History scan and license review | Publication checklist | 002, 021 |
| T25 | Repository text manipulates a coding agent | Permission rules, human review, no secrets in reach | Permission tests | 001 |
| T26 | Simulated response becomes real | Global `dry-run` ceiling, no agent deployed | Mode and inventory tests | 009, 019 |

## Residual risks
- One VM is a single failure domain, with no availability commitment.
- A database or host administrator can bypass application controls. Off-host audit segments make tampering detectable up to the last archive, not impossible.
- AI output can be wrong even with valid references.
- Pseudonymization of free text is incomplete, so allowlisting is the main control.
- Oracle may change its free offer or reclaim the VM.

This is a design analysis, not an independent security review.
