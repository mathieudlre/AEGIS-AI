# Definition of done

An issue is done only when:
- Its prerequisites and proposed decisions are approved; scope and acceptance IDs are explicit.
- Implementation satisfies the stated user journey; no dummy success or fake status.
- Automated tests are added and actually run; failing/skipped/unavailable checks explicitly listed.
- Auth, tenant scope, privacy, failure behavior, budget and impact reviewed.
- No secrets or known unaddressed critical vulnerabilities introduced; exceptions approved and recorded.
- Versioned API/schema/migration compatibility and rollback considered.
- Docs and backlog updated; changed files and limitations recorded.
- Owner approves merge/release; deployment separately authorized.

For design-only work, validate cross-document consistency, references and approval status instead of pretending app tests passed.
