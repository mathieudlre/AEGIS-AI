# Definition of done

An issue is done only when:
- Its prerequisites and decisions are approved; scope and acceptance criteria are explicit.
- It satisfies the stated behavior, with no dummy success or fake status.
- New tests exist and were run. Failed, skipped and unavailable checks are listed.
- Existing SIEM tests and detection cases still pass. Any removed test has an approved reason.
- **From M2 onward, every component touched has negative cross-tenant tests** for reads, writes and background processing.
- Authentication, privacy, failure behavior and resource impact were reviewed.
- No secret or unaddressed critical vulnerability is introduced. Exceptions are approved, dated and recorded.
- API, schema and migration compatibility and rollback were considered.
- Third-party attribution is preserved and new licenses were checked.
- Measured results are labeled separately from estimates, with hardware and versions.
- Documentation and backlog are updated in English.
- The owner approves the merge. Deployment is authorized separately.

For design-only work, validate cross-references, consistency and approval status. Do not claim application tests.
