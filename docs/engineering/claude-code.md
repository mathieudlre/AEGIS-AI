# Claude Code operating guide

Launch from root so project instructions and project-scoped agents/skills are discoverable. Verify available commands and permissions in installed release with /agents, /permissions and /help. See official docs in references. Start in Plan mode. Never bypass permission prompts or give global unrestricted Bash.

- Architect: review decisions and scope; read-only.
- Backend engineer: implement assigned backend issue only.
- Frontend engineer: implement approved screen contract only.
- AI engineer: implement bounded runtime workflow, fake provider first.
- Security auditor: independent review, read-only.
- QA engineer: plan and implement assigned tests after approval.

Use one lead session; delegate reviews as needed, avoid parallel edits to common files. Independent changes can use separate branches/worktrees after owner approval. Instructions in Markdown guide behavior, not a security sandbox; use actual tool permissions, scoped credentials, OS isolation and manual review. Settings use conservative default permission mode, no always-allowed tools. Never consider file-deny patterns comprehensive protection; avoid putting secrets in accessible folders.

Work per issue: /plan-feature, owner approval, /implement-feature, /review-code, /security-audit, update docs. /deploy-oci produces a plan/checklist only, never provisions by itself. Use prompt templates if skills not discovered. Review diff and test results, then commit manually.

Runtime model integration uses separate provider credentials and metering; a Claude Code subscription is not an unlimited runtime API.
