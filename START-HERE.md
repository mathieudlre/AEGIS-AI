# Getting started

## Current state
The Phase 0 design is approved (2026-12-28). The SIEM snapshot is imported, and CI runs its tests on pull requests ([results](docs/assessment/ci-baseline-report.md)). The [backlog](docs/planning/backlog.md) shows the current issue.

## 1. Read
1. [SIEM assessment](docs/assessment/siem-assessment.md)
2. [Architecture decisions](docs/adr/index.md)
3. [Owner decisions and open questions](docs/planning/owner-decisions.md)

## 2. Before any push
- Remember that the GitHub repository is **public**: a push publishes the content and its history.
- Review `git status` and the staged files.
- Never commit secrets, real logs, Terraform state or backups.

## 3. Work on one issue
Each issue needs owner approval before work starts. From the repository root:

```powershell
claude --permission-mode plan
```

Use the [implementation prompt](prompts/01-implement-issue.md), or `/plan-feature AEGIS-XXX` and then `/implement-feature AEGIS-XXX`. Import, commit, push, deployment and spending each need explicit approval.

## 4. Tools
Git, Claude Code and Docker with Compose are needed now. Later issues need Rust and Python, locally or in containers. Terraform is needed from AEGIS-018.

See the [Claude Code guide](docs/engineering/claude-code.md) and [model selection](docs/engineering/model-routing.md). Development agents in `.claude/agents/` are not part of the product.
