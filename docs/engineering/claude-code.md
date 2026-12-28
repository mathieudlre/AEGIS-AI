# Claude Code operating guide

Start from the repository root, so that project instructions, agents and skills are found. Start in plan mode. Never bypass permission prompts.

## Agents

| Agent | Scope |
|---|---|
| Explore | Read-only searches, on Haiku. See [model selection](model-routing.md) |
| Architect | Requirements, ADRs and plans; read-only |
| Backend engineer | Rust services, SQL, Vector, NATS, OpenSearch and Compose |
| Frontend engineer | Existing static interface served by `siem-api` |
| AI engineer | Python `siem-ai` service |
| QA engineer | Tests and measurements |
| Security auditor | Independent review; read-only |

Use one lead session. Avoid parallel edits to the same files.

## Workflow
Plan the issue, get owner approval, implement, review the code, audit security and update the documentation. Skills for each step are in `.claude/skills/`. `/deploy-oci` produces a review only.

## Permission rules
`.claude/settings.json` applies to everyone who works in this repository.

- **Denied reads:** environment files, private keys, `secrets/` folders, Terraform state and variables, at any depth. `.env.example` stays readable. A denied read also blocks edits.
- **Confirmation required, in Bash and PowerShell:** commit, push, hard reset, clean, pull request creation and merge, release, repository settings, image push, infrastructure changes, OCI and SSH.

These rules reduce mistakes. They are **not a security boundary**. A script, a recursive search or a differently written command can bypass them. Keep real secrets out of the repository folder, use limited credentials and review each diff.

After changing a rule, test it with dummy files in a disposable folder.

## Secret scanning
Scan with the Gitleaks image pinned by digest, with redacted output, before every push. CI automation comes in AEGIS-003. Run from Git Bash at the repository root:

```bash
IMAGE=ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
export MSYS_NO_PATHCONV=1
docker run --rm --network none -v "$(pwd -W):/repo:ro" $IMAGE dir /repo --redact --no-banner
docker run --rm --network none -v "$(pwd -W):/repo:ro" $IMAGE git /repo --redact --no-banner
```

A clean scan does not prove that no secret exists.

The product uses its own AI providers and budget. A Claude Code subscription is not a runtime API.
