# Claude Code operating guide

Start from the repository root, so that project instructions, agents and skills are found. Start in plan mode. Never bypass permission prompts.

## Agents

| Agent | Scope |
|---|---|
| Explore | Read-only searches, on Haiku. See [model selection](model-routing.md) |
| search | Repository map: paths and responsibilities; read-only, on Haiku 5.5 |
| grep | Symbols and call sites; read-only, on Haiku 5.5 |
| docs | Local API reference; read-only, on Haiku 5.5 |
| Architect | Requirements, ADRs, plans and checkpoint reviews; read-only, on Opus 5.5 |
| Backend engineer | Rust services, SQL, Vector, NATS, OpenSearch and Compose |
| Frontend engineer | Existing static interface served by `siem-api` |
| AI engineer | Python `siem-ai` service |
| QA engineer | Tests and measurements |
| Security auditor | Independent review and completion checkpoints; read-only, on Opus 5.5 |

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
CI scans every pull request. Also scan before every push, from Git Bash at the repository root:

```bash
IMAGE=ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
bash scripts/ci/scan_secrets.sh . "$IMAGE"
```

The script scans all branches without rename detection, changes made only in merge commits, and the working tree, including untracked files. It fails if nothing was scanned. The image must already be present locally.

A clean scan does not prove that no secret exists.

## Test output
Never run Vector or Sigma tests directly from an agent: a failure can print OTRF event contents. Use `scripts/ci/run_filtered.sh`. `scripts/test_vector.ps1` prints unfiltered output and is reserved for the owner.

The product uses its own AI providers and budget. A Claude Code subscription is not a runtime API.
