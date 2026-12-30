# AEGIS research delegation

Route read-only lookups to the project Haiku subagents. Batch related lookups into one focused request. Run independent lookups in parallel. Do not override their model.

- `search`: paths and responsibilities.
- `grep`: symbols, callers and references, with file and line.
- `docs`: API reference already in this repository.
- `Explore`: only for a broad question that fits none of these. Never send it the same question.

No subagent may search or open `collectors/vector/tests/` or `tests/detection/`, or search from the repository root. These folders hold the two protected OTRF fixtures.

Keep architecture, security judgments, complex debugging, implementation decisions and the final answer in the main conversation. Ask for paths, line numbers and concise evidence. Verify critical excerpts directly when needed. For a single small lookup, direct reading is fine. If delegation is unavailable, state that when relevant and continue with the smallest useful search.

## Opus checkpoints

Each checkpoint in `CLAUDE.md` gets one consultation:

1. Use the advisor if it is available.
2. If it is missing or returns an error, say so and run one review agent. `architect` reviews plans and repeated errors. `security-auditor` reviews completed code, SQL, configuration or infrastructure changes. `architect` reviews any other completed task.

Send the checkpoint name, goal, facts, paths to read, and the diff or failing output. Leave out your own verdict, secrets and telemetry.

Allow one follow-up after changes. If the objection or the error remains, stop and ask the owner. A question or a read-only answer needs no checkpoint.

Review agents never delegate, consult the advisor or start another checkpoint.

## Context use

- Do not reread an unchanged file already in context. Repeat a subagent's lookup only to verify a critical excerpt.
- Reserve Opus for checkpoints and complex decisions.
- At a milestone, or near 65% context usage when it is visible, write a handover of under 12 lines in chat: branch and HEAD, changed files, checks, risks, decisions needed and next action. Recommend a new conversation. Never guess the usage or carry over an approval.
