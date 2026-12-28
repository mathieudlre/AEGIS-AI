---
name: generate-tests
description: Design and implement tests for an approved issue.
disable-model-invocation: true
---

# generate-tests

Read CLAUDE.md and docs/index.md first. Arguments identify an issue, document or review scope.

Map acceptance IDs onto deterministic unit/integration/E2E cases, including negative paths. Use synthetic fixtures only. Implement after approved issue, run local checks where available, report results; never weaken existing tests to pass.
