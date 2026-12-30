# Claude Code model selection for AEGIS

This optional project configuration affects development sessions only. It leaves the application model provider, Ollama settings and API budgets unchanged.

## Start

Use Claude Code 2.1.354 or later with access to Sonnet 5.5, Opus 5.5 and Haiku 5.5. Use full model IDs: the `sonnet` and `opus` aliases point to 5.6. From the repository root, start a planning session with the following command.

```powershell
claude --model claude-sonnet-5-5 --advisor claude-opus-5-5 --permission-mode plan
```

The advisor is deprecated and turns off on 2027-01-05 UTC for subscriptions and Console accounts. From then on, drop `--advisor`: the same checkpoints use the read-only `architect` and `security-auditor` agents on Opus 5.5. The [delegation rule](../../.claude/rules/aegis-delegation.md) defines which one runs.

For normal editing sessions, omit the permission-mode flag. To persist the main model for this checkout, merge the following top-level key into your own `.claude/settings.local.json`. Preserve existing settings and permissions. This file is ignored in the original starter kit.

```json
{
  "model": "claude-sonnet-5-5"
}
```

## Verify

1. Confirm the parent model in `/model` and the advisor in `/advisor`. Open `/agents` and check `search`, `grep`, `docs`, `architect`, `security-auditor` and Explore.
2. Ask the main conversation to use `search` to locate the event schema and the acceptance criteria for duplicate events. Have it cite file paths.
3. While it is running, check its model with `/tasks`. The expected model is Haiku 5.5.

The Explore definition replaces the built-in agent of the same name for this project. The rules steer delegation and checkpoints. They do not guarantee a consultation or intercept every file read. Direct reads and any other non-delegated work use the parent model. Agents without a `model` field, such as `backend-engineer`, inherit the parent model. Check for model policies or environment overrides if a different model runs. Subagents consume usage and can add overhead on short requests.

## Undo

Delete `search.md`, `grep.md` and `docs.md` in `.claude/agents/`. Restore the previous versions of `architect.md`, `security-auditor.md`, `CLAUDE.md`, the delegation rule and this file from Git. Keep the two fixture rules in `.claude/settings.json`. If you also added the optional local model setting, restore its previous value.

## Reference

- [Claude Code model configuration](https://code.claude.com/docs/en/model-config)
- [Project subagents and model selection](https://code.claude.com/docs/en/sub-agents)
- [Project instructions and rules](https://code.claude.com/docs/en/memory)
