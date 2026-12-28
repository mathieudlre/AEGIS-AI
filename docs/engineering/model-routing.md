# Claude Code model selection for AEGIS

This optional project configuration affects development sessions only. It leaves the application model provider, Ollama settings and API budgets unchanged.

## Start

Use Claude Code 2.1.354 or later with access to Opus 5.6 and Haiku. From the repository root, start a planning session with the following command.

```powershell
claude --model claude-opus-5-6 --permission-mode plan
```

For normal editing sessions, omit the permission-mode flag. To persist the main model for this checkout, merge the following top-level key into your own `.claude/settings.local.json`. Preserve existing settings and permissions. This file is ignored in the original starter kit.

```json
{
  "model": "claude-opus-5-6"
}
```

## Verify

1. Confirm the parent model in `/model`. Open `/agents` and check the project definition of Explore.
2. Ask the main conversation to use Explore to find the event schema, sample fixture and acceptance criteria for duplicate events. Have it cite file paths and line numbers. Ask the parent to assess whether the acceptance criteria cover conflicting payloads.
3. While Explore is running, check its model with `/tasks`. The expected family is Haiku. The selected version depends on provider and account availability.

The Explore definition replaces the built-in agent of the same name for this project. The rule steers delegation. It does not intercept every file read. Direct reads and any other non-delegated work use the parent model. Other subagents keep their existing settings. Check for model policies or environment overrides if a different model runs. Subagents consume usage and can add overhead on short requests.

## Undo

Remove the two files below to restore the starter kit's original delegation behavior. If you also added the optional local model setting, restore its previous value.

- `.claude/agents/Explore.md`
- `.claude/rules/aegis-delegation.md`

## Reference

- [Claude Code model configuration](https://code.claude.com/docs/en/model-config)
- [Project subagents and model selection](https://code.claude.com/docs/en/sub-agents)
- [Project instructions and rules](https://code.claude.com/docs/en/memory)
