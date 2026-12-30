# Claude Code model selection for AEGIS

This optional project configuration affects development sessions only. It leaves the application model provider, Ollama settings and API budgets unchanged.

## Start

Use Claude Code 2.1.354 or later with access to Sonnet 5.5, Opus 5.5 and Haiku 5.5. Use full model IDs: the `sonnet` and `opus` aliases point to 5.6. From the repository root, start a planning session with the following command.

```powershell
claude --model claude-sonnet-5-5 --permission-mode plan
```

The workflow does not depend on the advisor. Sonnet 5.5 implements and orchestrates, `search`, `grep`, `docs` and Explore run on Haiku, and the read-only `architect` and `security-auditor` agents on Opus 5.5 handle checkpoints when the advisor is not available or is not used for the session. The [delegation rule](../../.claude/rules/aegis-delegation.md) defines which one runs. Each checkpoint uses one initial consultation. A single follow-up is allowed after corrections, as defined by the delegation rule. Never consult both the advisor and a fallback agent for the same review. If the objection or the error remains after the follow-up, stop and ask the owner.

For normal editing sessions, omit the permission-mode flag. To persist the main model for this checkout, merge the following top-level key into your own `.claude/settings.local.json`. Preserve existing settings and permissions. This file is ignored in the original starter kit.

```json
{
  "model": "claude-sonnet-5-5"
}
```

## Optional: advisor during the transition

The advisor is deprecated. Claude subscriptions and Anthropic Console accounts lose it on 2027-01-05 UTC, or on 2027-01-20 UTC for Enterprise organizations billed through AWS Marketplace. Claude Platform on AWS and Claude Models on Google Cloud (Anthropic managed) lose it on 2027-01-20 UTC with Claude Code 2.1.353 or later. The variable below also requires 2.1.353 or later. It is not available on Amazon Bedrock, Google Cloud's Agent Platform or Microsoft Foundry. Setting `CLAUDE_CODE_ENABLE_DEPRECATED_ADVISOR=1` allows eligible users to continue using the deprecated advisor after the applicable date, subject to the documented requirements. If the advisor is available and active, the delegation rule applies accordingly. This project does not rely on that setting. The official page does not describe what happens after the date. While it is available, a checkpoint uses the advisor or one of the two agents above, never both.

```powershell
claude --model claude-sonnet-5-5 --advisor claude-opus-5-5 --permission-mode plan
```

## Verify

1. Confirm the parent model in `/model`. If you started with `--advisor`, also confirm it in `/advisor`: an advisor must rank at or above the parent model, so a Sonnet advisor stays inactive with an Opus parent. Since Claude Code 2.1.197, `/agents` only prints a reminder: read the `model:` line of `search.md`, `grep.md`, `docs.md`, `architect.md`, `security-auditor.md` and `Explore.md` in `.claude/agents/` instead. `/model` saves the choice in the `model` field of the user settings, as the default for new sessions.
2. Ask the main conversation to use `search` to locate the event schema and the acceptance criteria for duplicate events. Have it cite file paths.
3. While it is running, check its model with `/tasks` (Claude Code 2.1.242 or later). A finished subagent stays listed for about 30 seconds. The expected model is Haiku 5.5.

The Explore definition replaces the built-in agent of the same name for this project. The rules steer delegation and checkpoints. They do not guarantee a consultation or intercept every file read. Direct reads and any other non-delegated work use the parent model. Agents without a `model` field, such as `backend-engineer`, inherit the parent model. Check for model policies or environment overrides if a different model runs. Subagents consume usage and can add overhead on short requests.

## Undo

Delete `search.md`, `grep.md` and `docs.md` in `.claude/agents/`. Restore the previous versions of `architect.md`, `security-auditor.md`, `CLAUDE.md`, the delegation rule and this file from Git. Keep the two fixture rules in `.claude/settings.json`. If you also added the optional local model setting, restore its previous value.

## Reference

- [Claude Code model configuration](https://code.claude.com/docs/en/model-config)
- [Project subagents and model selection](https://code.claude.com/docs/en/sub-agents)
- [Project instructions and rules](https://code.claude.com/docs/en/memory)
- [Advisor](https://code.claude.com/docs/en/advisor)
- [CLI reference](https://code.claude.com/docs/en/cli-reference)
- [Commands](https://code.claude.com/docs/en/commands)

Advisor dates and Claude Code commands checked against these pages on 2026-12-30.
