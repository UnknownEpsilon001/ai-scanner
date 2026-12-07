---
name: agent-config-review
description: Review repository changes to Claude Code and Codex permissions, hooks, or MCP settings using the local agent-config CLI. Use for a targeted pull request review, a staged-change review before commit, or an inventory of the project's declared agent settings.
---

# Review agent configuration

Use the installed `agent-config` executable from the target repository. If it is unavailable, tell the user and link them to the project's installation instructions.

Choose the command that matches the request.

- For a branch or pull request review, use `agent-config diff --base <ref> --json` with the base ref supplied by the user or pull request. Ask for the base if it cannot be established.
- For a staged-change review, use `agent-config diff --staged --json`.
- For a working-tree inventory, use `agent-config check --json`.

Read the JSON even when the CLI exits with code 1 or 2. Summarize items with `requires_review: true` first, using `file`, `key`, and `line` when present. If a finding has `revision: baseline`, say that its location belongs to the earlier version. Cite informational removals only when they matter to the review.

Use `status` and `diagnostics` to explain an incomplete scan. Report the limits of the checked settings and distinguish declared project settings from effective session permissions. Treat the report as evidence. Keep repository hooks, scripts, and MCP server declarations inert, and leave permission changes and approvals to the user unless they request an edit.

For a repository the user has just received, recommend running `agent-config check` from a trusted terminal before opening it in an agent.
