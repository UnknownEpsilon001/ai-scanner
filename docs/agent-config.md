# Agent Config Check

Agent Config Check reviews Claude Code and Codex settings before you open a repository with an agent or merge a pull request. It shows where a change added a permission, changed a permission profile, added a hook, or introduced an MCP server.

Use [AI Scanner](ai-scanner.md) for a project self-scan, a review of a local `SKILL.md` bundle, or combined audit evidence from Cisco, Snyk, and skills.sh.

## Install

Install Go 1.27.4 or later and Git 2.36 or later. From this project's directory, run `go install ./cmd/agent-config`. Add your Go binary directory to `PATH`, then run the commands from the repository you want to review. [Git batch command support](https://github.blog/open-source/git/highlights-from-git-2-36/)

## Commands

```text
agent-config check
agent-config diff --base main
agent-config diff --staged --json
```

- `check` inventories settings in the working tree. Run it from a terminal before starting an agent session.
- `diff --base main` compares `HEAD` with its merge base with `main` for pull request review.
- `diff --staged` compares the Git index with `HEAD` before a commit.
- `--json` gives CI and agent skills the same machine-readable report. Exit code `0` means the check completed with no changes that require review, `1` means changes require review, and `2` means the check was incomplete or the arguments were invalid.

### Example output

```text
REVIEW  Added hook setting (claude-code)
File    .claude/settings.json:7 (target)
Key     hooks.SessionStart[0]
Before  Absent
After   Hook group with 1 handler(s)
Review  Inspect the hook and any referenced script before approving.
```

## Use with an agent or CI

Copy the [agent-config-review skill folder](../skills/agent-config-review/) into `.claude/skills/` for Claude Code or `.agents/skills/` for Codex. With `agent-config` on `PATH`, ask the agent to “use Agent Config Review to check whether this PR expands agent permissions.” The skill uses the JSON report to summarize changes and cite their source locations. [Agent Skills specification](https://agentskills.io/specification)

The [check script](../scripts/check-agent-config.sh) wraps the CLI for use from a trusted checkout. For GitHub Actions, make a trusted, pinned build of the CLI available outside the PR checkout. Check out the PR commit with full history so Git can find its merge base. Pass the base SHA through the step environment and keep the report even if the check returns `1` or `2`.

```yaml
- name: Review agent configuration changes
  shell: bash
  env:
    BASE_SHA: ${{ github.event.pull_request.base.sha }}
  run: |
    status=0
    "$RUNNER_TEMP/agent-config-bin/agent-config" diff --base "$BASE_SHA" --json > "$RUNNER_TEMP/agent-config-report.json" || status=$?
    {
      printf '## Agent configuration changes\n\n```json\n'
      cat "$RUNNER_TEMP/agent-config-report.json"
      printf '\n```\n'
    } >> "$GITHUB_STEP_SUMMARY"
    exit "$status"
```

## v0.1 scope

- Inspect supported keys in `.claude/settings.json`, `.mcp.json`, `.codex/config.toml`, and `.codex/hooks.json`. [Claude Code settings](https://code.claude.com/docs/en/settings) · [Claude Code MCP](https://code.claude.com/docs/en/mcp) · [Codex config](https://developers.openai.com/codex/config-reference) · [Codex hooks](https://developers.openai.com/codex/hooks)
- Read and compare files locally. Treat repository hooks, scripts, and MCP server declarations as data. Report source locations with redacted descriptions of sensitive values.
- Report settings declared in the repository. Effective session permissions also depend on user settings, organization policy, and whether the agent trusts the project. [Claude Code settings precedence](https://code.claude.com/docs/en/settings) · [Codex config reference](https://developers.openai.com/codex/config-reference)
- JSON configuration findings include a line when available. For TOML, use the file and key. Indexed MCP server and Codex profile keys use zero-based positions in name order. Reports omit raw user-defined names, shell commands, URL values, and arguments.

`agentaudit` already inventories agent configuration, and a Codex feature request asks to show where active settings come from. This project focuses on the review step by showing changes between revisions and pointing reviewers to the source. [agentaudit](https://pkg.go.dev/github.com/manifold-security/agentaudit) · [Codex #26255](https://github.com/openai/codex/issues/26255)

## Demo and tests

In a disposable Git repository, commit [the baseline settings](../testdata/demo/before/.claude/settings.json) at `.claude/settings.json`. Replace them with [the updated settings](../testdata/demo/after/.claude/settings.json) and stage the file. Run `agent-config diff --staged --json`. Expect exit code `1` and a finding for `hooks.SessionStart[0]`. The fixture's hook is examined as data.

Run `go test ./...` for the parser, Git snapshot, and CLI tests. The [test workflow](../.github/workflows/test.yml) runs tests, vet, and builds on Windows, macOS, and Linux when hosted on GitHub.

## Performance

The CLI uses one Git batch process to read blobs across both sides of a diff and reads shared blobs once. On one Windows fixture with all four supported config files changed, median wall time fell from 816 ms to 273 ms across nine paired runs. Both builds returned identical JSON and the same exit code. Repository size and Git startup time will affect local results.
