# AI Scanner

AI Scanner reviews a local agent skill and the configuration that Claude Code or Codex declares in a project. The standalone Go CLI works offline. An optional PowerShell wrapper combines its findings with Cisco, Snyk, and skills.sh audit data.

## Install and run

From this repository, run `go install ./cmd/ai-scanner` with Go 1.27.4 or later. Put your Go binary directory on PATH. The existing `agent-config` CLI remains available as a separate command for staged or committed config diffs.

```powershell
ai-scanner self --project . --project-only
ai-scanner scan --skill ./skills/ai-scanner --json
```

`self` looks for skill folders in project-level Claude Code and Codex skill directories and the repository's `skills/` folder. It inventories the four supported configuration files and scans root `AGENTS.md`, root `CLAUDE.md`, and project subagent definitions in `.claude/agents/*.md` and `.codex/agents/*.toml`. Without `--project-only` it also looks in the supported user-level skill directories, including paths selected by `CLAUDE_CONFIG_DIR` and `CODEX_HOME`. It reads installed files and shows declared settings. To use it from Claude Code or Codex, copy [the ai-scanner skill folder](../skills/ai-scanner/) into the agent's skill directory and ask “Use AI Scanner to check this project's skills.” [Agent Skills specification](https://agentskills.io/specification) · [Codex subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents)

## Compare results from three providers

Supply any available reports. The CLI reads these files without calling the providers.

```powershell
ai-scanner scan --skill ./my-skill --cisco ./cisco.json --snyk ./snyk.json --catalog ./catalog.json --json
```

| Input | Supported format | Coverage |
| --- | --- | --- |
| `--cisco` | Cisco single-skill JSON from `skill-scanner scan <directory> --format json` | Provider findings against a directory input |
| `--snyk` | Snyk Agent Scan v0.5.x and v0.6 risk-index JSON from a targeted skill scan | Provider findings against a skill input |
| `--catalog` | The public skills.sh audit API response | Partner verdicts and available audit dates for a catalog listing |
| `--evidence` | An AI Scanner local audit record | A Cisco or Snyk result captured while the local bundle had a specific hash |

The PowerShell wrapper requires PowerShell 7.4 or later. Install the optional vendor CLIs separately, from sources you trust. `-Cisco` uses Cisco's local mode. `-Snyk -AllowSnykUpload` opts in to sending the selected skill to Snyk. `-PublicCatalog` sends a public catalog identifier to skills.sh. Local scans remain available if a requested provider fails. [Cisco report format](https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/reference/output-formats.md) · [Snyk report format](https://github.com/snyk/agent-scan/blob/main/docs/json-output.md) · [Snyk data handling](https://github.com/snyk/agent-scan/blob/main/docs/scanning.md) · [skills.sh audit API](https://www.skills.sh/docs/api)

```powershell
./scripts/scan-skill.ps1 -SkillPath ./my-skill -Cisco -Json
./scripts/scan-skill.ps1 -SkillPath ./find-skills -PublicCatalog vercel-labs/skills/find-skills -Json
```

For an automated local project inventory on a runner, use `sh scripts/ai-self-scan.sh <project-dir>`.

## Save a Markdown report

Use `--format markdown` for a report with scope, counts, configuration inventory, and provider evidence. Findings are grouped by rule and each row shows the file and line, danger level, observed behavior, and context. Review findings come first. The bundled skill uses the same fields in its chat summary. The command keeps the same exit codes as JSON. Use `-Markdown` on the PowerShell wrapper or pass `markdown` as the second argument to the shell wrapper.

```powershell
New-Item -ItemType Directory -Force .ai-scanner/reports | Out-Null
ai-scanner self --project . --project-only --format markdown |
  Set-Content -Encoding utf8 .ai-scanner/reports/project-self-scan.md
```

The `.ai-scanner/` directory is ignored by Git so local reports stay out of the project history. Review findings in their source context before sharing a report.

## How to read a result

- Local checks identify instruction overrides, hidden-action requests, suspicious download and execution patterns, credential paths near network commands, and bundled executable formats. Markdown code-fence matches are informational because examples often contain the same syntax. A finding points to evidence for human review.
- `match` means a trusted local record's SHA-256 matches the current bundle. The wrapper measures the local folder before and after running each vendor CLI, and checks that the report identifies the selected input. The provider's scope still determines which files it inspected. Store audit records where only your review pipeline can modify them.
- `mismatch` means the skill's local paths or bytes changed. `unverifiable` means the original report does not link the provider verdict to this bundle. An audit timestamp alone cannot establish a match.
- Exit `0` means the selected checks completed with no review-required indicators. Exit `1` means review is required, including stale or unverified imported reports. Exit `2` means an input or requested scan was incomplete. Read the JSON for all three exit codes.
- The reader skips links and special files, applies input limits, and suppresses raw provider messages. The bundle hash covers readable file paths and bytes, excluding a nested Git metadata directory. The text scanner covers selected UTF-8 text formats and flags common binary types for inspection. Hooks, MCP servers, and skill scripts remain inert.

## Why these checks

Users asked Cisco to avoid a Critical warning based on a subprocess import and to surface programs fetched after install. Snyk users reported alerts on routine documentation and asked for broader coverage. Maintainers on skills.sh repeatedly asked which commit their audit covered. This implementation combines conservative local findings, provider evidence, explicit coverage, and a checkable local bundle hash. [Cisco #282](https://github.com/cisco-ai-defense/skill-scanner/issues/282) · [Cisco #291](https://github.com/cisco-ai-defense/skill-scanner/issues/291) · [Snyk #392](https://github.com/snyk/agent-scan/issues/392) · [skills.sh #1602](https://github.com/vercel-labs/skills/issues/1602)
