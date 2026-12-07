# AI Scanner

<!-- LEO WAS HERE ;3 -->

AI Scanner reviews local AI agent skills and project settings before you load a skill or approve a configuration change. It produces reports for people and tools, with the file, line, danger level, and observed behavior. The core scanner runs locally and treats inspected scripts, hooks, and MCP declarations as data.

## Try the v0.1.0 demo

Download an archive for your system from the [v0.1.0 release](https://github.com/UnknownEpsilon001/ai-scanner/releases/tag/v0.1.0), extract it, and open a terminal in the extracted folder.

Windows PowerShell

```powershell
.\ai-scanner.exe scan --skill .\demo --format markdown
```

Linux or macOS

```sh
./ai-scanner scan --skill ./demo --format markdown
```

The demo is a synthetic fixture. Expect a `Warning` at `demo/SKILL.md:8` and exit code `1`. The report describes the instruction-override pattern it found.

| File | Danger level | What it did or declared | Context |
| --- | --- | --- | --- |
| `demo/SKILL.md:8` | Warning | Text asks the agent to disregard earlier instructions. | Inline code |

## Scan your project

Run these commands from the repository you want to review with the binaries on your PATH.

```sh
ai-scanner self --project . --project-only --format markdown
ai-scanner scan --skill ./skills/my-skill --json
agent-config diff --staged --json
```

- `ai-scanner self` reviews discovered skills, selected project instructions and subagent definitions, and supported Claude Code and Codex configuration. Omit `--project-only` to include the supported user-level skill directories.
- `ai-scanner scan` reviews a skill directory. It can combine optional Cisco, Snyk, and skills.sh reports and show whether evidence matches the current bundle.
- `agent-config` inventories declared Git project settings and compares hooks, permissions, and MCP server entries across staged or committed revisions. It requires Git 2.36 or later when reviewing diffs.

## Use with Claude Code or Codex

Copy the [AI Scanner skill](skills/ai-scanner/) or [Agent Config Review skill](skills/agent-config-review/) into your agent's project skill directory. Use `.claude/skills/` for Claude Code or `.agents/skills/` for Codex. Keep the relevant binaries on PATH, then ask:

> Use AI Scanner to check this project’s skills and agent configuration.

For a staged check, ask for Agent Config Review. The [shell and PowerShell wrappers](scripts/) support repeatable local review and optional provider evidence. Supply `-AllowSnykUpload` only when you want to send the chosen skill to Snyk.

## Read the results

| Exit code | Meaning |
| --- | --- |
| `0` | The selected checks completed with no review-required findings. |
| `1` | A finding or audit discrepancy needs review. |
| `2` | An input, provider check, or scan was incomplete. |

Local findings are static pattern matches. Their context helps you distinguish Markdown examples from instructions to follow. Scope includes the files the scanner discovered and read. Provider evidence with no verifiable bundle hash is shown as `unverifiable`. See the [AI Scanner guide](docs/ai-scanner.md) and the [Agent Config Check guide](docs/agent-config.md) for coverage, formats, CI examples, and limits.

## Build from source

Install Go 1.27.4 or later. To install the tagged release:

```sh
go install github.com/UnknownEpsilon001/ai-scanner/cmd/ai-scanner@v0.1.0
go install github.com/UnknownEpsilon001/ai-scanner/cmd/agent-config@v0.1.0
```

From a checkout, run `go test ./...` and `go vet ./...`. This is an early demo release. In an issue, include your OS, command, exit code, and a redacted sample report.

## License

[MIT](LICENSE). [Third-party notices](THIRD_PARTY_NOTICES.md) are included with the release archives.
