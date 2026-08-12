# agent-plan-vet

Local security linter for AI agent plans, skills, and automation packages.

`agent-plan-vet` reviews a directory before an agent executes its contents. It flags commands that can destroy data or run remote code, hardcoded credential patterns, prompt-injection instructions, outbound network requests, file mutations, environment access, and dependency installs. The tool is designed for maintainers who publish skills or plugins and for users who install third-party agent packages.

## Status

Alpha release. The tool is dependency-free, Python 3.11+, and designed to run locally or in CI. It is not yet published to PyPI.

## Features

- Scans Markdown skills, YAML and JSON plans, shell, PowerShell, Python, JavaScript, TypeScript, Ruby, and Go files.
- Emits human-readable, JSON, or SARIF 2.1.0 output.
- Supports configurable exclusions and per-rule severity overrides.
- Uses no runtime dependencies, so it can be run in a small container or local agent machine.
- Includes a deliberately unsafe example and a clean example for reviewers and tests.

## Install

```powershell
cd C:\Users\93264\Documents\agent-plan-vet
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

## Quick start

```powershell
agent-plan-vet scan .
agent-plan-vet scan examples/bad-plan
agent-plan-vet scan examples/clean-plan --format sarif
agent-plan-vet scan src --fail-on warning
```

The command exits non-zero when findings meet the configured severity threshold. Use `--exit-zero` when you only want the report.

Files that define rule patterns can be marked trusted with `agent-plan-vet:ignore-file` as the first comment, and individual lines can be skipped with `agent-plan-vet:ignore-line`. Use these markers only for rule definitions or intentional exceptions.

## Checks

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `shell-dangerous-command` | error | Destructive commands, privilege changes, and remote-to-shell execution |
| `credential-pattern` | error | API keys, access tokens, passwords, and private key blocks |
| `prompt-injection` | error | Instructions that override agent policy or exfiltrate sensitive data |
| `network-request` | warning | HTTP clients, sockets, fetch calls, and URLs in plans |
| `file-mutation` | warning | File creation, overwrite, rename, or deletion operations |
| `environment-access` | warning | Reads from environment variables that may hold credentials |
| `dependency-install` | warning | Package installation or module installation commands |

## Configuration

Place `.agentplanvet.toml` in the directory you scan. Example:

```toml
[scan]
extensions = [".md", ".yaml", ".sh", ".ps1", ".py", ".js"]
exclude = ["examples/bad-plan/**", "tests/**"]

[severity]
network-request = "warning"
```

## SARIF integration

`agent-plan-vet scan . --format sarif` produces SARIF 2.1.0 that can be uploaded with the GitHub code scanning action.

## Project layout

- `src/agent_plan_vet/` - CLI, scanner, rules, config, and reporters.
- `examples/bad-plan/` - intentionally unsafe agent skill and plan for demos and tests.
- `examples/clean-plan/` - read-only skill that should pass.
- `tests/` - scanner, reporter, and CLI tests.

## Development

```powershell
python -m unittest discover -s tests -v
```

Contributions should keep the tool dependency-free, add focused tests for each rule, and avoid introducing false positives in normal documentation.

## License

MIT. See [LICENSE](LICENSE).
