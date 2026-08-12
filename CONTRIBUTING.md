# Contributing

## Development setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Adding a rule

1. Add the rule to `src/agent_plan_vet/rules.py`.
2. Use explicit patterns and keep the default severity conservative.
3. Add scanner and reporter tests that cover a positive match and a nearby false-positive case.
4. Run the full test suite and scan both example directories.

## Security-sensitive contributions

Rules are static analysis and should never execute scanned files. When reviewing a contribution:

- Check that new patterns cannot trigger on unrelated prose.
- Prefer narrow remediation messages over broad warnings.
- Keep secret detection read-only; the tool must never print full credential values from scanned content.
- Do not add network calls, package installs, or shell execution to the tool itself.

## Reporting

See [SECURITY.md](SECURITY.md) for private vulnerability reporting.

