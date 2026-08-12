from __future__ import annotations

import json
from collections import defaultdict

# agent-plan-vet:ignore-file

from agent_plan_vet.model import Finding
from agent_plan_vet.rules import RULES_BY_ID


def to_human(findings: list[Finding]) -> str:
    lines = [f"agent-plan-vet found {len(findings)} finding(s)."]
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_file[finding.path.as_posix()].append(finding)

    for path in sorted(by_file):
        lines.append("")
        lines.append(path)
        for finding in by_file[path]:
            lines.append(
                f"  {finding.line}:{finding.column} {finding.severity} {finding.rule_id}: {finding.message}"
            )
            if finding.snippet:
                lines.append(f"    {finding.snippet}")
            lines.append(f"    Fix: {finding.remediation}")
    return "\n".join(lines)


def to_json(findings: list[Finding]) -> str:
    payload = {
        "version": 1,
        "tool": "agent-plan-vet",
        "findings": [finding.as_dict() for finding in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def to_sarif(findings: list[Finding]) -> str:
    rules: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for finding in findings:
        if finding.rule_id not in rules:
            rule = RULES_BY_ID.get(finding.rule_id)
            description = finding.message
            remediation = finding.remediation
            if rule is not None:
                description = rule.message
                remediation = rule.remediation
            rules[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": description},
                "fullDescription": {"text": f"{description} {remediation}"},
                "defaultConfiguration": {"level": _sarif_level(finding.severity)},
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _sarif_level(finding.severity),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path.as_posix()},
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.column,
                                "snippet": {"text": finding.snippet},
                            },
                        }
                    }
                ],
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-plan-vet",
                        "informationUri": "https://github.com/xiaoyaohou19910610-bit/agent-plan-vet",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _sarif_level(severity: str) -> str:
    return {
        "error": "error",
        "warning": "warning",
        "info": "note",
    }.get(severity, "warning")
