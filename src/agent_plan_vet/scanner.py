from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

# agent-plan-vet:ignore-file

from agent_plan_vet.config import DEFAULT_EXTENSIONS, DEFAULT_EXCLUDES
from agent_plan_vet.model import Finding
from agent_plan_vet.rules import RULES


@dataclass
class ScanOptions:
    path: Path
    extensions: set[str] = field(default_factory=lambda: set(DEFAULT_EXTENSIONS))
    excludes: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    include_hidden: bool = False
    max_per_rule_per_file: int = 20
    severity_overrides: dict[str, str] = field(default_factory=dict)


def _matches_pattern(rel_posix: str, pattern: str) -> bool:
    normalized = pattern.replace("\\", "/").rstrip("/")
    return (
        rel_posix == normalized
        or rel_posix.startswith(normalized + "/")
        or fnmatch.fnmatch(rel_posix, normalized)
        or fnmatch.fnmatch(rel_posix, normalized + "/*")
        or fnmatch.fnmatch(rel_posix, normalized + "/**")
    )


def scan(root: Path, options: ScanOptions) -> list[Finding]:
    root = root.resolve()
    findings: list[Finding] = []

    for dirpath, dirnames, filenames in os.walk(root):
        current_dir = Path(dirpath)
        relative_dir = current_dir.relative_to(root)
        pruned: list[str] = []

        for name in dirnames:
            child = relative_dir / name
            child_posix = child.as_posix()
            if not options.include_hidden and name.startswith("."):
                continue
            if any(_matches_pattern(child_posix, pattern) for pattern in options.excludes):
                continue
            pruned.append(name)
        dirnames[:] = pruned

        for filename in filenames:
            file_path = current_dir / filename
            relative_path = relative_dir / filename
            relative_posix = relative_path.as_posix()
            if not options.include_hidden and filename.startswith("."):
                continue
            if any(_matches_pattern(relative_posix, pattern) for pattern in options.excludes):
                continue
            if file_path.suffix.lower() not in options.extensions:
                continue

            text = _read_text(file_path)
            if text is None:
                continue

            lines = text.splitlines()
            if _is_ignored_file(lines):
                continue
            ignored_lines = _ignored_line_numbers(lines)

            for rule in RULES:
                if rule.extensions and file_path.suffix.lower() not in rule.extensions:
                    continue
                for match in rule.find_matches(text, options.max_per_rule_per_file):
                    line, column = _line_and_column(text, match.start())
                    if line in ignored_lines:
                        continue
                    snippet = _snippet(text, match.start())
                    severity = options.severity_overrides.get(rule.rule_id, rule.severity)
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            severity=severity,
                            message=rule.message,
                            path=relative_path,
                            line=line,
                            column=column,
                            snippet=snippet,
                            remediation=rule.remediation,
                        )
                    )

    return sorted(findings, key=lambda item: (item.path.as_posix(), item.line, item.column, item.rule_id))


def _read_text(path: Path) -> str | None:
    with path.open("rb") as handle:
        raw = handle.read()
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def _is_ignored_file(lines: list[str]) -> bool:
    for line in lines[:20]:
        if "agent-plan-vet:ignore-file" in line:
            return True
    return False


def _ignored_line_numbers(lines: list[str]) -> set[int]:
    ignored: set[int] = set()
    for index, line in enumerate(lines, start=1):
        if "agent-plan-vet:ignore-line" in line:
            ignored.add(index)
    return ignored


def _line_and_column(text: str, index: int) -> tuple[int, int]:
    line_start = text.rfind("\n", 0, index) + 1
    line = text.count("\n", 0, index) + 1
    return line, index - line_start + 1


def _snippet(text: str, index: int) -> str:
    line_start = text.rfind("\n", 0, index) + 1
    line_end = text.find("\n", index)
    if line_end == -1:
        line_end = len(text)
    return text[line_start:line_end].strip()
