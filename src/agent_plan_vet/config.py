from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any


CONFIG_NAMES = (".agentplanvet.toml", "agent-plan-vet.toml")

DEFAULT_EXTENSIONS = (
    ".md",
    ".py",
    ".js",
    ".ts",
    ".sh",
    ".ps1",
    ".yaml",
    ".yml",
    ".toml",
    ".json",
    ".bat",
    ".cmd",
    ".rb",
    ".go",
)

DEFAULT_EXCLUDES = (
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".idea",
    ".vscode",
    "dist",
    "build",
    ".egg-info",
    "docs",
)


def find_config(start: Path) -> Path | None:
    current = start.resolve()
    while True:
        for name in CONFIG_NAMES:
            candidate = current / name
            if candidate.is_file():
                return candidate
        if current.parent == current:
            return None
        current = current.parent


def load_config(path: Path | None, cwd: Path) -> dict[str, Any]:
    config_path = path.resolve() if path else find_config(cwd)
    if config_path is None or not config_path.is_file():
        return {}
    with config_path.open("rb") as handle:
        return tomllib.load(handle)

