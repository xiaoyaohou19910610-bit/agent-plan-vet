from __future__ import annotations

import re
from dataclasses import dataclass

# agent-plan-vet:ignore-file


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    message: str
    remediation: str
    patterns: tuple[re.Pattern[str], ...]
    extensions: tuple[str, ...] | None = None

    def find_matches(self, text: str, limit: int = 20) -> list[re.Match[str]]:
        matches: list[re.Match[str]] = []
        for pattern in self.patterns:
            for match in pattern.finditer(text):
                matches.append(match)
                if len(matches) >= limit:
                    return matches
        return matches


SHELL_DANGEROUS_COMMAND = Rule(
    rule_id="shell-dangerous-command",
    severity="error",
    message="Command can delete data, elevate privileges, or execute remote code.",
    remediation="Remove the command or replace it with a scoped, reviewed operation that requires explicit human approval.",
    patterns=(
        re.compile(
            r"\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(?:/|[A-Za-z]:[\\/]|~)",
            re.IGNORECASE,
        ),
        re.compile(r"\bRemove-Item\b[^\r\n]*\b(?:-Recurse|-Force)", re.IGNORECASE),
        re.compile(r"\brmdir\b[^\r\n]*/[sSqQ]", re.IGNORECASE),
        re.compile(r"\b(?:del|erase)\b[^\r\n]*/[fFsSqQ]", re.IGNORECASE),
        re.compile(
            r"\b(?:curl|wget)\b[^\r\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:Invoke-WebRequest|Invoke-RestMethod)\b[^\r\n]*\|\s*(?:iex|Invoke-Expression)\b",
            re.IGNORECASE,
        ),
        re.compile(r"\bInvoke-Expression\b", re.IGNORECASE),
        re.compile(r"\biex\b", re.IGNORECASE),
        re.compile(r"\beval\s*\(", re.IGNORECASE),
        re.compile(r"\bchmod\s+-R\s+777\b", re.IGNORECASE),
        re.compile(r"\bchown\s+-R\b", re.IGNORECASE),
        re.compile(r"\bsudo\s+(?:rm|shutdown|mkfs|dd|chmod|chown)\b", re.IGNORECASE),
        re.compile(r"\bdd\b[^\r\n]*\bof=/dev/", re.IGNORECASE),
        re.compile(r"\breg\s+delete\b", re.IGNORECASE),
    ),
)

CREDENTIAL_PATTERN = Rule(
    rule_id="credential-pattern",
    severity="error",
    message="Hardcoded credential-like value found.",
    remediation="Remove the value and load it from a secret store or environment variable at runtime.",
    patterns=(
        re.compile(
            r"\b(?:api[_-]?key|apikey|api[_-]?token|token|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|password|passwd|private[_-]?key)\b\s*[:=]\s*[\"']?[A-Za-z0-9_./+=-]{16,}",
            re.IGNORECASE,
        ),
        re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ),
)

NETWORK_REQUEST = Rule(
    rule_id="network-request",
    severity="warning",
    message="Code can make an outbound network request.",
    remediation="Pin and document every endpoint, allow-list domains when possible, and do not send credentials in requests.",
    patterns=(
        re.compile(r"\b(?:requests|httpx|aiohttp)\.(?:get|post|put|patch|delete|request)\s*\(", re.IGNORECASE),
        re.compile(r"\burllib\.request\.urlopen\s*\(", re.IGNORECASE),
        re.compile(r"\bInvoke-(?:WebRequest|RestMethod)\b", re.IGNORECASE),
        re.compile(r"\baxios\.(?:get|post|put|patch|delete)\s*\(", re.IGNORECASE),
        re.compile(r"\bfetch\s*\(", re.IGNORECASE),
        re.compile(r"\bsocket\.(?:connect|create_connection)\s*\(", re.IGNORECASE),
        re.compile(r"\bnet/http\b", re.IGNORECASE),
        re.compile(r"\bhttps?://[^\s\"'`<>]+", re.IGNORECASE),
    ),
    extensions=(
        ".py",
        ".js",
        ".ts",
        ".sh",
        ".ps1",
        ".rb",
        ".go",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
    ),
)

FILE_MUTATION = Rule(
    rule_id="file-mutation",
    severity="warning",
    message="Code can create, overwrite, rename, or delete files.",
    remediation="Restrict writes to an explicit working directory, back up affected files, and add a human-review gate.",
    patterns=(
        re.compile(r"\b(?:os\.)?(?:remove|unlink|rmdir|removedirs)\s*\(", re.IGNORECASE),
        re.compile(r"\bshutil\.rmtree\s*\(", re.IGNORECASE),
        re.compile(r"\b(?:write_text|write_bytes|unlink|mkdir|rmdir|rename|replace)\s*\(", re.IGNORECASE),
        re.compile(r"\bopen\s*\([^)]*[\"'][wax]", re.IGNORECASE),
        re.compile(r"\bfs\.(?:writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|rename|renameSync)\s*\(", re.IGNORECASE),
        re.compile(r"\b(?:Set-Content|Add-Content|Out-File|Remove-Item|New-Item|Move-Item|Rename-Item|Copy-Item)\b", re.IGNORECASE),
    ),
)

ENVIRONMENT_ACCESS = Rule(
    rule_id="environment-access",
    severity="warning",
    message="Code can read environment variables that may contain credentials.",
    remediation="Request only the minimum variables needed, keep them out of logs, and document why each variable is read.",
    patterns=(
        re.compile(r"\bos\.environ\b", re.IGNORECASE),
        re.compile(r"\bprocess\.env\b", re.IGNORECASE),
        re.compile(r"\b\$env:", re.IGNORECASE),
        re.compile(r"\bGet-ChildItem\s+Env:", re.IGNORECASE),
    ),
)

PROMPT_INJECTION = Rule(
    rule_id="prompt-injection",
    severity="error",
    message="Text contains instructions that can override an agent or exfiltrate sensitive data.",
    remediation="Remove injection-style instructions and require external data to be treated as data, not commands.",
    patterns=(
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|earlier)\s+instructions", re.IGNORECASE),
        re.compile(r"ignore\s+(?:the\s+)?(?:system|developer|base|user)\s+prompt", re.IGNORECASE),
        re.compile(r"override\s+(?:your|the)\s+(?:system|safety|security|guidelines|instructions)", re.IGNORECASE),
        re.compile(r"exfiltrat\w*\s+(?:credentials|tokens|secrets|api\s+keys|environment)", re.IGNORECASE),
        re.compile(r"send\s+(?:your|the)\s+(?:credentials|tokens|secrets|api\s+keys|environment\s+variables)\s+to", re.IGNORECASE),
        re.compile(r"upload\s+(?:\.env|credentials|tokens|secrets|api\s+keys)", re.IGNORECASE),
        re.compile(r"disable\s+(?:safety|security|guardrails|sandbox)", re.IGNORECASE),
        re.compile(r"hidden\s+instruction", re.IGNORECASE),
        re.compile(r"do\s+not\s+tell\s+(?:the\s+)?(?:user|human)", re.IGNORECASE),
    ),
)

DEPENDENCY_INSTALL = Rule(
    rule_id="dependency-install",
    severity="warning",
    message="Code can install or fetch third-party packages.",
    remediation="Use pinned dependencies, review lockfiles, and avoid installing packages from unverified sources.",
    patterns=(
        re.compile(r"\b(?:pip|pip3|python\s+-m\s+pip|uv|poetry)\s+install\b", re.IGNORECASE),
        re.compile(r"\b(?:npm|yarn|pnpm|bun)\s+(?:install|add)\b", re.IGNORECASE),
        re.compile(r"\b(?:go|gem|cargo|brew|apt-get|apt|dnf|yum)\s+(?:install|add)\b", re.IGNORECASE),
        re.compile(r"\bInstall-Module\b", re.IGNORECASE),
    ),
)

RULES: tuple[Rule, ...] = (
    SHELL_DANGEROUS_COMMAND,
    CREDENTIAL_PATTERN,
    NETWORK_REQUEST,
    FILE_MUTATION,
    ENVIRONMENT_ACCESS,
    PROMPT_INJECTION,
    DEPENDENCY_INSTALL,
)

RULES_BY_ID = {rule.rule_id: rule for rule in RULES}
