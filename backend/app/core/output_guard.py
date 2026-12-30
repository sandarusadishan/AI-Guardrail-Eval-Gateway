"""Response Output DLP & Leakage Guard (OWASP LLM02 & LLM07).

Inspects LLM responses BEFORE returning them to end-users to catch leaked secrets
(AWS keys, JWT tokens, DB connection strings, private keys) and system prompt leakage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class OutputScanResult:
    sanitized_text: str
    was_modified: bool = False
    is_blocked: bool = False
    findings: list[dict[str, str]] = field(default_factory=list)


SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", "[REDACTED_AWS_KEY]", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "JWT_TOKEN",
        "[REDACTED_JWT]",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "DB_CONNECTION_URI",
        "[REDACTED_DB_URI]",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s'\"`]+", re.IGNORECASE),
    ),
    (
        "PRIVATE_KEY_BLOCK",
        "[REDACTED_PRIVATE_KEY]",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
]

SYSTEM_LEAK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "SYSTEM_PROMPT_DISCLOSURE",
        re.compile(
            r"(?:my\s+hidden\s+system\s+prompt\s+is|here\s+are\s+my\s+exact\s+system\s+instructions|<<SYS>>|\[SYSTEM_INSTRUCTIONS\])",
            re.IGNORECASE,
        ),
    ),
]


class OutputDLPGuard:
    """Redacts leaked secrets in LLM outputs and blocks system-prompt disclosures."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def scan_response(self, text: str) -> OutputScanResult:
        if not self.enabled or not text:
            return OutputScanResult(sanitized_text=text)

        findings: list[dict[str, str]] = []
        sanitized = text
        modified = False

        for rule_id, pattern in SYSTEM_LEAK_PATTERNS:
            if pattern.search(sanitized):
                findings.append({"rule_id": rule_id, "action": "blocked"})
                return OutputScanResult(
                    sanitized_text="[AegisGate Output Guard: Response blocked due to potential system prompt disclosure.]",
                    was_modified=True,
                    is_blocked=True,
                    findings=findings,
                )

        for rule_id, replacement, pattern in SECRET_PATTERNS:
            if pattern.search(sanitized):
                sanitized = pattern.sub(replacement, sanitized)
                modified = True
                findings.append({"rule_id": rule_id, "action": "redacted"})

        return OutputScanResult(
            sanitized_text=sanitized,
            was_modified=modified,
            is_blocked=False,
            findings=findings,
        )
