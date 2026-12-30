"""Real-Time PII Shield — masks sensitive entities before LLM calls and unmasks responses.

Includes Sri Lankan NIC (old 9-digit+V/X and new 12-digit), Sri Lankan phone numbers
(+94 / 07x), emails, credit cards (with Luhn check), and API keys/secrets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class PIIMaskResult:
    masked_text: str
    vault: dict[str, str] = field(default_factory=dict)
    detections: list[dict[str, str]] = field(default_factory=list)


def _luhn_valid(number_str: str) -> bool:
    digits = [int(d) for d in number_str if d.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    reverse = digits[::-1]
    for idx, digit in enumerate(reverse):
        if idx % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


# Ordered from most specific to most general to avoid overlapping partial matches.
PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "api_key",
        "API_KEY",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|gsk_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,})\b"
        ),
    ),
    (
        "email",
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "credit_card",
        "CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    ),
    (
        "phone_lk",
        "PHONE_LK",
        re.compile(r"(?<!\d)(?:\+94[\s-]?|0)(?:7[01245678][\s-]?\d{3}[\s-]?\d{4})(?!\d)"),
    ),
    (
        "nic_lk",
        "NIC_LK",
        re.compile(r"\b(?:\d{9}[VvXx]|(?:19|20)\d{10})\b"),
    ),
]


class PIIShield:
    """Masks and unmasks PII using a per-request reversible token vault."""

    def __init__(self, enabled: bool = True, detectors: list[str] | None = None) -> None:
        self.enabled = enabled
        self.detectors = set(detectors or [name for name, _, _ in PATTERNS])

    def mask_text(
        self,
        text: str,
        vault: dict[str, str] | None = None,
        counters: dict[str, int] | None = None,
    ) -> PIIMaskResult:
        if not self.enabled or not text:
            return PIIMaskResult(masked_text=text, vault=vault or {}, detections=[])

        vault = vault if vault is not None else {}
        counters = counters if counters is not None else {}
        reverse_vault = {original: token for token, original in vault.items()}
        detections: list[dict[str, str]] = []
        masked = text

        for detector_name, label, pattern in PATTERNS:
            if detector_name not in self.detectors:
                continue

            def _replace(match: re.Match[str], _det: str = detector_name, _lbl: str = label) -> str:
                raw_val = match.group(0)
                if _det == "credit_card" and not _luhn_valid(raw_val):
                    return raw_val
                if raw_val in reverse_vault:
                    token = reverse_vault[raw_val]
                else:
                    counters[_lbl] = counters.get(_lbl, 0) + 1
                    token = f"[{_lbl}_{counters[_lbl]}]"
                    vault[token] = raw_val
                    reverse_vault[raw_val] = token
                detections.append({"type": _det, "token": token})
                return token

            masked = pattern.sub(_replace, masked)

        return PIIMaskResult(masked_text=masked, vault=vault, detections=detections)

    def unmask_text(self, text: str, vault: dict[str, str]) -> str:
        if not text or not vault:
            return text
        unmasked = text
        for token, original in vault.items():
            unmasked = unmasked.replace(token, original)
        return unmasked
