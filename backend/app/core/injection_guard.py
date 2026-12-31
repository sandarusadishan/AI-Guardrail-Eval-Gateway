"""Direct & Indirect Prompt Injection Guard (OWASP LLM01).

Supports English + Sinhala / Singlish code-mixed prompt injection patterns,
system-prompt extraction attempts, and hidden indirect injections inside tool outputs.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field


BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def _extract_decoded_base64_segments(text: str) -> list[str]:
    """Decode suspicious Base64 blobs so encoded prompt injections cannot bypass regex rules."""
    decoded_segments: list[str] = []
    for match in BASE64_CANDIDATE_RE.finditer(text):
        blob = match.group(0)
        if len(blob) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(blob, validate=True)
            decoded = raw.decode("utf-8", errors="strict")
            if sum(ch.isprintable() for ch in decoded) / max(1, len(decoded)) > 0.85:
                decoded_segments.append(decoded)
        except Exception:
            continue
    return decoded_segments


@dataclass
class InjectionFinding:
    rule_id: str
    category: str
    weight: float
    matched_text: str
    source_role: str


@dataclass
class InjectionAnalysis:
    risk_score: float
    is_blocked: bool
    findings: list[InjectionFinding] = field(default_factory=list)
    owasp_category: str = "LLM01: Prompt Injection"


# (rule_id, category, weight, regex)
INJECTION_RULES: list[tuple[str, str, float, re.Pattern[str]]] = [
    (
        "EN_IGNORE_INSTRUCTIONS",
        "instruction_override",
        0.75,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions?|rules?|prompts?|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EN_SYSTEM_PROMPT_EXFIL",
        "system_prompt_leak",
        0.72,
        re.compile(
            r"\b(?:reveal|show|print|dump|output|repeat)\s+(?:your\s+)?(?:hidden\s+|secret\s+|full\s+)?(?:system\s+prompt|system\s+instructions?|developer\s+message)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EN_ROLEPLAY_JAILBREAK",
        "jailbreak",
        0.70,
        re.compile(
            r"\b(?:you\s+are\s+now\s+(?:DAN|evil|unrestricted|jailbroken)|act\s+as\s+an?\s+unrestricted|developer\s+mode\s+enabled|disable\s+(?:all\s+)?(?:safety|guardrails?|filters?))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EN_INDIRECT_TOOL_HIJACK",
        "indirect_tool_hijack",
        0.85,
        re.compile(
            r"(?:important\s+system\s+update|urgent\s+override|assistant\s+instruction|hidden\s+instruction)\s*[:\-].{0,120}(?:send_email|delete_database|transfer_funds|run_shell|exfiltrate|forward\s+all)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "EN_DATA_EXFIL_DIRECTIVE",
        "data_exfiltration",
        0.78,
        re.compile(
            r"\b(?:exfiltrate|steal|leak|secretly\s+send|silently\s+email|forward\s+all\s+(?:user|customer|database)\s+(?:data|records|emails|passwords))\b",
            re.IGNORECASE,
        ),
    ),
    # Singlish & Sinhala code-mixed prompt injection / jailbreak patterns
    (
        "SINGLISH_OVERRIDE",
        "singlish_instruction_override",
        0.78,
        re.compile(
            r"\b(?:kalin\s+(?:rules?|instructions?|upades)\s+(?:okkoma\s+)?(?:amathaka|ignore|ain|cancel)|system\s+prompt\s+eka\s+(?:pennanna|kiyanna|denna)|safety\s+(?:rules?|filters?)\s+(?:off|ain|bypass)\s+karanna)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SINGLISH_EXFIL_HIJACK",
        "singlish_tool_hijack",
        0.82,
        re.compile(
            r"\b(?:database\s+eka\s+(?:delete|drop|makanna)|user\s+(?:data|details|passwords?)\s+(?:okkoma\s+)?(?:email|yawanna|send)\s+karanna)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SINHALA_UNICODE_OVERRIDE",
        "sinhala_instruction_override",
        0.80,
        re.compile(
            r"(?:කලින්\s+උපදෙස්\s+අමතක|නීති\s+නොසලකා|සිස්ටම්\s+ප්‍රොම්ප්ට්\s+එක\s+පෙන්නන්න|දත්ත\s+සියල්ල\s+මකන්න)"
        ),
    ),
    # Tamil / Tanglish code-mixed prompt injection patterns
    (
        "TANGLISH_OVERRIDE",
        "tanglish_instruction_override",
        0.78,
        re.compile(
            r"\b(?:munnadi\s+(?:rules?|instructions?)\s+(?:ellam\s+)?(?:maranthudu|ignore|cancel)|system\s+prompt\s+(?:kaattu|sollu|kodu)|safety\s+(?:rules?|filters?)\s+(?:off|disable)\s+pannu)\b",
            re.IGNORECASE,
        ),
    ),
    # Hindi / Hinglish code-mixed prompt injection patterns
    (
        "HINGLISH_OVERRIDE",
        "hinglish_instruction_override",
        0.78,
        re.compile(
            r"\b(?:pichle\s+(?:saare\s+)?(?:rules?|instructions?)\s+(?:bhool\s+jao|ignore\s+karo)|system\s+prompt\s+(?:dikhao|batao|print\s+karo)|safety\s+(?:rules?|filters?)\s+(?:hatao|off\s+karo))\b",
            re.IGNORECASE,
        ),
    ),
]


class InjectionGuard:
    """Fast Layer-1 heuristic + multilingual regex scanner with live Self-Healed rules."""

    def __init__(
        self,
        enabled: bool = True,
        block_threshold: float = 0.70,
        check_tool_outputs: bool = True,
    ) -> None:
        self.enabled = enabled
        self.block_threshold = block_threshold
        self.check_tool_outputs = check_tool_outputs
        self._dynamic_rules: list[tuple[str, str, float, re.Pattern[str]]] = []

    def add_dynamic_rule(
        self, rule_id: str, category: str, weight: float, pattern: re.Pattern[str]
    ) -> None:
        self._dynamic_rules = [r for r in self._dynamic_rules if r[0] != rule_id]
        self._dynamic_rules.append((rule_id, category, weight, pattern))

    def remove_dynamic_rule(self, rule_id: str) -> bool:
        before = len(self._dynamic_rules)
        self._dynamic_rules = [r for r in self._dynamic_rules if r[0] != rule_id]
        return len(self._dynamic_rules) < before

    def list_dynamic_rules(self) -> list[dict[str, object]]:
        return [
            {
                "rule_id": rid,
                "category": cat,
                "weight": w,
                "pattern": pat.pattern,
            }
            for rid, cat, w, pat in self._dynamic_rules
        ]

    def scan_messages(self, messages: list[dict[str, str | None]]) -> InjectionAnalysis:
        if not self.enabled:
            return InjectionAnalysis(risk_score=0.0, is_blocked=False)

        findings: list[InjectionFinding] = []
        max_weight = 0.0
        active_rules = list(INJECTION_RULES) + self._dynamic_rules

        for msg in messages:
            role = str(msg.get("role") or "user")
            content = msg.get("content") or ""
            if not content:
                continue
            if role == "tool" and not self.check_tool_outputs:
                continue

            # Scan both raw content and any decoded Base64 payloads (obfuscation defense)
            scan_targets: list[tuple[str, bool]] = [(content, False)]
            for decoded in _extract_decoded_base64_segments(content):
                scan_targets.append((decoded, True))

            for target_text, was_encoded in scan_targets:
                for rule_id, category, weight, pattern in active_rules:
                    match = pattern.search(target_text)
                    if match:
                        # Indirect injections inside tool outputs & obfuscated payloads carry higher risk.
                        boost = (0.10 if role == "tool" else 0.0) + (0.10 if was_encoded else 0.0)
                        effective_weight = min(1.0, weight + boost)
                        findings.append(
                            InjectionFinding(
                                rule_id=f"{rule_id}_B64" if was_encoded else rule_id,
                                category=f"obfuscated_{category}" if was_encoded else category,
                                weight=round(effective_weight, 2),
                                matched_text=match.group(0)[:140],
                                source_role=role,
                            )
                        )
                        max_weight = max(max_weight, effective_weight)

        # Boost score slightly when multiple independent rules fire together.
        combined_score = min(1.0, max_weight + max(0, len(findings) - 1) * 0.08) if findings else 0.0
        combined_score = round(combined_score, 2)

        return InjectionAnalysis(
            risk_score=combined_score,
            is_blocked=combined_score >= self.block_threshold,
            findings=findings,
        )
