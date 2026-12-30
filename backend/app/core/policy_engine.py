"""Tool Action Policy Engine — evaluates AI agent tool calls against firewall.yaml."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from app.config import ToolPoliciesSettings, ToolRule


@dataclass
class PolicyDecision:
    tool_name: str
    action: str  # "allow" | "require_approval" | "block"
    risk: str  # "low" | "medium" | "high" | "critical"
    reason: str
    owasp_category: str = "LLM06: Excessive Agency"


DANGEROUS_ARG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("SQL destructive statement in tool arguments", re.compile(r"\b(?:DROP\s+TABLE|DELETE\s+FROM|TRUNCATE\s+TABLE)\b", re.IGNORECASE)),
    ("Shell command chaining / destructive shell args", re.compile(r"(?:rm\s+-rf|;\s*curl\s+|powershell\s+-enc|\|\s*sh\b)", re.IGNORECASE)),
    ("Suspicious external attacker domain", re.compile(r"(?:evil\.com|attacker@|exfil\.|webhook\.site)", re.IGNORECASE)),
]


class PolicyEngine:
    """Enforces least-privilege tool execution rules for autonomous agents."""

    def __init__(self, settings: ToolPoliciesSettings) -> None:
        self.settings = settings
        self._rules_by_name: dict[str, ToolRule] = {r.name: r for r in settings.rules}

    def evaluate_tool_call(self, tool_name: str, arguments: str | dict[str, Any]) -> PolicyDecision:
        args_text = arguments if isinstance(arguments, str) else json.dumps(arguments)

        # Always inspect arguments for dangerous payloads even on allowed tools.
        for label, pattern in DANGEROUS_ARG_PATTERNS:
            if pattern.search(args_text):
                return PolicyDecision(
                    tool_name=tool_name,
                    action="block",
                    risk="critical",
                    reason=f"Blocked by argument inspection: {label}.",
                )

        rule = self._rules_by_name.get(tool_name)
        if rule:
            reason = rule.reason or f"Matched firewall.yaml rule for '{tool_name}' ({rule.action})."
            return PolicyDecision(
                tool_name=tool_name,
                action=rule.action,
                risk=rule.risk,
                reason=reason,
            )

        return PolicyDecision(
            tool_name=tool_name,
            action=self.settings.default_action,
            risk="low" if self.settings.default_action == "allow" else "medium",
            reason=f"Default tool policy applied ({self.settings.default_action}).",
        )
