"""Smart Model Router — routes simple prompts to cheap/fast models and complex reasoning to pro models.

Estimates per-request cost savings against an always-Pro baseline (e.g., Gemini Pro / GPT-4o).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

COMPLEX_KEYWORDS = re.compile(
    r"\b(?:architect|architecture|algorithm|refactor|debug|security\s+audit|sql\s+query|"
    r"prove|derive|compare\s+trade-?offs|multi-?step|system\s+design|optimize|analyze|"
    r"write\s+a\s+(?:python|typescript|rust|go|java)|dockerfile|kubernetes)\b",
    re.IGNORECASE,
)

SIMPLE_GREETING_OR_FAQ = re.compile(
    r"^(?:hi+|hello+|hey+|good\s+(?:morning|afternoon|evening)|ayubowan|kohomada|"
    r"thanks?|thank\s+you|ok(?:ay)?|price\??|kiyada\??)[\s!?.]*$",
    re.IGNORECASE,
)

# Blended USD per 1M tokens (approximate reference rates for cost savings analytics)
MODEL_COST_PER_1M: dict[str, float] = {
    "gemini-2.5-flash-lite": 0.10,
    "gemini-2.5-flash": 0.30,
    "gemini-2.5-pro": 3.50,
    "gpt-4o-mini": 0.35,
    "gpt-4o": 5.00,
    "ollama": 0.00,
}

PRO_BASELINE_COST_PER_1M = 3.50


@dataclass
class RoutingDecision:
    tier: str  # "tier1_fast" | "tier2_pro"
    selected_model: str
    requested_model: str
    complexity_score: float
    reason: str
    estimated_cost_per_1m: float


class SmartModelRouter:
    """Scores prompt complexity to route requests to the most cost-effective model tier."""

    def __init__(
        self,
        enabled: bool = True,
        fast_model: str = "gemini-2.5-flash-lite",
        pro_model: str = "gemini-2.5-pro",
        complexity_threshold: float = 0.55,
    ) -> None:
        self.enabled = enabled
        self.fast_model = fast_model
        self.pro_model = pro_model
        self.complexity_threshold = complexity_threshold

    def route(
        self,
        *,
        requested_model: str,
        messages: list[dict[str, str | None]],
        has_tools: bool = False,
    ) -> RoutingDecision:
        if not self.enabled:
            rate = MODEL_COST_PER_1M.get(requested_model, 0.30)
            return RoutingDecision(
                tier="tier1_fast",
                selected_model=requested_model,
                requested_model=requested_model,
                complexity_score=0.0,
                reason="Smart routing disabled; using requested model.",
                estimated_cost_per_1m=rate,
            )

        last_user_text = next(
            (str(m.get("content") or "") for m in reversed(messages) if m.get("role") == "user"),
            "",
        ).strip()

        score = 0.10
        reasons: list[str] = []

        if SIMPLE_GREETING_OR_FAQ.match(last_user_text):
            score = 0.05
            reasons.append("simple greeting/FAQ")
        else:
            word_count = len(last_user_text.split())
            if word_count > 80:
                score += 0.35
                reasons.append(f"long prompt ({word_count} words)")
            elif word_count > 30:
                score += 0.15

            complex_hits = COMPLEX_KEYWORDS.findall(last_user_text)
            if complex_hits:
                score += min(0.45, 0.25 * len(complex_hits))
                reasons.append(f"reasoning keywords ({', '.join(set(complex_hits[:3]))})")

            if "```" in last_user_text or "SELECT " in last_user_text.upper():
                score += 0.25
                reasons.append("code/SQL payload")

            if has_tools:
                score += 0.20
                reasons.append("agent tool-calling enabled")

            if len(messages) >= 6:
                score += 0.15
                reasons.append("deep multi-turn context")

        score = round(min(1.0, score), 2)

        if score >= self.complexity_threshold:
            selected = self.pro_model
            tier = "tier2_pro"
            reason = f"Routed to Pro tier (complexity={score}): {', '.join(reasons) or 'high complexity'}."
        else:
            selected = self.fast_model
            tier = "tier1_fast"
            reason = f"Routed to Fast/Cheap tier (complexity={score}): {', '.join(reasons) or 'lightweight query'}."

        return RoutingDecision(
            tier=tier,
            selected_model=selected,
            requested_model=requested_model,
            complexity_score=score,
            reason=reason,
            estimated_cost_per_1m=MODEL_COST_PER_1M.get(selected, 0.30),
        )

    @staticmethod
    def calculate_cost_and_savings(
        total_tokens: int,
        selected_cost_per_1m: float,
        cache_hit: bool = False,
        blocked: bool = False,
    ) -> tuple[float, float]:
        """Return (actual_cost_usd, saved_vs_pro_baseline_usd)."""
        effective_tokens = max(total_tokens, 250)
        baseline = (effective_tokens / 1_000_000) * PRO_BASELINE_COST_PER_1M
        if cache_hit or blocked:
            return 0.0, round(baseline, 6)
        actual = (effective_tokens / 1_000_000) * selected_cost_per_1m
        saved = max(0.0, baseline - actual)
        return round(actual, 6), round(saved, 6)
