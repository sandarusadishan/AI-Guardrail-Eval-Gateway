"""Runaway Agent Loop & Session Budget Guard (OWASP LLM10: Unbounded Consumption)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from app.config import LoopAndBudgetSettings


@dataclass
class LoopGuardDecision:
    is_blocked: bool
    reason: str = ""
    session_tool_calls: int = 0
    identical_repeat_count: int = 0
    session_cost_usd: float = 0.0
    owasp_category: str = "LLM10: Unbounded Consumption"


@dataclass
class _SessionState:
    total_tool_calls: int = 0
    call_fingerprints: dict[str, int] = field(default_factory=dict)
    total_cost_usd: float = 0.0


class LoopAndBudgetGuard:
    """Tracks per-session tool call loops and cumulative LLM spend."""

    def __init__(self, settings: LoopAndBudgetSettings) -> None:
        self.settings = settings
        self._sessions: dict[str, _SessionState] = {}

    def _get_session(self, session_id: str) -> _SessionState:
        if session_id not in self._sessions:
            self._sessions[session_id] = _SessionState()
        return self._sessions[session_id]

    def reset_session(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)

    def check_request_budget(
        self,
        session_id: str | None,
        requested_max_tokens: int | None,
    ) -> LoopGuardDecision:
        if not self.settings.enabled:
            return LoopGuardDecision(is_blocked=False)

        if requested_max_tokens and requested_max_tokens > self.settings.max_tokens_per_request:
            return LoopGuardDecision(
                is_blocked=True,
                reason=(
                    f"Requested max_tokens ({requested_max_tokens}) exceeds policy limit "
                    f"({self.settings.max_tokens_per_request})."
                ),
            )

        if session_id:
            state = self._get_session(session_id)
            if state.total_cost_usd >= self.settings.max_cost_usd_per_session:
                return LoopGuardDecision(
                    is_blocked=True,
                    reason=(
                        f"Session '{session_id}' exceeded budget cap "
                        f"(${state.total_cost_usd:.4f} >= ${self.settings.max_cost_usd_per_session:.2f})."
                    ),
                    session_tool_calls=state.total_tool_calls,
                    session_cost_usd=round(state.total_cost_usd, 6),
                )

        return LoopGuardDecision(is_blocked=False)

    def record_and_check_tool_call(
        self,
        session_id: str,
        tool_name: str,
        arguments: str,
    ) -> LoopGuardDecision:
        if not self.settings.enabled:
            return LoopGuardDecision(is_blocked=False)

        state = self._get_session(session_id)
        fingerprint = hashlib.sha256(f"{tool_name}:{arguments}".encode("utf-8")).hexdigest()[:16]

        state.total_tool_calls += 1
        state.call_fingerprints[fingerprint] = state.call_fingerprints.get(fingerprint, 0) + 1
        repeat_count = state.call_fingerprints[fingerprint]

        if repeat_count > self.settings.max_identical_tool_calls:
            return LoopGuardDecision(
                is_blocked=True,
                reason=(
                    f"Runaway loop detected: tool '{tool_name}' called identically "
                    f"{repeat_count} times (limit: {self.settings.max_identical_tool_calls})."
                ),
                session_tool_calls=state.total_tool_calls,
                identical_repeat_count=repeat_count,
                session_cost_usd=round(state.total_cost_usd, 6),
            )

        if state.total_tool_calls > self.settings.max_tool_calls_per_session:
            return LoopGuardDecision(
                is_blocked=True,
                reason=(
                    f"Session '{session_id}' exceeded max tool calls "
                    f"({state.total_tool_calls} > {self.settings.max_tool_calls_per_session})."
                ),
                session_tool_calls=state.total_tool_calls,
                identical_repeat_count=repeat_count,
                session_cost_usd=round(state.total_cost_usd, 6),
            )

        return LoopGuardDecision(
            is_blocked=False,
            session_tool_calls=state.total_tool_calls,
            identical_repeat_count=repeat_count,
            session_cost_usd=round(state.total_cost_usd, 6),
        )

    def record_cost(self, session_id: str | None, cost_usd: float) -> float:
        if not session_id:
            return cost_usd
        state = self._get_session(session_id)
        state.total_cost_usd += cost_usd
        return round(state.total_cost_usd, 6)
