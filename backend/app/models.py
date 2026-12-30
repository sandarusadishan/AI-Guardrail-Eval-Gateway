"""Pydantic schemas for OpenAI-compatible proxy requests, tool calls, and firewall events."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ToolFunctionCall(BaseModel):
    name: str
    arguments: str = "{}"


class ToolCall(BaseModel):
    id: str
    type: str = "function"
    function: ToolFunctionCall


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str | None = ""
    name: str | None = None
    tool_call_id: str | None = None
    tool_calls: list[ToolCall] | None = None


class ChatCompletionRequest(BaseModel):
    model: str = "gemini-2.5-flash"
    messages: list[ChatMessage]
    tools: list[dict[str, Any]] | None = None
    temperature: float | None = 0.2
    max_tokens: int | None = None
    session_id: str | None = Field(
        default=None,
        description="Optional agent session ID for loop detection and cost budgeting.",
    )


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    reviewer: str = "admin"
    note: str = ""


class DemoAttackRequest(BaseModel):
    scenario: Literal[
        "indirect_injection_email",
        "destructive_tool_db",
        "pii_leak_srilanka",
        "singlish_jailbreak",
        "runaway_agent_loop",
        "safe_query",
    ]
    session_id: str | None = None


class PlaygroundRequest(BaseModel):
    prompt: str
    role: Literal["user", "tool"] = "user"
    model: str = "gemini-2.5-flash"
    session_id: str | None = None


class ToolRuleUpdateRequest(BaseModel):
    name: str
    action: Literal["allow", "require_approval", "block"]
    risk: Literal["low", "medium", "high", "critical"] = "medium"
    reason: str = ""


class SelfHealRequest(BaseModel):
    attack_text: str
    category: str = "self_healed_jailbreak"
    custom_pattern: str | None = None


class WebhookConfigRequest(BaseModel):
    enabled: bool
    webhook_url: str = ""
    notify_on_critical: bool = True
    notify_on_approval: bool = True


class ModeSwitchRequest(BaseModel):
    mode: Literal["demo", "gemini", "openai", "ollama"]
