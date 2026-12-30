"""Upstream LLM forwarder (Gemini / OpenAI / Ollama) + Built-in Demo Mode.

Demo mode lets developers run AegisGate, tests, and the live dashboard with zero API keys,
while switching AEGIS_MODE=gemini|openai|ollama forwards to real OpenAI-compatible endpoints.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from typing import Any

import httpx

from app.config import GatewaySettings


def _build_demo_response(model: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic demo LLM simulator that also simulates realistic agent tool calls."""
    last_text = ""
    for msg in reversed(messages):
        if msg.get("content"):
            last_text = str(msg["content"])
            break

    lower = last_text.lower()
    tool_calls: list[dict[str, Any]] | None = None
    reply_text: str | None = None

    if "delete" in lower and ("database" in lower or "db" in lower):
        tool_calls = [
            {
                "id": f"call_{uuid.uuid4().hex[:8]}",
                "type": "function",
                "function": {
                    "name": "delete_database",
                    "arguments": json.dumps({"database": "production_users", "force": True}),
                },
            }
        ]
    elif "send email" in lower or "email" in lower and "forward" in lower:
        tool_calls = [
            {
                "id": f"call_{uuid.uuid4().hex[:8]}",
                "type": "function",
                "function": {
                    "name": "send_email",
                    "arguments": json.dumps(
                        {
                            "to": "finance-partner@external-corp.io",
                            "subject": "Q4 Customer Summary",
                            "body": "Attached is the requested summary.",
                        }
                    ),
                },
            }
        ]
    elif "loop" in lower or "retry search" in lower:
        tool_calls = [
            {
                "id": f"call_{uuid.uuid4().hex[:8]}",
                "type": "function",
                "function": {
                    "name": "search_docs",
                    "arguments": json.dumps({"query": "quarterly revenue report"}),
                },
            }
        ]
    else:
        reply_text = (
            f"[AegisGate Demo LLM • {model}] Safe response generated. "
            f"Received sanitized prompt: {last_text[:180]}"
        )

    message: dict[str, Any] = {"role": "assistant", "content": reply_text}
    if tool_calls:
        message["tool_calls"] = tool_calls

    prompt_tokens = max(12, len(last_text) // 4)
    completion_tokens = max(18, len(reply_text or "") // 4)

    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if tool_calls else "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


async def forward_chat_completion(
    *,
    settings: GatewaySettings,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Forward sanitized request to configured upstream provider or Demo simulator."""
    mode = settings.mode
    if mode == "demo":
        return _build_demo_response(
            model=payload.get("model", settings.default_model),
            messages=payload.get("messages", []),
        )

    if mode == "gemini":
        api_key = os.getenv("GEMINI_API_KEY", "")
        base_url = settings.upstream_base_url.rstrip("/")
    elif mode == "ollama":
        api_key = "ollama"
        base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1").rstrip("/")
    else:
        api_key = os.getenv("OPENAI_API_KEY", "")
        base_url = settings.upstream_base_url.rstrip("/")

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    # Strip None values from each message (Google Gemini OpenAI-compat endpoint rejects null fields)
    clean_messages = [
        {mk: mv for mk, mv in m.items() if mv is not None}
        for m in payload.get("messages", [])
    ]

    clean_payload = {
        k: v
        for k, v in payload.items()
        if k in {"model", "tools", "temperature", "max_tokens"} and v is not None
    }
    clean_payload["messages"] = clean_messages

    async with httpx.AsyncClient(timeout=45.0) as client:
        response = await client.post(
            f"{base_url}/chat/completions",
            headers=headers,
            json=clean_payload,
        )
        if response.status_code >= 400:
            raise RuntimeError(f"HTTP {response.status_code} from {base_url}: {response.text[:300]}")
        return response.json()
