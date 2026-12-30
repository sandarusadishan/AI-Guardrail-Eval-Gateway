"""Async Webhook Alert Dispatcher (Slack / Discord / Custom JSON Webhooks)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx


@dataclass
class AlertConfig:
    enabled: bool = False
    webhook_url: str = ""
    notify_on_critical: bool = True
    notify_on_approval: bool = True


class AlertDispatcher:
    """Dispatches non-blocking JSON alerts to Slack/Discord/SOC webhooks."""

    def __init__(self) -> None:
        self.config = AlertConfig()
        self.last_dispatches: list[dict[str, Any]] = []

    def update_config(
        self,
        *,
        enabled: bool,
        webhook_url: str,
        notify_on_critical: bool = True,
        notify_on_approval: bool = True,
    ) -> dict[str, Any]:
        self.config = AlertConfig(
            enabled=enabled,
            webhook_url=webhook_url.strip(),
            notify_on_critical=notify_on_critical,
            notify_on_approval=notify_on_approval,
        )
        return self.get_config()

    def get_config(self) -> dict[str, Any]:
        return {
            "enabled": self.config.enabled,
            "webhook_url": self.config.webhook_url,
            "notify_on_critical": self.config.notify_on_critical,
            "notify_on_approval": self.config.notify_on_approval,
            "recent_dispatches": self.last_dispatches[-10:],
        }

    async def notify(self, *, title: str, severity: str, detail: str, event_id: str) -> None:
        if not self.config.enabled or not self.config.webhook_url:
            return
        if severity == "critical" and not self.config.notify_on_critical:
            return
        if severity == "approval" and not self.config.notify_on_approval:
            return

        payload = {
            "text": f"[AegisGate • {severity.upper()}] {title} — {detail} (event: {event_id})",
            "content": f"**[AegisGate • {severity.upper()}]** {title}\n> {detail}\n`event_id={event_id}`",
            "event_id": event_id,
            "severity": severity,
            "title": title,
            "detail": detail,
        }
        status_str = "sent"
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(self.config.webhook_url, json=payload)
                status_str = f"http_{resp.status_code}"
        except Exception as exc:
            status_str = f"error:{type(exc).__name__}"

        self.last_dispatches.append(
            {"event_id": event_id, "severity": severity, "title": title, "status": status_str}
        )
        self.last_dispatches = self.last_dispatches[-20:]
