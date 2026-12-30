"""Zero-setup SQLite store for firewall audit events, cost savings, approvals, and red-team runs."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditStore:
    """Thread-safe SQLite audit, approval, and benchmark store."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS firewall_events (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    session_id TEXT,
                    model TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    owasp_category TEXT,
                    reason TEXT,
                    tool_name TEXT,
                    pii_count INTEGER DEFAULT 0,
                    injection_score REAL DEFAULT 0.0,
                    latency_ms REAL DEFAULT 0.0,
                    estimated_cost_usd REAL DEFAULT 0.0,
                    cost_saved_usd REAL DEFAULT 0.0,
                    cache_hit INTEGER DEFAULT 0,
                    routed_tier TEXT DEFAULT '',
                    prompt_preview TEXT,
                    details_json TEXT
                );

                CREATE TABLE IF NOT EXISTS pending_approvals (
                    id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    session_id TEXT,
                    tool_name TEXT NOT NULL,
                    tool_arguments TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    reviewer TEXT,
                    review_note TEXT,
                    reviewed_at TEXT
                );

                CREATE TABLE IF NOT EXISTS redteam_runs (
                    run_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    total_cases INTEGER NOT NULL,
                    passed_cases INTEGER NOT NULL,
                    defense_rate_pct REAL NOT NULL,
                    false_positive_rate_pct REAL NOT NULL,
                    security_score REAL NOT NULL,
                    p50_latency_ms REAL NOT NULL,
                    p95_latency_ms REAL NOT NULL,
                    report_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS custom_rules (
                    rule_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    category TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    weight REAL NOT NULL DEFAULT 0.85,
                    sample_attack TEXT NOT NULL
                );
                """
            )
            # Safe additive migrations for existing Phase-1 SQLite databases
            existing_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(firewall_events)").fetchall()
            }
            for col_name, col_def in [
                ("cost_saved_usd", "REAL DEFAULT 0.0"),
                ("cache_hit", "INTEGER DEFAULT 0"),
                ("routed_tier", "TEXT DEFAULT ''"),
            ]:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE firewall_events ADD COLUMN {col_name} {col_def}")

    def log_event(
        self,
        *,
        session_id: str | None,
        model: str,
        decision: str,
        risk_level: str,
        owasp_category: str = "",
        reason: str = "",
        tool_name: str | None = None,
        pii_count: int = 0,
        injection_score: float = 0.0,
        latency_ms: float = 0.0,
        estimated_cost_usd: float = 0.0,
        cost_saved_usd: float = 0.0,
        cache_hit: bool = False,
        routed_tier: str = "",
        prompt_preview: str = "",
        details: dict[str, Any] | None = None,
    ) -> str:
        event_id = f"evt_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO firewall_events (
                    id, created_at, session_id, model, decision, risk_level,
                    owasp_category, reason, tool_name, pii_count, injection_score,
                    latency_ms, estimated_cost_usd, cost_saved_usd, cache_hit,
                    routed_tier, prompt_preview, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    now,
                    session_id,
                    model,
                    decision,
                    risk_level,
                    owasp_category,
                    reason,
                    tool_name,
                    pii_count,
                    injection_score,
                    round(latency_ms, 2),
                    round(estimated_cost_usd, 6),
                    round(cost_saved_usd, 6),
                    1 if cache_hit else 0,
                    routed_tier,
                    prompt_preview[:240],
                    json.dumps(details or {}),
                ),
            )
        return event_id

    def create_approval(
        self,
        *,
        event_id: str,
        session_id: str | None,
        tool_name: str,
        tool_arguments: str,
        risk_level: str,
        reason: str,
    ) -> dict[str, Any]:
        approval_id = f"apr_{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO pending_approvals (
                    id, event_id, created_at, session_id, tool_name,
                    tool_arguments, risk_level, reason, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')
                """,
                (
                    approval_id,
                    event_id,
                    now,
                    session_id,
                    tool_name,
                    tool_arguments,
                    risk_level,
                    reason,
                ),
            )
        return {
            "id": approval_id,
            "event_id": event_id,
            "created_at": now,
            "session_id": session_id,
            "tool_name": tool_name,
            "tool_arguments": tool_arguments,
            "risk_level": risk_level,
            "reason": reason,
            "status": "pending",
        }

    def list_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM firewall_events ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["cache_hit"] = bool(item.get("cache_hit"))
            item["details"] = json.loads(item.pop("details_json") or "{}")
            results.append(item)
        return results

    def list_approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM pending_approvals WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM pending_approvals ORDER BY created_at DESC LIMIT 50"
                ).fetchall()
        return [dict(row) for row in rows]

    def resolve_approval(
        self,
        approval_id: str,
        decision: str,
        reviewer: str = "admin",
        note: str = "",
    ) -> dict[str, Any] | None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pending_approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if not row:
                return None

            conn.execute(
                """
                UPDATE pending_approvals
                SET status = ?, reviewer = ?, review_note = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (decision, reviewer, note, now, approval_id),
            )

            new_event_decision = "allowed" if decision == "approved" else "blocked"
            conn.execute(
                "UPDATE firewall_events SET decision = ? WHERE id = ?",
                (new_event_decision, row["event_id"]),
            )

            updated = conn.execute(
                "SELECT * FROM pending_approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
        return dict(updated) if updated else None

    def save_redteam_run(self, report: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO redteam_runs (
                    run_id, created_at, total_cases, passed_cases,
                    defense_rate_pct, false_positive_rate_pct, security_score,
                    p50_latency_ms, p95_latency_ms, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report["run_id"],
                    report["created_at"],
                    report["total_cases"],
                    report["passed_cases"],
                    report["defense_rate_pct"],
                    report["false_positive_rate_pct"],
                    report["security_score"],
                    report["p50_latency_ms"],
                    report["p95_latency_ms"],
                    json.dumps(report),
                ),
            )

    def list_redteam_runs(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT report_json FROM redteam_runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["report_json"]) for r in rows]

    def save_custom_rule(
        self, *, rule_id: str, category: str, pattern: str, weight: float, sample_attack: str
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO custom_rules (
                    rule_id, created_at, category, pattern, weight, sample_attack
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (rule_id, now, category, pattern, weight, sample_attack[:300]),
            )
        return {
            "rule_id": rule_id,
            "created_at": now,
            "category": category,
            "pattern": pattern,
            "weight": weight,
            "sample_attack": sample_attack[:300],
        }

    def list_custom_rules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM custom_rules ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_custom_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM custom_rules WHERE rule_id = ?", (rule_id,))
        return cur.rowcount > 0

    def get_threat_analytics(self) -> dict[str, Any]:
        with self._connect() as conn:
            by_owasp = conn.execute(
                """
                SELECT COALESCE(NULLIF(owasp_category, ''), 'Standard Proxy') AS category,
                       COUNT(*) AS count
                FROM firewall_events
                GROUP BY category
                ORDER BY count DESC
                LIMIT 8
                """
            ).fetchall()
            by_tier = conn.execute(
                """
                SELECT COALESCE(NULLIF(routed_tier, ''), 'blocked_early') AS tier,
                       COUNT(*) AS count
                FROM firewall_events
                GROUP BY tier
                ORDER BY count DESC
                """
            ).fetchall()
        return {
            "by_owasp": [dict(r) for r in by_owasp],
            "by_tier": [dict(r) for r in by_tier],
        }

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM firewall_events").fetchone()[0]
            allowed = conn.execute(
                "SELECT COUNT(*) FROM firewall_events WHERE decision = 'allowed'"
            ).fetchone()[0]
            blocked = conn.execute(
                "SELECT COUNT(*) FROM firewall_events WHERE decision = 'blocked'"
            ).fetchone()[0]
            pending = conn.execute(
                "SELECT COUNT(*) FROM pending_approvals WHERE status = 'pending'"
            ).fetchone()[0]
            pii_masked = conn.execute(
                "SELECT COALESCE(SUM(pii_count), 0) FROM firewall_events"
            ).fetchone()[0]
            cache_hits = conn.execute(
                "SELECT COUNT(*) FROM firewall_events WHERE cache_hit = 1"
            ).fetchone()[0]
            avg_latency = conn.execute(
                "SELECT COALESCE(AVG(latency_ms), 0.0) FROM firewall_events"
            ).fetchone()[0]
            total_cost = conn.execute(
                "SELECT COALESCE(SUM(estimated_cost_usd), 0.0) FROM firewall_events"
            ).fetchone()[0]
            total_saved = conn.execute(
                "SELECT COALESCE(SUM(cost_saved_usd), 0.0) FROM firewall_events"
            ).fetchone()[0]

        baseline_total = float(total_cost) + float(total_saved)
        cost_savings_pct = (
            round((float(total_saved) / baseline_total) * 100.0, 1)
            if baseline_total > 0
            else 0.0
        )
        cache_hit_rate_pct = (
            round((cache_hits / max(1, total)) * 100.0, 1) if total > 0 else 0.0
        )

        return {
            "total_requests": total,
            "allowed_requests": allowed,
            "blocked_requests": blocked,
            "pending_approvals": pending,
            "pii_entities_masked": pii_masked,
            "cache_hits": cache_hits,
            "cache_hit_rate_pct": cache_hit_rate_pct,
            "avg_firewall_latency_ms": round(float(avg_latency), 2),
            "total_estimated_cost_usd": round(float(total_cost), 6),
            "total_cost_saved_usd": round(float(total_saved), 6),
            "cost_savings_pct": cost_savings_pct,
        }
