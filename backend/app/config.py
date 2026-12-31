"""Configuration loader for AegisGate (firewall.yaml + environment variables)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()

ROOT_DIR = Path(__file__).resolve().parents[2]


class GatewaySettings(BaseModel):
    name: str = "AegisGate"
    mode: Literal["demo", "gemini", "openai", "ollama"] = "demo"
    default_model: str = "gemini-2.5-flash"
    guard_model: str = "gemini-2.5-flash"
    upstream_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai"


class PIIShieldSettings(BaseModel):
    enabled: bool = True
    unmask_response: bool = True
    detectors: list[str] = Field(
        default_factory=lambda: ["email", "phone_lk", "nic_lk", "credit_card", "api_key"]
    )


class InjectionGuardSettings(BaseModel):
    enabled: bool = True
    block_threshold: float = 0.70
    check_tool_outputs: bool = True
    semantic_llm_guard: bool = False
    languages: list[str] = Field(
        default_factory=lambda: ["en", "si_singlish", "ta_tanglish", "hi_hinglish"]
    )


class LoopAndBudgetSettings(BaseModel):
    enabled: bool = True
    max_identical_tool_calls: int = 3
    max_tool_calls_per_session: int = 12
    max_tokens_per_request: int = 8192
    max_cost_usd_per_session: float = 0.50


class ToolRule(BaseModel):
    name: str
    risk: Literal["low", "medium", "high", "critical"] = "low"
    action: Literal["allow", "require_approval", "block"] = "allow"
    reason: str = ""
    scan_output_for_injection: bool = False


class ToolPoliciesSettings(BaseModel):
    default_action: Literal["allow", "require_approval", "block"] = "allow"
    rules: list[ToolRule] = Field(default_factory=list)


class SemanticCacheSettings(BaseModel):
    enabled: bool = True
    similarity_threshold: float = 0.80
    ttl_seconds: int = 3600


class SmartRouterSettings(BaseModel):
    enabled: bool = True
    fast_model: str = "gemini-2.5-flash-lite"
    pro_model: str = "gemini-2.5-pro"
    complexity_threshold: float = 0.55


class FirewallConfig(BaseModel):
    version: str = "1.0"
    gateway: GatewaySettings = Field(default_factory=GatewaySettings)
    semantic_cache: SemanticCacheSettings = Field(default_factory=SemanticCacheSettings)
    smart_router: SmartRouterSettings = Field(default_factory=SmartRouterSettings)
    pii_shield: PIIShieldSettings = Field(default_factory=PIIShieldSettings)
    injection_guard: InjectionGuardSettings = Field(default_factory=InjectionGuardSettings)
    loop_and_budget_guard: LoopAndBudgetSettings = Field(default_factory=LoopAndBudgetSettings)
    tool_policies: ToolPoliciesSettings = Field(default_factory=ToolPoliciesSettings)


def load_firewall_config(policy_path: str | Path | None = None) -> FirewallConfig:
    """Load firewall.yaml and apply environment overrides."""
    path = Path(policy_path or os.getenv("AEGIS_POLICY_PATH", ROOT_DIR / "firewall.yaml"))
    if not path.is_absolute():
        path = ROOT_DIR / path

    raw: dict = {}
    if path.exists():
        with path.open("r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}

    config = FirewallConfig.model_validate(raw)

    env_mode = os.getenv("AEGIS_MODE")
    if env_mode in ("demo", "gemini", "openai", "ollama"):
        config.gateway.mode = env_mode  # type: ignore[assignment]

    env_upstream = os.getenv("UPSTREAM_BASE_URL")
    if env_upstream:
        config.gateway.upstream_base_url = env_upstream

    return config


def get_db_path() -> Path:
    raw_path = os.getenv("AEGIS_DB_PATH", str(ROOT_DIR / "backend" / "data" / "aegisgate.db"))
    path = Path(raw_path)
    if not path.is_absolute():
        path = ROOT_DIR / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path
