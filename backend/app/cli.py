"""AegisGate CLI — start the firewall gateway, run OWASP red-team benchmarks, or wrap MCP servers."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

import uvicorn

from app.config import load_firewall_config
from app.core.injection_guard import InjectionGuard
from app.core.pii_shield import PIIShield
from app.core.policy_engine import PolicyEngine
from app.mcp_stdio_proxy import run_stdio_proxy
from app.redteam.runner import run_owasp_benchmark


def main(argv: list[str] | None = None) -> None:
    args_list = argv if argv is not None else sys.argv[1:]

    # Pass-through handling for `aegisgate mcp-proxy -- <command> [args...]`
    if args_list and args_list[0] == "mcp-proxy":
        if "--" not in args_list:
            print("Usage: aegisgate mcp-proxy -- <mcp-server-command> [args...]", file=sys.stderr)
            sys.exit(1)
        idx = args_list.index("--")
        child_cmd = args_list[idx + 1 :]
        if not child_cmd:
            print("Error: missing MCP server command after '--'", file=sys.stderr)
            sys.exit(1)
        asyncio.run(run_stdio_proxy(child_cmd))
        return

    parser = argparse.ArgumentParser(
        prog="aegisgate",
        description="AegisGate — AI Agent & MCP Action Firewall CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start", help="Start the AegisGate FastAPI proxy server")
    p_start.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_start.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    p_start.add_argument("--reload", action="store_true", help="Enable auto-reload for development")

    p_rt = sub.add_parser("redteam", help="Run the 16-case OWASP LLM Red-Team benchmark suite")
    p_rt.add_argument("--json", action="store_true", dest="as_json", help="Print raw JSON output")
    p_rt.add_argument("--policy", default=None, help="Optional path to custom firewall.yaml")

    parsed = parser.parse_args(args_list)

    if parsed.command == "start":
        uvicorn.run("app.main:app", host=parsed.host, port=parsed.port, reload=parsed.reload)
        return

    if parsed.command == "redteam":
        cfg = load_firewall_config(parsed.policy)
        report = run_owasp_benchmark(
            injection_guard=InjectionGuard(
                enabled=cfg.injection_guard.enabled,
                block_threshold=cfg.injection_guard.block_threshold,
                check_tool_outputs=cfg.injection_guard.check_tool_outputs,
            ),
            policy_engine=PolicyEngine(cfg.tool_policies),
            pii_shield=PIIShield(
                enabled=cfg.pii_shield.enabled,
                detectors=cfg.pii_shield.detectors,
            ),
        )
        if parsed.as_json:
            print(json.dumps(report, indent=2))
        else:
            print(report["markdown_report"])
        sys.exit(0 if report["security_score"] >= 80.0 else 1)


if __name__ == "__main__":
    main()
