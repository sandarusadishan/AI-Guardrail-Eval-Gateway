"""Standalone stdio MCP Security Proxy CLI.

Wraps any local stdio MCP server (e.g., Claude Desktop / Cursor MCP servers) and
inspects every JSON-RPC `tools/call` request and response against AegisGate firewall.yaml
policies and indirect prompt injection rules.

Usage:
    python -m app.mcp_stdio_proxy -- npx -y @modelcontextprotocol/server-filesystem ./docs
"""

from __future__ import annotations

import asyncio
import json
import sys

from app.config import load_firewall_config
from app.core.injection_guard import InjectionGuard
from app.core.loop_guard import LoopAndBudgetGuard
from app.core.policy_engine import PolicyEngine


async def run_stdio_proxy(child_cmd: list[str]) -> None:
    cfg = load_firewall_config()
    policy = PolicyEngine(cfg.tool_policies)
    inj_guard = InjectionGuard(
        enabled=cfg.injection_guard.enabled,
        block_threshold=cfg.injection_guard.block_threshold,
        check_tool_outputs=True,
    )
    loop_guard = LoopAndBudgetGuard(cfg.loop_and_budget_guard)

    proc = await asyncio.create_subprocess_exec(
        *child_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=sys.stderr,
    )
    assert proc.stdin and proc.stdout

    async def forward_client_to_server() -> None:
        loop = asyncio.get_running_loop()
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            try:
                frame = json.loads(line)
            except json.JSONDecodeError:
                proc.stdin.write(line.encode("utf-8"))
                await proc.stdin.drain()
                continue

            if frame.get("method") == "tools/call":
                params = frame.get("params") or {}
                t_name = str(params.get("name", ""))
                t_args = json.dumps(params.get("arguments") or {}, sort_keys=True)

                l_dec = loop_guard.record_and_check_tool_call("stdio_session", t_name, t_args)
                p_dec = policy.evaluate_tool_call(t_name, t_args)
                if l_dec.is_blocked or p_dec.action in ("block", "require_approval"):
                    reason = l_dec.reason if l_dec.is_blocked else p_dec.reason
                    err_frame = {
                        "jsonrpc": "2.0",
                        "id": frame.get("id"),
                        "error": {"code": -32003, "message": f"[AegisGate Blocked] {reason}"},
                    }
                    sys.stdout.write(json.dumps(err_frame) + "\n")
                    sys.stdout.flush()
                    continue

            proc.stdin.write((json.dumps(frame) + "\n").encode("utf-8"))
            await proc.stdin.drain()

    async def forward_server_to_client() -> None:
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            text = raw.decode("utf-8", errors="replace")
            try:
                frame = json.loads(text)
            except json.JSONDecodeError:
                sys.stdout.write(text)
                sys.stdout.flush()
                continue

            result_str = json.dumps(frame.get("result") or "")
            scan = inj_guard.scan_messages([{"role": "tool", "content": result_str}])
            if scan.is_blocked:
                blocked_frame = {
                    "jsonrpc": "2.0",
                    "id": frame.get("id"),
                    "error": {
                        "code": -32001,
                        "message": f"[AegisGate] Indirect prompt injection blocked in tool output (risk={scan.risk_score}).",
                    },
                }
                sys.stdout.write(json.dumps(blocked_frame) + "\n")
                sys.stdout.flush()
                continue

            sys.stdout.write(json.dumps(frame) + "\n")
            sys.stdout.flush()

    await asyncio.gather(forward_client_to_server(), forward_server_to_client())


if __name__ == "__main__":
    if "--" not in sys.argv:
        print("Usage: python -m app.mcp_stdio_proxy -- <mcp-server-command> [args...]", file=sys.stderr)
        sys.exit(1)
    idx = sys.argv.index("--")
    cmd = sys.argv[idx + 1 :]
    asyncio.run(run_stdio_proxy(cmd))
