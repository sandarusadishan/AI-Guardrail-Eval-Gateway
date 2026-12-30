# AegisGate — AI Agent & MCP Action Firewall

**AegisGate** is an open-source, drop-in **OpenAI-compatible & MCP (Model Context Protocol) Action Firewall** that protects tool-calling AI Agents in production against **OWASP Top 10 for LLM** threats while cutting LLM API costs via Semantic Caching and Smart Model Routing.

## Key Engineering Highlights

- **Drop-In OpenAI-Compatible Proxy (`/v1/chat/completions`)** — Plug any app (e.g., WhatsApp sales agents, LangChain, CrewAI) into AegisGate by changing **1 line** (`base_url="http://localhost:8000/v1"`). Works with **Gemini API (Free)**, **OpenAI**, **Local Ollama**, and zero-key **Demo Mode**.
- **Protocol-Level MCP Security Proxy (`/mcp` & `mcp_stdio_proxy.py`)** — Intercepts JSON-RPC 2.0 `tools/call` frames, enforces `firewall.yaml` policies, scans tool outputs for **Indirect Prompt Injection**, and supports **mid-flight async pause** (`ApprovalBroker`) until a human approves or rejects in the Dashboard.
- **Real-Time PII Shield (OWASP LLM02)** — Masks **Sri Lankan NIC (old 9-digit+V & new 12-digit)**, **Sri Lankan phones (`+94` / `07x`)**, emails, Luhn-validated credit cards, and API keys before leaving your server, then losslessly restores them in responses.
- **Direct, Indirect, Base64 & Sinhala/Singlish Injection Guard (OWASP LLM01)** — Decodes obfuscated Base64 payloads and detects English + South Asian code-mixed jailbreaks in `<1 ms`.
- **Semantic Cache + Smart Model Router** — Serves semantically similar FAQs (including Singlish spelling variations) in milliseconds at **\$0**, and routes simple queries to fast/cheap tiers while reserving Pro models for complex reasoning.
- **Automated OWASP Red-Team Benchmark Engine** — Runs a 16-case adversarial + benign control suite measuring **Security Score (0–100)**, **Attack Defense Rate %**, **False Positive Rate %**, and **p50 / p95 Latency**, with 1-click Markdown report export.
- **Multi-Tab React SOC Dashboard** — Live Overview & Audit Feed, Interactive Before/After Playground, OWASP Red-Team Benchmarks, Live Policy Editor, and MCP JSON-RPC Tester.

## Quick Start (Local)

### 1. Backend (FastAPI on `http://localhost:8000`)
```powershell
$env:PYTHONPATH = "backend"
backend\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

### 2. Frontend Dashboard (`http://localhost:5173`)
```powershell
cd frontend
npm run dev
```

### 3. Docker (1-Command Launch)
```bash
docker compose up --build
```

### 4. Wrap Any Stdio MCP Server
```powershell
$env:PYTHONPATH = "backend"
backend\.venv\Scripts\python.exe -m app.mcp_stdio_proxy -- npx -y @modelcontextprotocol/server-filesystem ./docs
```

### 5. Run Automated Tests
```powershell
$env:PYTHONPATH = "backend"
backend\.venv\Scripts\pytest.exe backend\tests -v
```
