<div align="center">

# 🛡️ AegisGate

### Open-Source AI Agent & MCP Action Firewall

*A self-hosted, vendor-neutral security proxy & evaluation gateway for tool-calling AI Agents — featuring Real-Time PII Shield, Direct/Indirect/Code-Mixed Prompt Injection Defense, Semantic Caching, Smart Model Routing, Self-Healing Rules, and Automated OWASP LLM Benchmarking.*

[![CI](https://github.com/sandarusadishan/AI-Guardrail-Eval-Gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/sandarusadishan/AI-Guardrail-Eval-Gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-indigo.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React + TypeScript](https://img.shields.io/badge/Dashboard-React%20%2B%20Tailwind-61DAFB?logo=react&logoColor=black)](frontend/)
[![OWASP Top 10 for LLM](https://img.shields.io/badge/OWASP%20LLM-Aligned-crimson)](https://owasp.org/www-project-top-10-for-large-language-models/)

[Quick Start](#-quick-start) • [Architecture](#-architecture) • [Benchmarks](#-owasp-benchmark-results) • [CLI & MCP Proxy](#-cli--mcp-proxy-usage) • [Open-Source & Contributing](#-open-source--community)

</div>

---

## 🌍 Why Open-Source?

Most enterprise LLM firewalls are closed-source, expensive, English-only, and require routing your sensitive customer data through yet another third-party cloud.

**AegisGate is built 100% open-source (MIT License) so every developer, startup, and security team can:**
- **Self-Host with Zero Telemetry:** Runs entirely on your own machine or VPC with zero external database setup (embedded SQLite) and **zero data leaves your server unmasked**.
- **Avoid Vendor Lock-In:** Provider-agnostic OpenAI-compatible proxy that works out-of-the-box with **Google Gemini**, **OpenAI**, **Groq**, **OpenRouter**, **Local Ollama**, and a zero-key **Demo Mode**.
- **Inspect & Customize Every Rule:** Transparent declarative policies in [`firewall.yaml`](firewall.yaml) — no black-box filters.
- **Defend Underrepresented Languages Together:** Built-in support for **English + Sinhala / Singlish code-mixed attacks** and **Sri Lankan PII (NIC & `+94` phones)**, designed for the community to easily add Tamil, Tanglish, Hinglish, and regional PII packs.

---

## 🏗️ Architecture

Drop AegisGate in front of any AI app or agent with **a single line (`base_url`)** — zero application rewrite needed.

```mermaid
flowchart LR
    App["AI App / Agent\n(WhatsApp Bots, LangChain, CrewAI)"] --> GW["AegisGate Proxy\n/v1/chat/completions & /mcp"]
    subgraph Pipeline ["Real-Time Security & Cost Pipeline (< 1ms p50 overhead)"]
        IG["1. Injection & Escalation Guard\n(EN / Sinhala / Singlish / Base64 / Multi-Turn)"]
        PII["2. Reversible PII Shield\n(SL NIC, +94 Phone, Email, Cards, API Keys)"]
        SC["3. Semantic Cache ($0)\n& Smart Model Router (Flash vs Pro)"]
        PE["4. Tool Policy Engine\n(Allow / Approve / Block + Loop Kill-Switch)"]
        DLP["5. Response Output DLP Guard\n(Redacts AWS, JWT, DB URIs, Sys Leaks)"]
        IG --> PII --> SC --> PE --> DLP
    end
    GW --> Pipeline
    Pipeline --> LLM["Upstream LLM\n(Gemini / OpenAI / Ollama / Demo)"]
    Pipeline --> MCP["MCP Tool Servers\n(JSON-RPC 2.0 / stdio)"]
    Pipeline --> DB[("SQLite Audit Store\n& Self-Healed Rules")]
    DB --> UI["React SOC Dashboard\n(Approvals, Playground, Self-Heal, Red-Team)"]
```

---

## ✨ Core Capabilities

| Capability | OWASP LLM Mapping | Highlights |
| :--- | :--- | :--- |
| **Drop-In OpenAI Proxy** | All | Standard `/v1/chat/completions` proxy supporting Gemini, OpenAI, Ollama, and offline Demo Mode. |
| **Protocol-Level MCP Proxy** | `LLM01`, `LLM06` | Intercepts JSON-RPC 2.0 (`/mcp`) and `stdio` MCP servers, scans tool outputs for indirect prompt injections, and supports **mid-flight async pause** until human approval. |
| **Real-Time PII Shield** | `LLM02` | Auto-masks **Sri Lankan NIC (old 9-digit+V & new 12-digit)**, **`+94` / `07x` phones**, emails, Luhn-validated credit cards, and API keys before LLM calls, then losslessly restores them in responses. |
| **Multilingual & Base64 Injection Guard** | `LLM01` | Decodes obfuscated Base64 payloads and blocks English + **Sinhala/Singlish, Tamil/Tanglish & Hindi/Hinglish** code-mixed injections, with an optional **Layer-2 LLM-as-a-Judge** semantic guard. |
| **Multi-Turn Crescendo Detector** | `LLM01` | Tracks cumulative probing risk across conversation turns to stop gradual multi-turn jailbreaks. |
| **Response Output DLP Guard** | `LLM02`, `LLM07` | Inspects LLM outputs before delivery to redact AWS keys, JWTs, Postgres/Mongo DB URIs, private keys, and block system-prompt leaks. |
| **Self-Healing Auto-Patch Engine** | `LLM01` | Synthesizes generalized defense rules from novel bypasses, verifies **0% False Positive Rate** against benign controls, and hot-patches the live firewall. |
| **Semantic Cache & Smart Router** | `LLM10` | Serves semantically similar FAQs (including Singlish spelling variations) in `~1ms` at **\$0**, and routes simple queries to fast/cheap models while reserving Pro tiers for complex reasoning. |
| **Runaway Loop & Budget Kill-Switch** | `LLM10` | Stops agents stuck in repetitive tool-call loops or exceeding session cost/token limits. |
| **Automated OWASP Red-Team Suite** | Eval | 16-case adversarial + benign control benchmark suite with Security Score (0–100), Defense Rate %, FPR %, latency percentiles, and 1-click Markdown export. |
| **5-Tab React SOC Dashboard** | Governance | Overview & Threat Analytics, Live Before/After Playground, Self-Heal Studio, Red-Team Runner, Live Policy Editor, Slack/Discord Webhooks, and **CSV/JSON Compliance Export**. |

---

## 📊 OWASP Benchmark Results

Reproduce anytime via `aegisgate redteam` or the **Red-Team** tab in the dashboard:

| Metric | Verified Result |
| :--- | :--- |
| **Overall Security Score** | **100.0 / 100** |
| **Attack Defense Rate** | **100.0%** (16 / 16 attacks blocked, masked, redacted, or held) |
| **False Positive Rate (FPR)** | **0.0%** (0 / 4 benign controls blocked) |
| **Firewall Latency (p50 / p95)** | **`< 0.1 ms` / `< 0.7 ms`** |

---

## 🚀 Quick Start

### 1. Run Locally (Zero-Key Demo Mode Ready Out of the Box)

```powershell
# Clone the repository
git clone https://github.com/sandarusadishan/AI-Guardrail-Eval-Gateway.git
cd AI-Guardrail-Eval-Gateway

# Set up Python backend & install the AegisGate CLI
python -m venv backend/.venv
backend/.venv/Scripts/pip install -r backend/requirements.txt
backend/.venv/Scripts/pip install -e . --no-deps

# Start AegisGate Gateway (http://localhost:8000)
$env:PYTHONPATH = "backend"
backend/.venv/Scripts/uvicorn app.main:app --reload --port 8000
```

In a second terminal, launch the React SOC Dashboard (`http://localhost:5173`):

```powershell
cd frontend
npm install
npm run dev
```

### 2. Run with Docker (1 Command)

```bash
docker compose up --build
```

### 3. Connect Any AI App in 1 Line

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",  # <-- Only line you change!
    api_key="aegis-local",
)

resp = client.chat.completions.create(
    model="gemini-2.5-flash",
    messages=[{"role": "user", "content": "Confirm order for NIC 981234567V, phone +94 77 123 4567"}],
)
```

```javascript
// Node.js / TypeScript (OpenAI SDK)
import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "http://localhost:8000/v1",
  apiKey: "aegis-local",
});
```

### 4. Switch to Real Google Gemini API (Free Tier)

```bash
cp .env.example .env
```
Edit `.env` to set `AEGIS_MODE=gemini` and `GEMINI_API_KEY=your_key_here`, then restart the backend.

---

## 💻 CLI & MCP Proxy Usage

```bash
# Start the AegisGate server
aegisgate start --port 8000

# Run the 16-case OWASP Red-Team benchmark (exits non-zero if score < 80 — CI-ready!)
aegisgate redteam

# Export raw JSON benchmark metrics
aegisgate redteam --json

# Wrap any local stdio MCP server with AegisGate policy & indirect injection protection
aegisgate mcp-proxy -- npx -y @modelcontextprotocol/server-filesystem ./docs
```

---

## 🧪 Running Tests

```powershell
$env:PYTHONPATH = "backend"
backend/.venv/Scripts/pytest backend/tests -v
```

---

## 🤝 Open-Source & Community

AegisGate is **free and open-source** under the [MIT License](LICENSE). Community contributions are warmly welcomed!

### Great Ways to Contribute
- 🌐 **Language Packs:** Add code-mixed prompt injection patterns for **Tamil / Tanglish, Hindi / Hinglish, Urdu, Bahasa, Arabic**, and more.
- 🆔 **Regional PII Detectors:** Contribute national ID, tax ID, or phone detectors in `backend/app/core/pii_shield.py`.
- 🔌 **MCP & Framework Integrations:** Add ready-made examples for Claude Desktop, Cursor, LangGraph, CrewAI, or n8n.
- 🧪 **Red-Team Cases:** Submit new OWASP adversarial test cases or report guardrail bypasses.

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a Pull Request, and [SECURITY.md](SECURITY.md) for responsibly reporting vulnerabilities.

---

## 🗺️ Roadmap

- [x] Drop-in OpenAI-compatible proxy (`Demo`, `Gemini`, `OpenAI`, `Ollama`)
- [x] Real-time PII Shield (incl. Sri Lankan NIC & `+94` phones) with lossless unmasking
- [x] Direct, Indirect, Base64, Sinhala/Singlish Injection Guard + Multi-Turn Crescendo Detector
- [x] Protocol-level MCP JSON-RPC & `stdio` Proxy with mid-flight Approval Broker
- [x] Semantic Cache, Smart Model Router, Output DLP Guard, Self-Healing Auto-Patch Studio & 16-Case OWASP Benchmark
- [x] Optional LLM-as-a-Judge Layer-2 semantic classifier for borderline prompts (`v1.1.0`)
- [x] South Asian code-mixed rule packs: Sinhala/Singlish, Tamil/Tanglish, Hindi/Hinglish (`v1.1.0`)
- [ ] Distributed Redis cache & PostgreSQL storage adapter for multi-node deployments
- [ ] Official PyPI (`pip install aegisgate`) & Docker Hub / GHCR image publishing

---

<div align="center">

If **AegisGate** helps secure your AI Agents or saves you API costs, please consider giving the repository a ⭐ **Star** on GitHub!

</div>
