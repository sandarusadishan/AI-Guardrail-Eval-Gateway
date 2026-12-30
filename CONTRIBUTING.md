# Contributing to AegisGate

Thank you for considering contributing to **AegisGate**! We welcome contributions of all kinds: new OWASP guardrail rules, multilingual code-mixed injection patterns (Sinhala, Tamil, Hinglish, Tanglish, etc.), MCP server connectors, PII detectors, and dashboard improvements.

## Ways to Contribute

1. **Add Multilingual Guardrail Rules** — Expand `backend/app/core/injection_guard.py` with new direct/indirect injection patterns and add corresponding test cases in `backend/app/redteam/runner.py`.
2. **Add Regional PII Detectors** — Extend `backend/app/core/pii_shield.py` with national ID, phone, or tax ID detectors for other regions.
3. **Improve Semantic Caching & Routing** — Plug in embedding models or lightweight classifiers while keeping `<15ms` proxy overhead.
4. **Report Bypasses or False Positives** — Open a GitHub Issue using our templates.

## Local Development Setup

```bash
# 1. Clone and install backend
python -m venv backend/.venv
backend/.venv/Scripts/activate   # Windows (or: source backend/.venv/bin/activate)
pip install -r backend/requirements.txt

# 2. Run automated security tests (must pass 100%)
PYTHONPATH=backend pytest backend/tests -v

# 3. Install & build frontend dashboard
cd frontend
npm install
npm run build
```

## Pull Request Guidelines

- Keep PRs focused and well-tested.
- Every new injection rule **must** include at least one positive attack test and verify **0% False Positive Rate** against benign control prompts.
- Never commit `.env` files, API keys, or local `.db` files.
- Ensure both `pytest` and `npm run build` pass before opening a PR.
