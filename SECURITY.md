# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` | Yes |

## Reporting a Vulnerability or Guardrail Bypass

If you discover a security vulnerability in AegisGate itself (e.g., SSRF, auth bypass, SQL injection, or secret leakage) or a critical guardrail bypass:

1. **Do not** publish sensitive exploit details in a public issue before a fix is available.
2. Open a private GitHub Security Advisory on this repository or contact the maintainer directly.
3. Include:
   - A minimal reproducible payload or request.
   - Expected vs. actual firewall behavior.
   - Suggested remediation (if any).

We aim to acknowledge reports within 48 hours and ship verified patches with regression tests in `backend/tests/test_firewall.py`.
