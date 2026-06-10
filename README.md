# QA Security Testing Suite

[![Security Tests](https://img.shields.io/github/actions/workflow/status/jai-qa/qa-security-testing/security-tests.yml?branch=main&style=flat-square&label=Security%20Tests)](https://github.com/jai-qa/qa-security-testing/actions/workflows/security-tests.yml)

Python-based security test suite targeting [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), an intentionally vulnerable web application built for security education. Tests probe for OWASP Top 10 vulnerabilities using the `requests` library, report findings with PASS/VULNERABILITY FOUND labels, and run automatically in CI via GitHub Actions. Automated DAST scanning via OWASP ZAP is also included.

---

## OWASP Top 10 Coverage

| ID | Vulnerability | Test File | Status |
|---|---|---|---|
| A01:2021 | Broken Access Control | test_idor.py | Covered |
| A02:2021 | Cryptographic Failures | test_sensitive_data.py | Covered |
| A03:2021 | Injection (SQLi) | test_sqli.py | Covered |
| A04:2021 | Insecure Design | — | Not covered |
| A05:2021 | Security Misconfiguration | zap-scripts/zap-scan.py | Partial (ZAP) |
| A06:2021 | Vulnerable & Outdated Components | — | Not covered |
| A07:2021 | Identification & Auth Failures | test_auth.py | Covered |
| A08:2021 | Software & Data Integrity Failures | — | Not covered |
| A09:2021 | Security Logging & Monitoring Failures | — | Not covered |
| A10:2021 | Server-Side Request Forgery | — | Not covered |
| — | Cross-Site Scripting (XSS) | test_xss.py | Covered |

---

## Run Locally

### 1. Start Juice Shop

```bash
docker run -d -p 3000:3000 bkimminich/juice-shop
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run all security tests

```bash
pytest tests/ -v
```

---

## Run ZAP DAST Scan

### 1. Start OWASP ZAP in daemon mode

```bash
docker run -d -p 8080:8080 ghcr.io/zaproxy/zaproxy:stable \
  zap.sh -daemon -host 0.0.0.0 -port 8080 \
  -config api.key=your-api-key
```

### 2. Run the scan script

```bash
export ZAP_API_KEY=your-api-key
python zap-scripts/zap-scan.py
```

Report is saved to `docs/reports/zap-report.html`. See `docs/reports/sample-zap-summary.md` for an example output.

---

## Ethical Testing Disclaimer

> All tests in this repository target [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), an intentionally vulnerable application designed exclusively for security training and education.
>
> **Do not** run these scripts against any system you do not own or have explicit written authorisation to test. Unauthorised security testing is illegal under the Computer Fraud and Abuse Act (US), the Computer Misuse Act (UK), and equivalent laws in most jurisdictions.
>
> These scripts are provided for **educational and portfolio purposes only**.

---

## Folder Structure

```
03-qa-security-testing/
├── .github/
│   └── workflows/
│       └── security-tests.yml     # CI pipeline — runs pytest against Juice Shop service
├── docs/
│   └── reports/
│       └── sample-zap-summary.md  # Sample ZAP scan output
├── tests/
│   ├── conftest.py                # Shared config, login helper, pytest fixtures
│   ├── test_sqli.py               # A03 — SQL Injection
│   ├── test_xss.py                # A03 — Cross-Site Scripting
│   ├── test_auth.py               # A07 — Auth failures, rate limiting
│   ├── test_idor.py               # A01 — Insecure Direct Object Reference
│   └── test_sensitive_data.py     # A02 — Sensitive data exposure
├── zap-scripts/
│   └── zap-scan.py                # OWASP ZAP spider + active scan + HTML report
├── requirements.txt
└── README.md
```
