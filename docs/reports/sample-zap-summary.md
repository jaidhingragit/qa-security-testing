# Sample ZAP Scan Report — OWASP Juice Shop

> Target: http://localhost:3000 | Scanner: OWASP ZAP 2.14 | Spider URLs: 84 | Duration: ~9 min

## Risk Summary

| Risk Level | Count | Example Alert |
|---|---|---|
| High | 4 | SQL Injection |
| Medium | 9 | Cross-Site Scripting (Reflected) |
| Low | 14 | X-Frame-Options Header Not Set |
| Informational | 8 | Information Disclosure - Suspicious Comments |
| **Total** | **35** | |

## High Risk Findings

| Alert | Affected Endpoint | Evidence |
|---|---|---|
| SQL Injection | POST /rest/user/login | Response differs when `'` injected vs. normal input |
| Cross-Site Scripting (Stored) | PUT /rest/products/1/reviews | `<script>` tag reflected in subsequent GET |
| Exposed File System | GET /ftp | Directory listing returns HTTP 200 |
| Insecure Direct Object Reference | GET /rest/basket/1 | Basket accessible without ownership check |

## Medium Risk Findings

| Alert | Count |
|---|---|
| Cross-Site Scripting (Reflected) | 3 |
| Anti-CSRF Tokens Not Used | 2 |
| Content Security Policy Not Set | 1 |
| Absence of Anti-Clickjacking Header | 1 |
| Weak / Default Credentials Accepted | 2 |

## Low Risk Findings (sample)

| Alert | Count |
|---|---|
| X-Frame-Options Header Not Set | 1 |
| Strict-Transport-Security Header Missing | 1 |
| Cookie Without Secure Flag | 4 |
| Server Banner Disclosure | 2 |

---

> This report was generated against the intentionally vulnerable [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/).
> All findings are expected and by design. Do not run active scans against systems you do not own or have written authorisation to test.
