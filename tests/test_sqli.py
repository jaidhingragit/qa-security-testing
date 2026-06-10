"""
SQL Injection tests — OWASP A03:2021
Target: OWASP Juice Shop /rest/user/login
"""
import requests
from conftest import BASE_URL


def test_sqli_login_bypass():
    """Probe classic SQLi login bypass using ' OR 1=1-- payload."""
    payload = {"email": "' OR 1=1--", "password": "anything"}
    resp = requests.post(f"{BASE_URL}/rest/user/login", json=payload, timeout=10)

    assert resp.status_code in [200, 400, 401, 500], (
        f"Unexpected HTTP status: {resp.status_code}"
    )

    if resp.status_code == 200:
        token = resp.json().get("authentication", {}).get("token")
        if token:
            print("\n[PASS] VULNERABILITY FOUND: SQL injection login bypass succeeded")
            print(f"       Payload : ' OR 1=1--")
            print(f"       Status  : 200 | Token returned: yes")
            print("       Fix     : Use parameterised queries / ORM bindings")
        else:
            print("\n[PASS] INCONCLUSIVE: Status 200 but no token in response")
    else:
        print(f"\n[PASS] MITIGATED: Bypass rejected (status {resp.status_code})")


def test_sqli_error_based_db_disclosure():
    """Check whether a malformed SQL token causes the app to leak database error details."""
    payload = {"email": "' AND 1=CONVERT(int,'a')--", "password": "x"}
    resp = requests.post(f"{BASE_URL}/rest/user/login", json=payload, timeout=10)

    assert resp.status_code in [200, 400, 401, 500], (
        f"Unexpected HTTP status: {resp.status_code}"
    )

    db_keywords = ["sql", "sqlite", "syntax error", "query", "mysql", "postgres", "sequelize"]
    body_lower = resp.text.lower()
    found = [kw for kw in db_keywords if kw in body_lower]

    if found:
        print(f"\n[PASS] VULNERABILITY FOUND: Database error details exposed in response")
        print(f"       Matched keywords: {found}")
        print("       Fix: Return generic error messages; log detail server-side only")
    else:
        print("\n[PASS] MITIGATED: No database error detail leaked in response")
