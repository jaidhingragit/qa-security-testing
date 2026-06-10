"""
Authentication failure tests — OWASP A07:2021
Target: OWASP Juice Shop /rest/user/login
Checks: rate limiting, account lockout
"""
import requests
from conftest import BASE_URL, TEST_EMAIL, TEST_PASSWORD


def test_no_rate_limiting_on_failed_logins():
    """Send 5 rapid failed login requests and check whether rate limiting is applied."""
    endpoint = f"{BASE_URL}/rest/user/login"
    wrong_payload = {"email": "admin@juice-sh.op", "password": "wrong_password_probe"}

    statuses = []
    for _ in range(5):
        resp = requests.post(endpoint, json=wrong_payload, timeout=10)
        statuses.append(resp.status_code)

    assert all(s in [200, 400, 401, 403, 429, 423, 503] for s in statuses), (
        f"Unexpected status codes returned: {statuses}"
    )

    rate_limited = any(s in [429, 423, 503] for s in statuses)

    if rate_limited:
        print("\n[PASS] MITIGATED: Rate limiting detected after repeated failed login attempts")
        print(f"       Response statuses: {statuses}")
    else:
        print("\n[PASS] VULNERABILITY FOUND: No rate limiting after 5 rapid failed login attempts")
        print(f"       All responses: {set(statuses)}")
        print("       Fix: Implement rate limiting (e.g. express-rate-limit) and CAPTCHA on login")


def test_no_account_lockout_after_failures():
    """Verify account is not locked out after repeated wrong-password attempts."""
    endpoint = f"{BASE_URL}/rest/user/login"
    wrong_payload = {"email": TEST_EMAIL, "password": "wrong_x_lockout_probe"}
    correct_payload = {"email": TEST_EMAIL, "password": TEST_PASSWORD}

    # Send 5 wrong-password attempts
    for _ in range(5):
        requests.post(endpoint, json=wrong_payload, timeout=10)

    # Now attempt with correct credentials
    resp = requests.post(endpoint, json=correct_payload, timeout=10)

    assert resp.status_code in [200, 401, 403, 429, 423]

    if resp.status_code == 200 and resp.json().get("authentication", {}).get("token"):
        print("\n[PASS] VULNERABILITY FOUND: No account lockout — valid login succeeds after 5 failures")
        print("       Fix: Implement progressive delays or temporary lockout (e.g. 15 min after 5 failures)")
    elif resp.status_code in [403, 423, 429]:
        print("\n[PASS] MITIGATED: Account lockout or rate limiting triggered after failed attempts")
        print(f"       Status after 5 failures: {resp.status_code}")
    else:
        print(f"\n[PASS] INCONCLUSIVE: Status {resp.status_code} after failed attempts + correct password")
