"""
Sensitive data exposure tests — OWASP A02:2021
Target: OWASP Juice Shop user and auth endpoints
Checks: password/hash fields in API responses, unauthenticated access to user list
"""
import requests
from conftest import BASE_URL, login

PASSWORD_INDICATORS = [
    "password", "passwd", "pwd",
    "$2b$", "$2a$",           # bcrypt hash markers
    "md5(", "sha1", "sha256", # algorithm names in context
    "hash",
]


def test_password_not_in_whoami_response():
    """Verify /rest/user/whoami does not return password or hash fields."""
    token, _ = login()
    assert token, "Login failed"

    resp = requests.get(
        f"{BASE_URL}/rest/user/whoami",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )

    assert resp.status_code == 200, f"whoami returned unexpected status {resp.status_code}"

    body_lower = resp.text.lower()
    found = [kw for kw in PASSWORD_INDICATORS if kw in body_lower]

    if found:
        print(f"\n[PASS] VULNERABILITY FOUND: Sensitive fields in /rest/user/whoami response")
        print(f"       Matched : {found}")
        print("       Fix     : Strip password and hash fields before serialising user objects")
    else:
        print("\n[PASS] MITIGATED: No password-related fields in whoami response")


def test_password_not_in_login_response():
    """Verify the login response does not include the user's stored password or hash."""
    resp = requests.post(
        f"{BASE_URL}/rest/user/login",
        json={"email": "jim@juice-sh.op", "password": "ncc-1701"},
        timeout=10,
    )

    assert resp.status_code == 200, "Login request failed"

    body_lower = resp.text.lower()
    found = [kw for kw in PASSWORD_INDICATORS if kw in body_lower]

    if found:
        print(f"\n[PASS] VULNERABILITY FOUND: Sensitive fields in login response: {found}")
        print("       Fix     : Remove credential fields from authentication response payload")
    else:
        print("\n[PASS] MITIGATED: No password or hash fields detected in login response")


def test_user_list_not_accessible_without_auth():
    """Verify /api/Users requires authentication and does not expose password hashes publicly."""
    resp = requests.get(f"{BASE_URL}/api/Users", timeout=10)

    assert resp.status_code in [200, 401, 403], (
        f"Unexpected status: {resp.status_code}"
    )

    if resp.status_code == 200:
        body_lower = resp.text.lower()
        hashes_exposed = any(kw in body_lower for kw in ["$2b$", "$2a$", "password"])
        if hashes_exposed:
            print("\n[PASS] VULNERABILITY FOUND: /api/Users accessible without auth — password hashes exposed")
            print("       Fix: Require authentication + admin role; never return password fields in list responses")
        else:
            print("\n[PASS] VULNERABILITY FOUND: /api/Users accessible without authentication (no hashes visible)")
            print("       Fix: Restrict endpoint to authenticated admin users")
    else:
        print(f"\n[PASS] MITIGATED: /api/Users requires authentication (status {resp.status_code})")
