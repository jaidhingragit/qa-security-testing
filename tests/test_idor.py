"""
Insecure Direct Object Reference (IDOR) tests — OWASP A01:2021
Target: OWASP Juice Shop basket and order endpoints
Checks: whether authenticated user can access resources owned by another user
"""
import requests
from conftest import BASE_URL, login


def test_idor_access_another_users_basket():
    """Login as test user, then access basket ID 1 which belongs to a different user."""
    token, user_id = login()
    assert token, "Login failed — cannot proceed with IDOR test (is Juice Shop running?)"

    headers = {"Authorization": f"Bearer {token}"}

    # Basket ID 1 belongs to the first registered user (admin), not our test user
    resp = requests.get(f"{BASE_URL}/rest/basket/1", headers=headers, timeout=10)

    assert resp.status_code in [200, 401, 403], (
        f"Unexpected status: {resp.status_code}"
    )

    if resp.status_code == 200:
        print("\n[PASS] VULNERABILITY FOUND: IDOR on /rest/basket/1")
        print(f"       Authenticated as user ID {user_id} — accessed another user's basket successfully")
        print(f"       Response size: {len(resp.text)} bytes")
        print("       Fix: Verify authenticated user's ID matches basket owner before returning data")
    else:
        print(f"\n[PASS] MITIGATED: Basket access denied (status {resp.status_code})")


def test_idor_basket_id_enumeration():
    """Attempt to enumerate basket IDs 1–5 and detect cross-user access."""
    token, user_id = login()
    assert token, "Login failed — cannot proceed with IDOR test"

    headers = {"Authorization": f"Bearer {token}"}
    accessible = []

    for basket_id in range(1, 6):
        resp = requests.get(f"{BASE_URL}/rest/basket/{basket_id}", headers=headers, timeout=10)
        if resp.status_code == 200:
            accessible.append(basket_id)

    if len(accessible) > 1:
        print(f"\n[PASS] VULNERABILITY FOUND: IDOR — user {user_id} accessed basket IDs: {accessible}")
        print("       Recommendation: Implement ownership validation on all resource endpoints")
    elif len(accessible) == 1:
        print(f"\n[PASS] INFO: Only basket {accessible} accessible — likely own basket, review ownership logic")
    else:
        print("\n[PASS] MITIGATED: No basket access via ID enumeration (all returned 401/403)")
