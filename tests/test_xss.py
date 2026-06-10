"""
Cross-Site Scripting (XSS) tests — OWASP A03:2021
Target: OWASP Juice Shop product reviews and search endpoints
"""
import requests
from conftest import BASE_URL, login

XSS_PAYLOAD = "<script>alert('xss')</script>"


def test_xss_stored_in_product_review():
    """Submit XSS payload as a product review and verify if it is stored or sanitised."""
    token, _ = login()
    assert token, "Login failed — cannot run XSS stored test"

    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.put(
        f"{BASE_URL}/rest/products/1/reviews",
        json={"message": XSS_PAYLOAD, "author": "xss-probe"},
        headers=headers,
        timeout=10,
    )

    assert resp.status_code in [200, 201, 400, 401, 403], (
        f"Unexpected status: {resp.status_code}"
    )

    if resp.status_code in [200, 201]:
        body = resp.text
        if XSS_PAYLOAD in body or "<script>" in body.lower():
            print("\n[PASS] VULNERABILITY FOUND: XSS payload reflected in submission response (Stored XSS)")
            print(f"       Payload : {XSS_PAYLOAD}")
            print("       Fix     : HTML-encode user-supplied content before storing and rendering")
        else:
            print("\n[PASS] Payload submitted (200/201) without immediate reflection")
            print("       Verify by fetching /rest/products/1/reviews to check stored value")
    else:
        print(f"\n[PASS] MITIGATED: Payload rejected (status {resp.status_code})")


def test_xss_reflected_in_search():
    """Send XSS payload via the search query parameter and check for reflection."""
    token, _ = login()
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    resp = requests.get(
        f"{BASE_URL}/rest/products/search",
        params={"q": XSS_PAYLOAD},
        headers=headers,
        timeout=10,
    )

    assert resp.status_code in [200, 400, 401, 403], (
        f"Unexpected status: {resp.status_code}"
    )

    body = resp.text
    if XSS_PAYLOAD in body or "<script>" in body.lower():
        print("\n[PASS] VULNERABILITY FOUND: XSS payload reflected in search response (Reflected XSS)")
        print(f"       Payload : q={XSS_PAYLOAD}")
        print("       Fix     : Encode output; apply Content-Security-Policy header")
    else:
        print("\n[PASS] MITIGATED: XSS payload not reflected in search response")
