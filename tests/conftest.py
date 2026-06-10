import requests
import pytest

BASE_URL = "http://localhost:3000"

TEST_EMAIL = "jim@juice-sh.op"
TEST_PASSWORD = "ncc-1701"


def login(email=TEST_EMAIL, password=TEST_PASSWORD):
    """Return (token, user_id) tuple; both None if login fails."""
    resp = requests.post(
        f"{BASE_URL}/rest/user/login",
        json={"email": email, "password": password},
        timeout=10,
    )
    if resp.status_code == 200:
        auth = resp.json().get("authentication", {})
        return auth.get("token"), auth.get("uId")
    return None, None


@pytest.fixture(scope="session")
def base_url():
    return BASE_URL


@pytest.fixture(scope="session")
def auth_token():
    token, _ = login()
    assert token, "Session setup failed: could not log in as test user (is Juice Shop running?)"
    return token


@pytest.fixture(scope="session")
def auth_headers(auth_token):
    return {"Authorization": f"Bearer {auth_token}"}
