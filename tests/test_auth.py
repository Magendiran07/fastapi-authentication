import pytest

REGISTER_URL = "/auth/register"
LOGIN_URL = "/auth/login"
REFRESH_URL = "/auth/refresh"
LOGOUT_URL = "/auth/logout"

VALID_USER = {
    "email": "test@example.com",
    "full_name": "Test User",
    "password": "Secure@123",
}


# ── Registration ──────────────────────────────────────────────────────────────
def test_register_success(client):
    r = client.post(REGISTER_URL, json=VALID_USER)
    assert r.status_code == 201
    assert "user_id" in r.json()


def test_register_duplicate_email(client):
    r = client.post(REGISTER_URL, json=VALID_USER)
    assert r.status_code == 409


def test_register_weak_password(client):
    r = client.post(REGISTER_URL, json={**VALID_USER, "email": "weak@example.com", "password": "weak"})
    assert r.status_code == 422


# ── Login ─────────────────────────────────────────────────────────────────────
def test_login_success(client):
    r = client.post(LOGIN_URL, json={"email": VALID_USER["email"], "password": VALID_USER["password"]})
    assert r.status_code == 200
    data = r.json()
    assert "access_token" in data
    assert "refresh_token" in data


def test_login_wrong_password(client):
    r = client.post(LOGIN_URL, json={"email": VALID_USER["email"], "password": "WrongPass@1"})
    assert r.status_code == 401


def test_login_nonexistent_user(client):
    r = client.post(LOGIN_URL, json={"email": "nobody@example.com", "password": "Any@1234"})
    assert r.status_code == 401


# ── Token Refresh ─────────────────────────────────────────────────────────────
def test_refresh_token(client):
    login = client.post(LOGIN_URL, json={"email": VALID_USER["email"], "password": VALID_USER["password"]})
    refresh_token = login.json()["refresh_token"]
    r = client.post(REFRESH_URL, json={"refresh_token": refresh_token})
    assert r.status_code == 200
    assert "access_token" in r.json()


def test_refresh_invalid_token(client):
    r = client.post(REFRESH_URL, json={"refresh_token": "invalid.token.here"})
    assert r.status_code == 401


def test_refresh_reuse_revoked_token(client):
    login = client.post(LOGIN_URL, json={"email": VALID_USER["email"], "password": VALID_USER["password"]})
    refresh_token = login.json()["refresh_token"]
    access_token = login.json()["access_token"]

    # Use refresh once
    client.post(REFRESH_URL, json={"refresh_token": refresh_token})

    # Reuse old refresh token – should fail
    r = client.post(REFRESH_URL, json={"refresh_token": refresh_token})
    assert r.status_code == 401


# ── Logout ────────────────────────────────────────────────────────────────────
def test_logout(client):
    login = client.post(LOGIN_URL, json={"email": VALID_USER["email"], "password": VALID_USER["password"]})
    tokens = login.json()
    r = client.post(
        LOGOUT_URL,
        json={"refresh_token": tokens["refresh_token"]},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert r.status_code == 200


# ── Protected route with invalid token ───────────────────────────────────────
def test_access_with_expired_token(client):
    r = client.get("/users/me", headers={"Authorization": "Bearer expired.token.here"})
    assert r.status_code == 401
