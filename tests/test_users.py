LOGIN_URL = "/auth/login"
VALID_USER = {"email": "test@example.com", "password": "Secure@123"}


def _auth_headers(client):
    r = client.post(LOGIN_URL, json=VALID_USER)
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


# ── Profile ───────────────────────────────────────────────────────────────────
def test_get_profile(client):
    r = client.get("/users/me", headers=_auth_headers(client))
    assert r.status_code == 200
    assert r.json()["email"] == VALID_USER["email"]


def test_update_profile(client):
    r = client.patch("/users/me", json={"full_name": "Updated Name"}, headers=_auth_headers(client))
    assert r.status_code == 200
    assert r.json()["full_name"] == "Updated Name"


def test_change_password(client):
    headers = _auth_headers(client)
    r = client.post(
        "/users/me/change-password",
        json={"current_password": "Secure@123", "new_password": "NewSecure@456"},
        headers=headers,
    )
    assert r.status_code == 200

    # Restore original password
    new_headers = {"Authorization": f"Bearer {client.post(LOGIN_URL, json={**VALID_USER, 'password': 'NewSecure@456'}).json()['access_token']}"}
    client.post(
        "/users/me/change-password",
        json={"current_password": "NewSecure@456", "new_password": "Secure@123"},
        headers=new_headers,
    )


def test_change_password_wrong_current(client):
    r = client.post(
        "/users/me/change-password",
        json={"current_password": "WrongPass@1", "new_password": "NewSecure@456"},
        headers=_auth_headers(client),
    )
    assert r.status_code == 400


def test_login_history(client):
    r = client.get("/users/me/login-history", headers=_auth_headers(client))
    assert r.status_code == 200
    assert isinstance(r.json(), list)
