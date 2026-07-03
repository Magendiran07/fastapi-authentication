LOGIN_URL = "/auth/login"
VALID_USER = {"email": "test@example.com", "password": "Secure@123"}


def _auth_headers(client):
    r = client.post(LOGIN_URL, json=VALID_USER)
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_admin_route_denied_for_employee(client):
    r = client.get("/admin/dashboard", headers=_auth_headers(client))
    assert r.status_code == 403


def test_reports_denied_for_employee(client):
    r = client.get("/admin/reports", headers=_auth_headers(client))
    assert r.status_code == 403


def test_tasks_allowed_for_employee(client):
    r = client.get("/admin/tasks", headers=_auth_headers(client))
    assert r.status_code == 200


def test_unauthenticated_access(client):
    r = client.get("/admin/dashboard")
    assert r.status_code == 403
