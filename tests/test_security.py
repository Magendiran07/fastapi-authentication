from app.utils.hashing import hash_password, verify_password
from app.utils.jwt import create_access_token, create_refresh_token, decode_access_token, decode_refresh_token


def test_password_hash_and_verify():
    hashed = hash_password("Secure@123")
    assert verify_password("Secure@123", hashed)
    assert not verify_password("Wrong@123", hashed)


def test_access_token_payload():
    token = create_access_token(user_id=1, roles=["admin"])
    payload = decode_access_token(token)
    assert payload["sub"] == "1"
    assert "admin" in payload["roles"]


def test_refresh_token_payload():
    token = create_refresh_token(user_id=42)
    payload = decode_refresh_token(token)
    assert payload["sub"] == "42"
    assert payload["type"] == "refresh"


def test_invalid_token_returns_none():
    assert decode_access_token("bad.token") is None
    assert decode_refresh_token("bad.token") is None
