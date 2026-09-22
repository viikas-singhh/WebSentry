"""
Unit tests for evidence sanitizer.
"""

from app.core.sanitizer import mask_cookie_value, sanitize_headers, sanitize_text


def test_mask_cookie_value():
    raw = "session_id=super_secret_jwt_token_12345; Secure; HttpOnly; SameSite=Lax"
    masked = mask_cookie_value(raw)
    assert "super_secret_jwt_token_12345" not in masked
    assert "session_id=REDACTED***" in masked
    assert "Secure" in masked
    assert "HttpOnly" in masked
    assert "SameSite=Lax" in masked


def test_sanitize_headers():
    headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.secret",
        "Set-Cookie": "auth_token=very_confidential_token; HttpOnly",
        "X-Custom-Secret": "my-secret-key-value",
    }
    sanitized = sanitize_headers(headers)
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in sanitized["Authorization"]
    assert "Bearer REDACTED***" in sanitized["Authorization"]
    assert "very_confidential_token" not in sanitized["Set-Cookie"]
    assert "auth_token=REDACTED***; HttpOnly" in sanitized["Set-Cookie"]
    assert sanitized["X-Custom-Secret"] == "REDACTED***"
    assert sanitized["Content-Type"] == "application/json"


def test_sanitize_text():
    env_content = """
    APP_NAME=Secora
    DB_PASSWORD=SuperSecretPassWord123!
    API_KEY=sk_live_abcdef123456789
    AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
    """
    sanitized = sanitize_text(env_content)
    assert "SuperSecretPassWord123!" not in sanitized
    assert "sk_live_abcdef123456789" not in sanitized
    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in sanitized
    assert "DB_PASSWORD=[REDACTED]" in sanitized
    assert "API_KEY=[REDACTED]" in sanitized
