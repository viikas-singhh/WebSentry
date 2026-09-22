"""
Evidence sanitizer for SECORA.
Ensures no sensitive credentials, session tokens, passwords, or API keys are stored or exposed.
"""

import re
from typing import Any, Dict, List, Union


COOKIE_VALUE_PATTERN = re.compile(r'([a-zA-Z0-9_\-\.]+)=([^;,\s]+)')
AUTH_HEADER_PATTERN = re.compile(r'(Bearer|Basic|Token)\s+([^\s]+)', re.IGNORECASE)
ENV_SECRET_PATTERN = re.compile(
    r'(?i)(SECRET|KEY|PASSWORD|PASSWD|TOKEN|AUTH|CREDENTIAL|PRIVATE|DATABASE_URL|API_KEY)\s*[:=]\s*([^\r\n]+)'
)
COMMON_TOKEN_PATTERN = re.compile(
    r'(?i)(eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+)'  # JWT
)


def mask_cookie_value(cookie_str: str) -> str:
    """
    Mask raw cookie values while preserving attribute flags like Secure, HttpOnly, SameSite.
    Example:
      'session_id=12345abcdef; Secure; HttpOnly' -> 'session_id=REDACTED***; Secure; HttpOnly'
    """
    if not cookie_str:
        return ""

    parts = [p.strip() for p in cookie_str.split(";")]
    if not parts:
        return ""

    # The first part is usually name=value
    name_val = parts[0]
    if "=" in name_val:
        name, val = name_val.split("=", 1)
        # Check if attribute name is known cookie flag (rarely first)
        masked_val = "REDACTED***" if len(val) > 0 else ""
        parts[0] = f"{name}={masked_val}"

    return "; ".join(parts)


def sanitize_headers(headers: Union[Dict[str, str], List[tuple]]) -> Dict[str, str]:
    """
    Sanitizes HTTP headers by masking cookies, authorization tokens, and credentials.
    """
    sanitized: Dict[str, str] = {}
    items = headers.items() if isinstance(headers, dict) else headers

    for k, v in items:
        lower_k = str(k).lower()
        v_str = str(v)

        if lower_k in ("authorization", "proxy-authorization"):
            v_str = AUTH_HEADER_PATTERN.sub(r'\1 REDACTED***', v_str)
        elif lower_k in ("set-cookie", "cookie"):
            v_str = mask_cookie_value(v_str)
        elif any(secret_term in lower_k for secret_term in ("secret", "token", "api-key", "apikey")):
            v_str = "REDACTED***"

        sanitized[str(k)] = v_str

    return sanitized


def sanitize_text(text: str) -> str:
    """
    Redacts tokens, JWTs, credentials, and env-style secrets from evidence text.
    """
    if not text:
        return ""

    # Mask JWTs
    text = COMMON_TOKEN_PATTERN.sub("eyJ***[REDACTED_JWT]***", text)

    # Mask env variable secrets
    text = ENV_SECRET_PATTERN.sub(r'\1=[REDACTED]', text)

    # Mask Authorization strings
    text = AUTH_HEADER_PATTERN.sub(r'\1 REDACTED***', text)

    # Truncate overly long evidence to avoid DOS or giant payloads
    if len(text) > 4000:
        text = text[:4000] + "\n... [truncated for size]"

    return text
