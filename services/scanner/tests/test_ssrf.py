"""
Unit tests for SSRF Protection and URL validation.
"""

import pytest
from app.core.ssrf import validate_target_url, resolve_and_validate_host


def test_block_loopback_and_private_ips():
    # Loopback
    is_safe, err, _ = validate_target_url("http://127.0.0.1/admin", allow_private=False)
    assert not is_safe
    assert "private" in err.lower() or "prohibited" in err.lower()

    # Private 10.x
    is_safe, err, _ = validate_target_url("http://10.0.0.5:8080/", allow_private=False)
    assert not is_safe

    # Private 192.168.x
    is_safe, err, _ = validate_target_url("https://192.168.1.100/", allow_private=False)
    assert not is_safe

    # AWS/GCP Metadata
    is_safe, err, _ = validate_target_url("http://169.254.169.254/latest/meta-data/", allow_private=False)
    assert not is_safe

    # Localhost hostname
    is_safe, err, _ = validate_target_url("http://localhost:3000/", allow_private=False)
    assert not is_safe


def test_allow_private_in_dev_mode():
    # When explicitly allowed in dev/test, loopback is permitted
    is_safe, _, normalized = validate_target_url("http://127.0.0.1:8000/api", allow_private=True)
    assert is_safe
    assert normalized == "http://127.0.0.1:8000/api"

    # Cloud metadata is still blocked even if allow_private is True
    is_safe, err, _ = validate_target_url("http://169.254.169.254/", allow_private=True)
    assert not is_safe


def test_reject_unsupported_schemes():
    for bad_url in [
        "file:///etc/passwd",
        "ftp://ftp.example.com/",
        "javascript:alert(1)",
        "gopher://example.com:70/",
        "data:text/html,hello",
    ]:
        is_safe, err, _ = validate_target_url(bad_url)
        assert not is_safe
        assert "scheme" in err.lower()


def test_url_normalization():
    is_safe, _, norm = validate_target_url("https://example.com", allow_private=False)
    assert is_safe
    assert norm == "https://example.com/"

    is_safe, _, norm = validate_target_url("https://example.com:443/test?query=1", allow_private=False)
    assert is_safe
    assert norm == "https://example.com/test?query=1"
