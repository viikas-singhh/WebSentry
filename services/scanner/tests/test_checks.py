"""
Unit tests for security checks with mock HTTP responses.
"""

import pytest
from app.core.base_check import TargetContext
from app.core.http_client import SafeResponse
from app.models.schemas import CheckStatus, Severity

from app.checks.check_headers import HeadersCheck
from app.checks.check_cookies import CookiesCheck
from app.checks.check_cors import CorsCheck
from app.checks.check_clickjacking import ClickjackingCheck
from app.checks.check_sensitive_files import SensitiveFilesCheck


class MockHttpClient:
    def __init__(self, responses=None):
        self.responses = responses or {}
        self.default_response = SafeResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            text="<html><body>Hello</body></html>",
            url="https://example.com/",
            elapsed_ms=50,
        )

    async def get(self, url: str, headers=None, **kwargs):
        if url in self.responses:
            return self.responses[url]
        return self.default_response

    async def head(self, url: str, headers=None, **kwargs):
        if url in self.responses:
            return self.responses[url]
        return self.default_response


@pytest.mark.asyncio
async def test_headers_check_missing_csp():
    check = HeadersCheck()
    context = TargetContext.from_url("https://example.com")
    client = MockHttpClient({
        "https://example.com": SafeResponse(
            status_code=200,
            headers={
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin",
                "Permissions-Policy": "camera=()",
                "X-Frame-Options": "DENY",
            },
            text="OK",
            url="https://example.com",
            elapsed_ms=20,
        )
    })

    result = await check.run(context, client)
    # Should flag missing CSP
    csp_findings = [f for f in result.findings if "Content-Security-Policy" in f.title]
    assert len(csp_findings) == 1
    assert csp_findings[0].severity == Severity.MEDIUM


@pytest.mark.asyncio
async def test_cookies_check_sanitization():
    check = CookiesCheck()
    context = TargetContext.from_url("https://example.com")
    client = MockHttpClient({
        "https://example.com": SafeResponse(
            status_code=200,
            headers={
                "Set-Cookie": "session_id=secret_token_12345; Path=/",
            },
            text="OK",
            url="https://example.com",
            elapsed_ms=20,
        )
    })

    result = await check.run(context, client)
    assert result.status == CheckStatus.FAIL
    # Raw secret must never be in evidence
    assert "secret_token_12345" not in result.evidence
    for f in result.findings:
        assert "secret_token_12345" not in f.evidence
        assert "REDACTED***" in f.evidence


@pytest.mark.asyncio
async def test_cors_check_wildcard():
    check = CorsCheck()
    context = TargetContext.from_url("https://example.com")
    client = MockHttpClient({
        "https://example.com": SafeResponse(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": "*",
            },
            text="OK",
            url="https://example.com",
            elapsed_ms=20,
        )
    })

    result = await check.run(context, client)
    assert any("Wildcard" in f.title for f in result.findings)


@pytest.mark.asyncio
async def test_clickjacking_protection_deny():
    check = ClickjackingCheck()
    context = TargetContext.from_url("https://example.com")
    client = MockHttpClient({
        "https://example.com": SafeResponse(
            status_code=200,
            headers={
                "X-Frame-Options": "DENY",
            },
            text="OK",
            url="https://example.com",
            elapsed_ms=20,
        )
    })

    result = await check.run(context, client)
    assert result.status == CheckStatus.PASS
    assert len(result.findings) == 0


@pytest.mark.asyncio
async def test_sensitive_files_exposed_env():
    check = SensitiveFilesCheck()
    context = TargetContext.from_url("https://example.com")
    client = MockHttpClient({
        "https://example.com/.env": SafeResponse(
            status_code=200,
            headers={"Content-Type": "text/plain"},
            text="APP_NAME=Test\nDB_PASSWORD=SuperSecretPass123\nAWS_SECRET_KEY=ABCXYZ",
            url="https://example.com/.env",
            elapsed_ms=20,
        ),
    })

    result = await check.run(context, client)
    assert result.status == CheckStatus.FAIL
    env_finding = next((f for f in result.findings if ".env" in f.title), None)
    assert env_finding is not None
    assert env_finding.severity == Severity.HIGH
    # Evidence must have secret redacted
    assert "SuperSecretPass123" not in env_finding.evidence
    assert "[REDACTED]" in env_finding.evidence
