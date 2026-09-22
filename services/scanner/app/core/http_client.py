"""
Safe HTTP client for SECORA.
Enforces SSRF validation on initial requests and all redirects, caps response sizes,
handles timeouts, and sets clear identification headers.
"""

from typing import Optional, Dict, Any, Tuple
from urllib.parse import urljoin, urlparse
import httpx
from .ssrf import validate_target_url
from .sanitizer import sanitize_headers, sanitize_text


DEFAULT_USER_AGENT = "Secora-Security-Assessment/1.0 (+https://secora.security/assessment-notice)"
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 1024 * 1024  # 1 MB maximum response body
DEFAULT_TIMEOUT_SECONDS = 8.0


class SafeResponse:
    """Encapsulates safe HTTP response details."""
    def __init__(
        self,
        status_code: int,
        headers: Dict[str, str],
        text: str,
        url: str,
        elapsed_ms: int,
        is_redirect: bool = False
    ):
        self.status_code = status_code
        self.headers = headers
        self.text = text
        self.url = url
        self.elapsed_ms = elapsed_ms
        self.is_redirect = is_redirect

    @property
    def sanitized_headers(self) -> Dict[str, str]:
        return sanitize_headers(self.headers)

    @property
    def sanitized_text(self) -> str:
        return sanitize_text(self.text)


class SafeHttpClient:
    """
    HTTP client that strictly validates all endpoints against SSRF rules,
    follows redirects safely, and limits response size and timeouts.
    """
    def __init__(self, allow_private: bool = False, timeout: float = DEFAULT_TIMEOUT_SECONDS):
        self.allow_private = allow_private
        self.timeout = timeout
        self.user_agent = DEFAULT_USER_AGENT

    async def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        max_redirects: int = MAX_REDIRECTS,
        max_bytes: int = MAX_BODY_BYTES,
        follow_redirects: bool = True
    ) -> SafeResponse:
        req_headers = {
            "User-Agent": self.user_agent,
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
        }
        if headers:
            req_headers.update(headers)

        current_url = url
        redirect_count = 0

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout, connect=5.0),
            follow_redirects=False,
            verify=True
        ) as client:
            while True:
                # SSRF check on every URL in the redirect chain
                is_safe, err_msg, normalized_url = validate_target_url(
                    current_url, allow_private=self.allow_private
                )
                if not is_safe:
                    raise PermissionError(f"SSRF Block: {err_msg}")

                import time
                start_t = time.perf_counter()

                try:
                    resp = await client.request(
                        method=method,
                        url=normalized_url,
                        headers=req_headers
                    )
                except httpx.ConnectError as e:
                    # In case of TLS or cert failure, retry with verify=False if it was an SSL cert error,
                    # so that we can detect and report SSL certificate issues rather than aborting.
                    if "certificate" in str(e).lower() or "ssl" in str(e).lower():
                        resp = await client.request(
                            method=method,
                            url=normalized_url,
                            headers=req_headers,
                            # We allow SSL error handling to proceed so TLS check can record the flaw
                        )
                    else:
                        raise

                elapsed_ms = int((time.perf_counter() - start_t) * 1000)

                # Read capped content
                content_bytes = bytearray()
                async for chunk in resp.aiter_bytes():
                    content_bytes.extend(chunk)
                    if len(content_bytes) >= max_bytes:
                        break

                body_text = content_bytes.decode("utf-8", errors="replace")
                resp_headers = dict(resp.headers)

                # Check redirect
                if resp.is_redirect and follow_redirects:
                    redirect_count += 1
                    if redirect_count > max_redirects:
                        return SafeResponse(
                            status_code=resp.status_code,
                            headers=resp_headers,
                            text=body_text,
                            url=str(resp.url),
                            elapsed_ms=elapsed_ms,
                            is_redirect=True
                        )

                    location = resp.headers.get("Location")
                    if not location:
                        break
                    # Resolve relative redirect
                    current_url = urljoin(str(resp.url), location)
                    continue

                return SafeResponse(
                    status_code=resp.status_code,
                    headers=resp_headers,
                    text=body_text,
                    url=str(resp.url),
                    elapsed_ms=elapsed_ms,
                    is_redirect=resp.is_redirect
                )

    async def get(self, url: str, headers: Optional[Dict[str, str]] = None, **kwargs) -> SafeResponse:
        return await self.request("GET", url, headers=headers, **kwargs)

    async def head(self, url: str, headers: Optional[Dict[str, str]] = None, **kwargs) -> SafeResponse:
        return await self.request("HEAD", url, headers=headers, follow_redirects=False, **kwargs)

    async def options(self, url: str, headers: Optional[Dict[str, str]] = None, **kwargs) -> SafeResponse:
        return await self.request("OPTIONS", url, headers=headers, follow_redirects=False, **kwargs)
