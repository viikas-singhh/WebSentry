"""
Check 3: Cookie Security
Inspects Set-Cookie response headers for Secure, HttpOnly, and SameSite flags,
and sanitized domain/path attributes. Never stores raw cookie values.
"""

import time
import re
from typing import List, Dict
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..core.sanitizer import mask_cookie_value
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


SESSION_COOKIE_NAMES = {"session", "sess", "sessionid", "phpsessid", "jsessionid", "aspsessionid", "auth", "token", "jwt", "connect.sid"}


class CookiesCheck(SecurityCheck):
    check_id = "sec-cookie-01"
    name = "Session Management Flaws"
    category = "Category 1: Critical Vulnerabilities"
    description = "Inspects session cookie generation, Secure/HttpOnly/SameSite protective attributes, and session exposure."

    def _parse_cookie_flags(self, raw_cookie: str) -> Dict[str, str]:
        parts = [p.strip() for p in raw_cookie.split(";")]
        name_val = parts[0]
        cookie_name = name_val.split("=")[0].strip() if "=" in name_val else name_val

        flags = {
            "name": cookie_name,
            "secure": False,
            "httponly": False,
            "samesite": None,
            "domain": None,
            "path": None,
        }

        for part in parts[1:]:
            lower = part.lower()
            if lower == "secure":
                flags["secure"] = True
            elif lower == "httponly":
                flags["httponly"] = True
            elif lower.startswith("samesite"):
                val = part.split("=")[1].strip() if "=" in part else "none"
                flags["samesite"] = val
            elif lower.startswith("domain"):
                val = part.split("=")[1].strip() if "=" in part else ""
                flags["domain"] = val
            elif lower.startswith("path"):
                val = part.split("=")[1].strip() if "=" in part else ""
                flags["path"] = val

        return flags

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []

        try:
            resp = await client.get(context.target_url)
        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary="Failed to fetch target URL for cookie analysis",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )

        raw_set_cookies = []
        for k, v in resp.headers.items():
            if k.lower() == "set-cookie":
                raw_set_cookies.append(v)

        target_url = context.target_url
        is_https = context.scheme == "https"
        exec_ms = int((time.perf_counter() - start_t) * 1000)

        if not raw_set_cookies:
            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=target_url,
                summary="No Set-Cookie headers were observed in the target response.",
                evidence="Set-Cookie header not returned by server on initial landing response.",
                execution_time_ms=exec_ms,
            )

        cookie_evidences = []
        for raw_cookie in raw_set_cookies:
            # Mask raw secret value immediately
            sanitized_cookie = mask_cookie_value(raw_cookie)
            flags = self._parse_cookie_flags(raw_cookie)
            name = flags["name"]
            is_session_like = any(s in name.lower() for s in SESSION_COOKIE_NAMES)

            cookie_evidences.append(f"Cookie: {sanitized_cookie}")

            # 1. Missing Secure Flag on HTTPS
            if is_https and not flags["secure"]:
                findings.append(
                    FindingItem(
                        check_id=self.check_id,
                        title=f"Missing 'Secure' Flag on Cookie '{name}'",
                        category=self.category,
                        severity=Severity.HIGH if is_session_like else Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_url=target_url,
                        description=f"The cookie '{name}' is transmitted over HTTPS but lacks the 'Secure' attribute.",
                        impact="Without the 'Secure' attribute, the browser may send this cookie over unencrypted HTTP connections if redirected, exposing session tokens to interception.",
                        evidence=f"Cookie '{name}': Secure flag is absent. Sanitized header: {sanitized_cookie}",
                        remediation=f"Add the 'Secure' attribute to cookie '{name}' in Set-Cookie header.",
                        references=[
                            "https://owasp.org/www-community/controls/SecureFlag",
                            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
                        ],
                    )
                )

            # 2. Missing HttpOnly Flag
            if not flags["httponly"]:
                findings.append(
                    FindingItem(
                        check_id=self.check_id,
                        title=f"Missing 'HttpOnly' Flag on Cookie '{name}'",
                        category=self.category,
                        severity=Severity.HIGH if is_session_like else Severity.LOW,
                        confidence=Confidence.HIGH,
                        affected_url=target_url,
                        description=f"The cookie '{name}' does not have the 'HttpOnly' attribute set.",
                        impact="JavaScript running in the client context can access this cookie via document.cookie, making session theft trivial if Cross-Site Scripting (XSS) occurs.",
                        evidence=f"Cookie '{name}': HttpOnly flag is absent. Sanitized header: {sanitized_cookie}",
                        remediation=f"Append '; HttpOnly' to the Set-Cookie definition for '{name}' unless client-side script read access is strictly intended.",
                        references=["https://owasp.org/www-community/HttpOnly"],
                    )
                )

            # 3. Missing or Weak SameSite Flag
            samesite = flags["samesite"]
            if not samesite:
                findings.append(
                    FindingItem(
                        check_id=self.check_id,
                        title=f"Missing 'SameSite' Attribute on Cookie '{name}'",
                        category=self.category,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        affected_url=target_url,
                        description=f"The cookie '{name}' does not specify a 'SameSite' attribute.",
                        impact="Absence of SameSite controls can allow cross-site requests to automatically include the cookie, increasing exposure to Cross-Site Request Forgery (CSRF).",
                        evidence=f"Cookie '{name}': SameSite attribute is missing. Sanitized header: {sanitized_cookie}",
                        remediation="Set 'SameSite=Lax' (recommended default) or 'SameSite=Strict' on sensitive cookies.",
                        references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite"],
                    )
                )
            elif samesite.lower() == "none" and not flags["secure"]:
                findings.append(
                    FindingItem(
                        check_id=self.check_id,
                        title=f"Insecure 'SameSite=None' without Secure Flag on Cookie '{name}'",
                        category=self.category,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_url=target_url,
                        description=f"Cookie '{name}' specifies 'SameSite=None' without the 'Secure' flag.",
                        impact="Modern browsers will reject cookies with SameSite=None if not accompanied by the Secure flag.",
                        evidence=f"Cookie '{name}': SameSite=None without Secure. Sanitized header: {sanitized_cookie}",
                        remediation="Ensure all cookies configured with 'SameSite=None' also have the 'Secure' flag set.",
                        references=["https://web.dev/samesite-cookies-explained/"],
                    )
                )

        status = CheckStatus.FAIL if any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings) else (
            CheckStatus.WARNING if findings else CheckStatus.PASS
        )

        return self.create_result(
            status=status,
            affected_url=target_url,
            summary=f"Inspected {len(raw_set_cookies)} cookie(s). Identified {len(findings)} security observation(s)." if findings else f"All {len(raw_set_cookies)} cookie(s) have recommended security attributes.",
            severity=findings[0].severity if findings else Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence="\n".join(cookie_evidences),
            findings=findings,
            execution_time_ms=exec_ms,
        )
