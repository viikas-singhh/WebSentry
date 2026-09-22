"""
Check 2: HTTP Security Headers
Inspects response headers for Content-Security-Policy, Strict-Transport-Security,
X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and X-Frame-Options.
"""

import time
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


class HeadersCheck(SecurityCheck):
    check_id = "sec-headers-01"
    name = "Missing Security Headers"
    category = "Category 3: Best Practices & Policy Checks"
    description = "Analyzes HTTP response headers to ensure protective browser defense controls (HSTS, CSP, X-Frame-Options, X-Content-Type-Options) are enabled."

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
                summary="Failed to fetch target URL for security header inspection",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )

        headers = {k.lower(): v for k, v in resp.headers.items()}
        target_url = context.target_url
        is_https = context.scheme == "https"

        # 1. Content-Security-Policy (CSP)
        csp = headers.get("content-security-policy")
        if not csp:
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Missing Content-Security-Policy",
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_url=target_url,
                    description="The HTTP response does not include a Content-Security-Policy header.",
                    impact="Without a Content-Security-Policy, the browser lacks defense-in-depth restrictions against Cross-Site Scripting (XSS), data injection, and malicious script execution.",
                    evidence="Content-Security-Policy header not present in HTTP response headers.",
                    remediation="Implement a Content-Security-Policy specifying trusted sources for scripts, styles, images, and frames (e.g. default-src 'self').",
                    references=[
                        "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
                    ],
                )
            )
        elif "unsafe-inline" in csp and "nonce" not in csp and "hash" not in csp:
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Weak Content-Security-Policy: 'unsafe-inline' Detected",
                    category=self.category,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_url=target_url,
                    description="The Content-Security-Policy includes 'unsafe-inline' without nonces or hashes.",
                    impact="Allowing unsafe inline script execution significantly degrades XSS mitigation provided by CSP.",
                    evidence=f"Content-Security-Policy contains: {csp[:120]}...",
                    remediation="Replace 'unsafe-inline' with cryptographic nonces (nonce-*) or SHA hashes for legitimate inline scripts.",
                    references=["https://csp.withgoogle.com/docs/strict-csp.html"],
                )
            )

        # 2. Strict-Transport-Security (HSTS)
        hsts = headers.get("strict-transport-security")
        if is_https and not hsts:
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Missing HTTP Strict-Transport-Security (HSTS)",
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_url=target_url,
                    description="The HTTPS endpoint does not supply a Strict-Transport-Security header.",
                    impact="Users visiting via http:// or on untrusted networks could be vulnerable to SSL-stripping and man-in-the-middle downgrade attacks.",
                    evidence="Strict-Transport-Security header not present in HTTPS response.",
                    remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' to all HTTPS responses.",
                    references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
                )
            )

        # 3. X-Content-Type-Options
        xcto = headers.get("x-content-type-options")
        if not xcto or "nosniff" not in xcto.lower():
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Missing X-Content-Type-Options: nosniff",
                    category=self.category,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_url=target_url,
                    description="The response lacks 'X-Content-Type-Options: nosniff'.",
                    impact="Browsers may perform MIME-type sniffing on responses, potentially interpreting non-executable MIME types as executable code.",
                    evidence=f"X-Content-Type-Options: {xcto if xcto else 'header absent'}",
                    remediation="Add 'X-Content-Type-Options: nosniff' header to all server responses.",
                    references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"],
                )
            )

        # 4. Referrer-Policy
        ref_pol = headers.get("referrer-policy")
        if not ref_pol:
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Missing Referrer-Policy Header",
                    category=self.category,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_url=target_url,
                    description="No Referrer-Policy header was detected on the response.",
                    impact="Full URLs including sensitive query parameters may leak in the Referer header to third-party destinations.",
                    evidence="Referrer-Policy header not present.",
                    remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                    references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"],
                )
            )

        # 5. Permissions-Policy
        perm_pol = headers.get("permissions-policy")
        if not perm_pol:
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Missing Permissions-Policy Header",
                    category=self.category,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    affected_url=target_url,
                    description="The response does not declare a Permissions-Policy (formerly Feature-Policy) header.",
                    impact="The application does not explicitly restrict browser features such as camera, microphone, geolocation, or payment APIs.",
                    evidence="Permissions-Policy header not present.",
                    remediation="Declare a Permissions-Policy (e.g. 'geolocation=(), microphone=(), camera=()') to disable unused browser capabilities.",
                    references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"],
                )
            )

        # 6. X-Frame-Options
        xfo = headers.get("x-frame-options")
        if not xfo and not csp:
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Missing X-Frame-Options Header",
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_url=target_url,
                    description="Neither X-Frame-Options nor a CSP frame-ancestors directive was detected.",
                    impact="The page may be loaded inside an iframe on malicious origins, exposing users to UI redressing (clickjacking) attacks.",
                    evidence="X-Frame-Options header not present.",
                    remediation="Set 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN', or use CSP 'frame-ancestors'.",
                    references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"],
                )
            )

        exec_ms = int((time.perf_counter() - start_t) * 1000)
        status = CheckStatus.FAIL if any(f.severity in (Severity.HIGH, Severity.MEDIUM) for f in findings) else (
            CheckStatus.WARNING if findings else CheckStatus.PASS
        )

        present_headers = [k for k in ["content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy", "permissions-policy", "x-frame-options"] if k in headers]
        missing_count = len(findings)

        return self.create_result(
            status=status,
            affected_url=target_url,
            summary=f"Security headers check completed. {len(present_headers)} recommended headers detected, {missing_count} security observations found.",
            severity=findings[0].severity if findings else Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence=f"Present headers: {', '.join(present_headers) if present_headers else 'None'}\nInspected URL: {target_url}",
            findings=findings,
            execution_time_ms=exec_ms,
        )
