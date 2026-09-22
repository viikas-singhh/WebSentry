"""
Check 5: Clickjacking Protection
Inspects X-Frame-Options and Content-Security-Policy frame-ancestors directive
to determine if the application prevents unauthorized framing and UI redressing.
"""

import time
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


class ClickjackingCheck(SecurityCheck):
    check_id = "sec-clickjack-01"
    name = "Clickjacking Protection"
    category = "Category 3: Best Practices & Policy Checks"
    description = "Validates presence and effectiveness of anti-framing controls (X-Frame-Options and CSP frame-ancestors)."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        target_url = context.target_url

        try:
            resp = await client.get(target_url)
        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=target_url,
                summary="Failed to fetch target URL to evaluate clickjacking protection.",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )

        headers = {k.lower(): v for k, v in resp.headers.items()}
        xfo = headers.get("x-frame-options")
        csp = headers.get("content-security-policy", "")

        has_frame_ancestors = "frame-ancestors" in csp.lower()
        frame_ancestors_val = ""
        if has_frame_ancestors:
            for directive in csp.split(";"):
                if "frame-ancestors" in directive.lower():
                    frame_ancestors_val = directive.strip()
                    break

        evidence_lines = []
        if xfo:
            evidence_lines.append(f"X-Frame-Options: {xfo}")
        if frame_ancestors_val:
            evidence_lines.append(f"CSP Directive: {frame_ancestors_val}")

        # Analysis
        is_protected = False

        if has_frame_ancestors:
            # Modern defense: frame-ancestors takes precedence in supporting browsers
            is_protected = True
            evidence_lines.append("Protection verified via CSP frame-ancestors.")
        elif xfo:
            xfo_upper = xfo.strip().upper()
            if xfo_upper in ("DENY", "SAMEORIGIN"):
                is_protected = True
                evidence_lines.append(f"Protection verified via X-Frame-Options: {xfo_upper}.")
            else:
                findings.append(
                    FindingItem(
                        check_id=self.check_id,
                        title=f"Unrecognized X-Frame-Options Value: '{xfo}'",
                        category=self.category,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        affected_url=target_url,
                        description=f"The server returned an unrecognized X-Frame-Options value: '{xfo}'.",
                        impact="Browsers may ignore invalid X-Frame-Options values and permit arbitrary framing.",
                        evidence=f"X-Frame-Options header: '{xfo}'",
                        remediation="Set X-Frame-Options to either 'DENY' or 'SAMEORIGIN'.",
                        references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"],
                    )
                )

        if not is_protected and not findings:
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Missing Anti-Clickjacking Framing Controls",
                    category=self.category,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_url=target_url,
                    description="The application does not provide an X-Frame-Options header or a Content-Security-Policy with 'frame-ancestors'.",
                    impact="Adversaries could load this page inside a hidden or transparent iframe on an attacker-controlled site to trick users into executing unintentional clicks or state-changing actions.",
                    evidence="Neither 'X-Frame-Options' nor 'Content-Security-Policy: frame-ancestors' was returned in server response.",
                    remediation="Add 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and 'Content-Security-Policy: frame-ancestors 'self'' to HTTP response headers.",
                    references=[
                        "https://owasp.org/www-community/attacks/Clickjacking",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
                    ],
                )
            )

        exec_ms = int((time.perf_counter() - start_t) * 1000)
        status = CheckStatus.FAIL if any(f.severity in (Severity.MEDIUM, Severity.HIGH) for f in findings) else CheckStatus.PASS

        return self.create_result(
            status=status,
            affected_url=target_url,
            summary="Application enforces clickjacking framing restrictions." if is_protected else "Application lacks framing defense mechanisms.",
            severity=findings[0].severity if findings else Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence="\n".join(evidence_lines) if evidence_lines else "No framing headers present.",
            findings=findings,
            execution_time_ms=exec_ms,
        )
