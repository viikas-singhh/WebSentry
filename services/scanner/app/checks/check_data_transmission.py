"""
Check: Insecure Data Transmission
Checks if sensitive data is sent over unencrypted channels or if forms submit over plaintext HTTP.
Category 1: Critical Vulnerabilities (High Priority)
"""

import time
import re
from typing import List
from urllib.parse import urlparse, urljoin
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

FORM_REGEX = re.compile(r'<form\s+([^>]*action=["\']?http://[^"\'>\s]+[^>]*)>', re.IGNORECASE)
PASSWORD_INPUT_REGEX = re.compile(r'type=["\']?password["\']?', re.IGNORECASE)


class DataTransmissionCheck(SecurityCheck):
    check_id = "sec-data-trans-01"
    name = "Insecure Data Transmission"
    category = "Category 1: Critical Vulnerabilities"
    description = "Verifies HTTPS transport enforcement, checks for plain HTTP redirects, and inspects form action destinations for unencrypted transmission."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []

        try:
            # 1. Check HTTP to HTTPS enforcement
            http_url = f"http://{context.hostname}:{80 if context.port in (80, 443) else context.port}/"
            try:
                http_resp = await client.get(http_url)
                if not http_resp.is_redirect and not http_resp.url.startswith("https://"):
                    findings.append(
                        FindingItem(
                            check_id=self.check_id,
                            title="Unencrypted HTTP Traffic Allowed (Missing HTTPS Redirect)",
                            category=self.category,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            affected_url=http_url,
                            description=(
                                f"The host responds directly to unencrypted HTTP requests on port 80 with HTTP {http_resp.status_code} "
                                "without automatically issuing a 301/308 redirect to HTTPS."
                            ),
                            impact="Enables active adversary-in-the-middle (AITM) attacks, credential eavesdropping, and session cookie interception.",
                            evidence=f"HTTP endpoint '{http_url}' did not redirect to HTTPS. Returned status: {http_resp.status_code}",
                            remediation="Configure web server (Nginx/Apache/Cloudflare) to permanently redirect all HTTP traffic to HTTPS using status code 301.",
                            references=[
                                "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
                                "https://cwe.mitre.org/data/definitions/319.html",
                            ],
                        )
                    )
            except Exception:
                pass

            # 2. Check HTML forms on the target page for unencrypted form actions
            resp = await client.get(context.target_url)
            body = resp.text or ""

            insecure_forms = list(FORM_REGEX.finditer(body))
            for match in insecure_forms:
                form_tag = match.group(0)
                action_match = re.search(r'action=["\'](http://[^"\'>\s]+)', form_tag, re.I)
                insecure_action = action_match.group(1) if action_match else "http://"

                has_sensitive_input = bool(PASSWORD_INPUT_REGEX.search(body))

                findings.append(
                    FindingItem(
                        check_id=self.check_id,
                        title="HTML Form Submitting Data Over Unencrypted HTTP",
                        category=self.category,
                        severity=Severity.CRITICAL if has_sensitive_input else Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_url=insecure_action,
                        description=f"HTML form targets an insecure HTTP URL ('{insecure_action}').",
                        impact="User submissions sent via this form can be intercepted in transit across local and upstream network segments.",
                        evidence=f"Form action: '{insecure_action}'\nSensitive fields present: {has_sensitive_input}",
                        remediation="Update form action URL to target secure https:// endpoints exclusively.",
                        references=["https://cwe.mitre.org/data/definitions/319.html"],
                    )
                )

            exec_ms = int((time.perf_counter() - start_t) * 1000)

            if findings:
                return self.create_result(
                    status=CheckStatus.FAIL,
                    severity=findings[0].severity,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    summary=f"Insecure data transmission detected: {len(findings)} observation(s).",
                    evidence=findings[0].evidence,
                    remediation="Enforce HTTPS across all application routes and form action destinations.",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary="All traffic and form actions enforce encrypted HTTPS transmission.",
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"Insecure data transmission check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
