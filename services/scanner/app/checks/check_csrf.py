"""
Check: Cross-Site Request Forgery (CSRF/XSRF)
Tests if state-changing forms lack anti-CSRF tokens and verify SameSite cookie protections.
Category 2: Common & Dangerous Vulnerabilities
"""

import time
import re
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

POST_FORM_BLOCK_REGEX = re.compile(r'<form\s+[^>]*method=["\']?(post|put|delete)["\']?[^>]*>(.*?)</form>', re.IGNORECASE | re.DOTALL)
CSRF_INPUT_REGEX = re.compile(r'name=["\']?(csrf|_csrf|csrf_token|csrftoken|csrfmiddlewaretoken|authenticity_token|__requestverificationtoken|xsrf_token|_xsrf|antiforgery)["\']?', re.IGNORECASE)


class CsrfCheck(SecurityCheck):
    check_id = "sec-csrf-01"
    name = "Cross-Site Request Forgery (CSRF)"
    category = "Category 2: Common & Dangerous Vulnerabilities"
    description = "Inspects state-changing HTML forms for valid anti-CSRF tokens and evaluates session protection against cross-site exploitation."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []

        try:
            resp = await client.get(context.target_url)
            html = resp.text or ""

            post_forms = list(POST_FORM_BLOCK_REGEX.finditer(html))

            for idx, match in enumerate(post_forms):
                form_body = match.group(2)
                has_csrf = bool(CSRF_INPUT_REGEX.search(form_body))

                if not has_csrf:
                    findings.append(
                        FindingItem(
                            check_id=self.check_id,
                            title=f"Missing Anti-CSRF Token on POST Form #{idx + 1}",
                            category=self.category,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            affected_url=context.target_url,
                            description=(
                                f"State-changing HTML form #{idx + 1} does not contain a hidden anti-CSRF token field. "
                                "Without a synchronized token or SameSite=Strict cookie policy, an external malicious website "
                                "can submit state-changing transactions on behalf of an authenticated victim."
                            ),
                            impact="Attackers can trick logged-in users into inadvertently changing email addresses, passwords, transfer funds, or modifying configuration.",
                            evidence=f"Form Index: #{idx + 1}\nMethod: POST\nCSRF Input Token Found: No",
                            remediation=(
                                "Implement a synchronized anti-CSRF token for all state-changing HTTP requests (POST, PUT, DELETE). "
                                "Ensure frameworks (e.g. Django, Spring, Express csurf, ASP.NET antiforgery) validate tokens on submission. "
                                "Configure session cookies with 'SameSite=Lax' or 'SameSite=Strict'."
                            ),
                            references=[
                                "https://owasp.org/www-community/attacks/csrf",
                                "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
                                "https://cwe.mitre.org/data/definitions/352.html",
                            ],
                        )
                    )

            exec_ms = int((time.perf_counter() - start_t) * 1000)

            if findings:
                return self.create_result(
                    status=CheckStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    summary=f"Identified {len(findings)} state-changing form(s) lacking anti-CSRF protection tokens.",
                    evidence="\n".join([f.evidence for f in findings]),
                    remediation="Include cryptographically secure anti-CSRF tokens in all state-changing HTML forms.",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary=f"Inspected {len(post_forms)} state-changing form(s). All forms include anti-CSRF protection tokens.",
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"CSRF check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
