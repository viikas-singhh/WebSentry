"""
Check: Cross-Site Scripting (XSS)
Tests if the application reflects unsanitized user-supplied scripts into HTML response bodies.
Category 1: Critical Vulnerabilities (High Priority)
"""

import time
import re
import secrets
from typing import List
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


class XssCheck(SecurityCheck):
    check_id = "sec-xss-01"
    name = "Cross-Site Scripting (XSS)"
    category = "Category 1: Critical Vulnerabilities"
    description = "Tests whether user input in query parameters or forms is reflected in HTML without context-aware output encoding."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        tested_params: List[str] = []

        try:
            parsed = urlparse(context.target_url)
            params = parse_qs(parsed.query)

            # Targets to probe
            params_to_test = dict(params)
            if not params_to_test:
                params_to_test = {"q": ["test"], "search": ["1"], "query": ["item"]}

            # Unique non-harmful canary token
            canary_id = secrets.token_hex(4)
            canary_probe = f"secxss_{canary_id}<script>/*secora-test*/</script>"

            reflected_params = []

            for param_name in list(params_to_test.keys())[:3]:
                tested_params.append(param_name)
                test_query = dict(params_to_test)
                test_query[param_name] = [canary_probe]
                new_query = urlencode(test_query, doseq=True)
                test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

                probe_resp = await client.get(test_url)
                resp_text = probe_resp.text or ""

                # Check if script probe is reflected raw and unescaped
                if canary_probe in resp_text:
                    reflected_params.append(param_name)
                    findings.append(
                        FindingItem(
                            check_id=self.check_id,
                            title=f"Reflected Cross-Site Scripting (XSS) in Parameter '{param_name}'",
                            category=self.category,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            affected_url=test_url,
                            description=(
                                f"The application reflected the input parameter '{param_name}' verbatim into the response body "
                                "without contextual HTML entity encoding. An attacker can construct a crafted URL containing malicious "
                                "JavaScript that executes in the context of the victim's session when visited."
                            ),
                            impact=(
                                "Full session hijacking via cookie theft, unauthorized user actions performed on behalf of victims, "
                                "credential theft via fake UI overlays, and defacement."
                            ),
                            evidence=f"Parameter: {param_name}\nPayload: {canary_probe}\nUnescaped in Body: Yes\nHTTP Status: {probe_resp.status_code}",
                            remediation=(
                                "Apply context-aware output encoding (e.g. HTML entity encoding, JavaScript string escaping) before rendering user input in HTML. "
                                "Implement a strong Content-Security-Policy (CSP) that restricts inline script execution."
                            ),
                            references=[
                                "https://owasp.org/www-community/attacks/xss/",
                                "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                                "https://cwe.mitre.org/data/definitions/79.html",
                            ],
                        )
                    )

            exec_ms = int((time.perf_counter() - start_t) * 1000)

            if findings:
                return self.create_result(
                    status=CheckStatus.FAIL,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    summary=f"Reflected XSS vulnerability detected in parameter(s): {', '.join(reflected_params)}.",
                    evidence=f"Unencoded reflection found in: {', '.join(reflected_params)}",
                    remediation="Encode all user-supplied output contextually before rendering into HTML documents.",
                    references=["https://owasp.org/www-community/attacks/xss/"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary=f"No unsanitized script reflection observed across tested parameters ({', '.join(tested_params)}).",
                remediation="Continue maintaining strict HTML template encoding and enforce Content-Security-Policy.",
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"XSS check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
