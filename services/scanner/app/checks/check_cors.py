"""
Check 4: CORS Configuration
Performs controlled, non-destructive Cross-Origin Resource Sharing (CORS) checks.
Inspects Access-Control-Allow-Origin, Access-Control-Allow-Credentials, and origin reflection behavior.
"""

import time
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


TEST_ORIGIN = "https://secora-audit-test.example"
TEST_NULL_ORIGIN = "null"


class CorsCheck(SecurityCheck):
    check_id = "sec-cors-01"
    name = "CORS Configuration"
    category = "Category 2: Common & Dangerous Vulnerabilities"
    description = "Inspects Cross-Origin Resource Sharing (CORS) headers and validates against insecure origin reflection."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        target_url = context.target_url

        # Test 1: Standard GET with a synthetic origin to test reflection
        evidence_lines = []
        try:
            resp_origin = await client.get(
                target_url,
                headers={"Origin": TEST_ORIGIN}
            )
            headers = {k.lower(): v for k, v in resp_origin.headers.items()}
            acao = headers.get("access-control-allow-origin")
            acac = headers.get("access-control-allow-credentials", "").lower() == "true"

            if acao:
                evidence_lines.append(f"Tested Origin: {TEST_ORIGIN}")
                evidence_lines.append(f"Access-Control-Allow-Origin: {acao}")
                evidence_lines.append(f"Access-Control-Allow-Credentials: {acac}")

                # Case A: Origin Reflection with Credentials = true (High Risk)
                if acao.strip() == TEST_ORIGIN and acac:
                    findings.append(
                        FindingItem(
                            check_id=self.check_id,
                            title="Insecure CORS Origin Reflection with Credentials Allowed",
                            category=self.category,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            affected_url=target_url,
                            description="The application dynamically reflects arbitrary untrusted Origin headers and sets Access-Control-Allow-Credentials to true.",
                            impact="Any malicious third-party website visited by an authenticated user can perform authenticated cross-origin requests and read sensitive response data.",
                            evidence=f"Reflected Origin '{acao}' with Access-Control-Allow-Credentials: true.",
                            remediation="Do not dynamically mirror untrusted Origin headers. Validate incoming origins against an explicit whitelist of trusted domains.",
                            references=[
                                "https://portswigger.net/web-security/cors",
                                "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Origin_Resource_Sharing_Cheat_Sheet.html",
                            ],
                        )
                    )

                # Case B: Origin Reflection without credentials (Medium/Low Risk)
                elif acao.strip() == TEST_ORIGIN and not acac:
                    findings.append(
                        FindingItem(
                            check_id=self.check_id,
                            title="CORS Arbitrary Origin Reflection",
                            category=self.category,
                            severity=Severity.LOW,
                            confidence=Confidence.MEDIUM,
                            affected_url=target_url,
                            description="The server dynamically mirrors arbitrary Origin headers in Access-Control-Allow-Origin, though credentials are not allowed.",
                            impact="Unauthenticated data can be read by arbitrary origins. If sensitive internal data is returned without requiring cookies/credentials, it may leak.",
                            evidence=f"Reflected Origin '{acao}' without credentials flag.",
                            remediation="Restrict Access-Control-Allow-Origin to authorized domains only.",
                            references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
                        )
                    )

                # Case C: Wildcard Origin
                elif acao.strip() == "*":
                    if acac:
                        findings.append(
                            FindingItem(
                                check_id=self.check_id,
                                title="Invalid CORS Configuration: Wildcard with Credentials",
                                category=self.category,
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                affected_url=target_url,
                                description="The server specifies Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true.",
                                impact="Browsers reject this combination by default, but it indicates misconfigured cross-origin policies.",
                                evidence="Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true.",
                                remediation="Specify explicit trusted origins when credentials are required, or remove the credentials flag.",
                                references=["https://fetch.spec.whatwg.org/#cors-protocol-and-credentials"],
                            )
                        )
                    else:
                        findings.append(
                            FindingItem(
                                check_id=self.check_id,
                                title="Overly Permissive CORS Policy (Wildcard '*')",
                                category=self.category,
                                severity=Severity.INFORMATIONAL,
                                confidence=Confidence.HIGH,
                                affected_url=target_url,
                                description="The server specifies 'Access-Control-Allow-Origin: *', allowing any domain to read responses.",
                                impact="Acceptable for purely public resources, but dangerous if any user-specific or sensitive content is served on this endpoint.",
                                evidence="Access-Control-Allow-Origin: *",
                                remediation="Confirm that this endpoint is intended for unrestricted public consumption. Otherwise restrict to designated origins.",
                                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
                            )
                        )
            else:
                evidence_lines.append("No Access-Control-Allow-Origin header returned for synthetic cross-origin request.")

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=target_url,
                summary="CORS check encountered an error while communicating with the target.",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )

        exec_ms = int((time.perf_counter() - start_t) * 1000)
        status = CheckStatus.FAIL if any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings) else (
            CheckStatus.WARNING if any(f.severity in (Severity.MEDIUM, Severity.LOW) for f in findings) else CheckStatus.PASS
        )

        return self.create_result(
            status=status,
            affected_url=target_url,
            summary="CORS policy is properly restricted or not enabled." if not findings else f"CORS inspection identified {len(findings)} observation(s).",
            severity=findings[0].severity if findings else Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence="\n".join(evidence_lines),
            findings=findings,
            execution_time_ms=exec_ms,
        )
