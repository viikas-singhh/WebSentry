"""
Check 10: Information Disclosure
Detects server and framework version leaks in headers, verbose application error traces,
and internal filesystem path references.
"""

import time
import re
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..core.sanitizer import sanitize_text
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


STACK_TRACE_PATTERNS = [
    (re.compile(r'Traceback \(most recent call last\):', re.I), "Python Stack Trace"),
    (re.compile(r'Fatal error:\s*Uncaught\s+Exception', re.I), "PHP Fatal Error"),
    (re.compile(r'at\s+[a-zA-Z0-9_\.]+\([a-zA-Z0-9_\.]+\.java:[0-9]+\)', re.I), "Java Stack Trace"),
    (re.compile(r'at\s+async\s+[a-zA-Z0-9_\.]+\s+\([^\)]+\.js:[0-9]+:[0-9]+\)', re.I), "Node.js Stack Trace"),
    (re.compile(r'Microsoft\.AspNetCore\.Diagnostics', re.I), ".NET Diagnostic Trace"),
]

INTERNAL_PATH_PATTERNS = [
    re.compile(r'(/var/www/[a-zA-Z0-9_\-\./]+)', re.I),
    re.compile(r'(/home/[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-\./]+)', re.I),
    re.compile(r'([A-Za-z]:\\[iI]netpub\\[a-zA-Z0-9_\-\.\\]+)', re.I),
]


class InfoDisclosureCheck(SecurityCheck):
    check_id = "sec-infodisc-01"
    name = "Information Disclosure"
    category = "Category 4: Information Gathering & Fingerprinting"
    description = "Searches for detailed server/runtime versions, unhandled stack traces, and internal server paths."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        evidence_lines = []

        try:
            resp = await client.get(context.target_url)
        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary="Failed to fetch target URL for information disclosure inspection.",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )

        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.text

        # 1. Server header version disclosure (e.g. Apache/2.4.41)
        server = headers.get("server", "")
        if server and any(char.isdigit() for char in server):
            evidence_lines.append(f"Server header: '{server}'")
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title=f"Detailed Server Version Disclosed: '{server}'",
                    category=self.category,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    description=f"The server header reveals granular version details: '{server}'.",
                    impact="Revealing specific software versions helps attackers pinpoint known CVEs and tailored exploits.",
                    evidence=f"Server: {server}",
                    remediation="Configure the web server to suppress version banners (e.g. 'ServerTokens Prod' in Apache, or 'server_tokens off;' in Nginx).",
                    references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"],
                )
            )

        # 2. X-Powered-By header version disclosure (e.g. PHP/7.4.3)
        x_powered = headers.get("x-powered-by", "")
        if x_powered:
            evidence_lines.append(f"X-Powered-By header: '{x_powered}'")
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title=f"Framework / Language Version Disclosed: '{x_powered}'",
                    category=self.category,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    description=f"The 'X-Powered-By' header reveals the backend runtime: '{x_powered}'.",
                    impact="Assists attackers in targeting framework-specific vulnerabilities.",
                    evidence=f"X-Powered-By: {x_powered}",
                    remediation="Disable 'X-Powered-By' in the application server configuration (e.g. 'expose_php = Off' in php.ini, or 'app.disable(\"x-powered-by\")' in Express).",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"],
                )
            )

        # 3. Stack Trace Detection
        for pattern, trace_type in STACK_TRACE_PATTERNS:
            match = pattern.search(body)
            if match:
                evidence_lines.append(f"Detected {trace_type}")
                snippet = sanitize_text(body[max(0, match.start() - 50):min(len(body), match.end() + 200)])
                findings.append(
                    FindingItem(
                        check_id=self.check_id,
                        title=f"Unhandled {trace_type} Disclosed in Response",
                        category=self.category,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_url=context.target_url,
                        description=f"The application returned a response containing an unhandled {trace_type}.",
                        impact="Stack traces reveal internal classes, database tables, filenames, line numbers, and logic flaws.",
                        evidence=f"Matched trace signature:\n{snippet}",
                        remediation="Ensure production error handling is active. Return generic user error pages (HTTP 500) without stack traces.",
                        references=["https://owasp.org/www-community/Improper_Error_Handling"],
                    )
                )

        # 4. Internal Filesystem Path Detection
        for pattern in INTERNAL_PATH_PATTERNS:
            match = pattern.search(body)
            if match:
                path_leaked = match.group(1)
                evidence_lines.append(f"Internal file path leaked: {path_leaked}")
                findings.append(
                    FindingItem(
                        check_id=self.check_id,
                        title="Internal Filesystem Path Disclosed",
                        category=self.category,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        affected_url=context.target_url,
                        description=f"The response exposes an absolute internal filesystem path: '{path_leaked}'.",
                        impact="Reveals directory structure, hosting environment, and username information to adversaries.",
                        evidence=f"Path detected in response: {path_leaked}",
                        remediation="Sanitize all application error responses and prevent internal server paths from appearing in client-facing HTML or JSON.",
                        references=["https://cwe.mitre.org/data/definitions/209.html"],
                    )
                )
                break  # Don't create duplicate findings for multiple paths in the same page

        exec_ms = int((time.perf_counter() - start_t) * 1000)
        status = CheckStatus.FAIL if any(f.severity in (Severity.MEDIUM, Severity.HIGH) for f in findings) else (
            CheckStatus.WARNING if findings else CheckStatus.PASS
        )

        return self.create_result(
            status=status,
            affected_url=context.target_url,
            summary="No sensitive technical versions, traces, or paths exposed." if not findings else f"Discovered {len(findings)} information disclosure item(s).",
            severity=findings[0].severity if findings else Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence="\n".join(evidence_lines) if evidence_lines else "Response headers and body analyzed. No verbose errors detected.",
            findings=findings,
            execution_time_ms=exec_ms,
        )
