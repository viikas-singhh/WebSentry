"""
Check: Verbose Error Messages
Checks if application error responses reveal internal file paths, stack traces, or debug information.
Category 2: Common & Dangerous Vulnerabilities
"""

import time
import re
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

VERBOSE_ERROR_PATTERNS = [
    (re.compile(r"Traceback\s+\(most\s+recent\s+call\s+last\):", re.IGNORECASE), "Python Stack Trace"),
    (re.compile(r"(at\s+[a-zA-Z0-9_\.]+\([^\)]+\.js:[0-9]+:[0-9]+\))", re.IGNORECASE), "Node.js Stack Trace"),
    (re.compile(r"fatal\s+error:\s+.*in\s+.*\.php\s+on\s+line\s+[0-9]+", re.IGNORECASE), "PHP Fatal Error Trace"),
    (re.compile(r"NullPointerException|java\.lang\.[A-Za-z]+Exception", re.IGNORECASE), "Java Exception Stack Trace"),
    (re.compile(r"Microsoft\s+.NET\s+Framework\s+Version:", re.IGNORECASE), ".NET Yellow Screen of Death"),
    (re.compile(r"System\.[A-Za-z]+Exception:\s+", re.IGNORECASE), ".NET Unhandled Exception"),
    (re.compile(r"([A-Z]:\\[a-zA-Z0-9_\\\.\-]+|/var/www/[a-zA-Z0-9_\.\-]+|/home/[a-zA-Z0-9_\.\-]+)"), "Internal Filesystem Path Leak"),
    (re.compile(r"Django\s+Version:\s+[0-9\.]+|You're\s+seeing\s+this\s+error\s+because\s+you\s+have\s+DEBUG\s*=\s*True", re.IGNORECASE), "Django DEBUG Mode"),
    (re.compile(r"Whoops!\s+There\s+was\s+an\s+error|ignition\s+layout", re.IGNORECASE), "Laravel Ignition Debugger"),
    (re.compile(r"Werkzeug\s+powered\s+traceback\s+interpreter", re.IGNORECASE), "Werkzeug Debug Console"),
]


class VerboseErrorsCheck(SecurityCheck):
    check_id = "sec-verbose-err-01"
    name = "Verbose Error Messages"
    category = "Category 2: Common & Dangerous Vulnerabilities"
    description = "Probes invalid paths and error triggers to determine if unhandled stack traces, filesystem paths, or debuggers are disclosed."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        error_probes = [
            "/non-existent-probe-secora-test-page-404",
            "/?id='\"",
            "/%00",
        ]

        detected_leaks = []

        try:
            for probe in error_probes:
                test_url = f"{context.origin}{probe}"
                try:
                    resp = await client.get(test_url, max_bytes=32768)
                    body = resp.text or ""

                    for pattern, leak_type in VERBOSE_ERROR_PATTERNS:
                        match = pattern.search(body)
                        if match:
                            snippet = match.group(0)[:120]
                            detected_leaks.append(f"{leak_type}: '{snippet}' on '{probe}'")
                            findings.append(
                                FindingItem(
                                    check_id=self.check_id,
                                    title=f"Verbose Error Message Disclosing {leak_type}",
                                    category=self.category,
                                    severity=Severity.MEDIUM,
                                    confidence=Confidence.HIGH,
                                    affected_url=test_url,
                                    description=(
                                        f"When requesting '{probe}', the application returned an unhandled {leak_type}. "
                                        "Detailed error responses expose internal server architecture, underlying frameworks, "
                                        "source code line numbers, and absolute filesystem paths."
                                    ),
                                    impact="Aids attackers in crafting targeted exploits against internal components and discovering sensitive directory layouts.",
                                    evidence=f"Trigger URL: {test_url}\nHTTP Status: {resp.status_code}\nMatched Signature: {leak_type}\nSnippet: {snippet}",
                                    remediation=(
                                        "Disable debugging and verbose error modes (e.g. set DEBUG=False in Django, display_errors=Off in PHP, NODE_ENV=production in Express). "
                                        "Implement custom generic error pages (e.g., standard 404/500 handlers) that log details internally without exposing them to end-users."
                                    ),
                                    references=[
                                        "https://owasp.org/www-community/Improper_Error_Handling",
                                        "https://cwe.mitre.org/data/definitions/209.html",
                                    ],
                                )
                            )
                            break
                except Exception:
                    pass

            exec_ms = int((time.perf_counter() - start_t) * 1000)

            if findings:
                return self.create_result(
                    status=CheckStatus.WARNING,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    summary=f"Verbose error messages detected: {len(findings)} probe(s) disclosed stack traces or internal paths.",
                    evidence="\n".join(detected_leaks),
                    remediation="Configure production error handlers to return generic error pages and suppress stack traces.",
                    references=["https://cwe.mitre.org/data/definitions/209.html"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary="Error responses return generic messages without disclosing internal stack traces or filesystem paths.",
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"Verbose error message check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
