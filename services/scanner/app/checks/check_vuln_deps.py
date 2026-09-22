"""
Check: Using Components with Known Vulnerabilities
Checks if the application uses outdated client libraries or frameworks with known CVE vulnerabilities.
Category 2: Common & Dangerous Vulnerabilities
"""

import time
import re
from typing import List, Tuple
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

SCRIPT_SRC_REGEX = re.compile(r'<script\s+[^>]*src=["\']([^"\']+)["\']', re.IGNORECASE)

# Known vulnerable library regex patterns and CVE references
VULNERABLE_DEP_PATTERNS: List[Tuple[re.Pattern, str, str, str, str]] = [
    (
        re.compile(r"jquery[/-](1\.[0-9]+\.[0-9]+|2\.[0-9]+\.[0-9]+|3\.[0-4]\.[0-9]+)", re.IGNORECASE),
        "jQuery < 3.5.0",
        "CVE-2020-11022 / CVE-2020-11023",
        "Regex in jQuery.htmlPrefilter can lead to Cross-Site Scripting (XSS) even when sanitizing inputs.",
        "https://nvd.nist.gov/vuln/detail/CVE-2020-11022",
    ),
    (
        re.compile(r"bootstrap[/-](3\.[0-4]\.[0-9]+|4\.[0-2]\.[0-9]+)", re.IGNORECASE),
        "Bootstrap < 4.3.1 / 3.4.1",
        "CVE-2019-8331",
        "XSS in tooltip/popover plugins via data-template attribute.",
        "https://nvd.nist.gov/vuln/detail/CVE-2019-8331",
    ),
    (
        re.compile(r"angular[/-](1\.[0-7]\.[0-9]+)", re.IGNORECASE),
        "AngularJS 1.x (End of Life)",
        "End of Life / Multiple CVEs",
        "AngularJS 1.x has reached official End-of-Life and is vulnerable to template injection and prototype pollution.",
        "https://docs.angularjs.org/guide/migration",
    ),
    (
        re.compile(r"lodash[/-]([0-3]\.[0-9]+\.[0-9]+|4\.(0|[1-9]|1[0-6])\.[0-9]+)", re.IGNORECASE),
        "Lodash < 4.17.21",
        "CVE-2021-23337",
        "Prototype pollution and command injection via template options.",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
    ),
    (
        re.compile(r"moment[/-](2\.(0|[1-9]|1[0-9]|2[0-8])\.[0-9]+)", re.IGNORECASE),
        "Moment.js < 2.29.2",
        "CVE-2022-24785",
        "Path traversal in user-supplied locale configuration.",
        "https://nvd.nist.gov/vuln/detail/CVE-2022-24785",
    ),
]


class VulnDepsCheck(SecurityCheck):
    check_id = "sec-vuln-deps-01"
    name = "Using Components with Known Vulnerabilities"
    category = "Category 2: Common & Dangerous Vulnerabilities"
    description = "Inspects loaded frontend scripts, libraries, and frameworks to detect outdated versions with published CVEs."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        identified_libs: List[str] = []

        try:
            resp = await client.get(context.target_url)
            html = resp.text or ""

            script_srcs = SCRIPT_SRC_REGEX.findall(html)

            server_header = resp.headers.get("server", "")
            if server_header:
                script_srcs.append(server_header)

            for src in script_srcs:
                for pattern, lib_name, cve_id, desc, ref_url in VULNERABLE_DEP_PATTERNS:
                    match = pattern.search(src)
                    if match:
                        matched_str = match.group(0)
                        identified_libs.append(f"{lib_name} ({matched_str})")
                        findings.append(
                            FindingItem(
                                check_id=self.check_id,
                                title=f"Vulnerable Dependency Detected: {lib_name}",
                                category=self.category,
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                affected_url=src if src.startswith("http") else context.target_url,
                                description=(
                                    f"The application includes an outdated component '{matched_str}' matching {lib_name}. "
                                    f"Known vulnerability: {cve_id}. {desc}"
                                ),
                                impact="Attackers can leverage publicly known exploits against outdated components to execute cross-site scripting or remote code execution.",
                                evidence=f"Script Reference: {src}\nMatched Signature: {matched_str}\nVulnerability Identifier: {cve_id}",
                                remediation=(
                                    f"Upgrade {lib_name} to the latest stable release. "
                                    "Implement automated Software Composition Analysis (SCA) tools (e.g. npm audit, Snyk, Dependabot) in your CI/CD pipeline."
                                ),
                                references=[
                                    ref_url,
                                    "https://owasp.org/www-project-top-ten/2017/A9_2017-Using_Components_with_Known_Vulnerabilities",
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
                    summary=f"Detected {len(findings)} vulnerable or outdated third-party component(s).",
                    evidence="\n".join([f.evidence for f in findings]),
                    remediation="Upgrade outdated libraries to actively supported versions and enable automated dependency scanning.",
                    references=["https://owasp.org/www-project-top-ten/2017/A9_2017-Using_Components_with_Known_Vulnerabilities"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary=f"Inspected {len(script_srcs)} script reference(s). No known vulnerable legacy libraries identified.",
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"Vulnerable dependencies check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
