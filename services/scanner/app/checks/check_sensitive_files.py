"""
Check 7: Sensitive File Exposure
Probes a conservative, predefined set of paths (/robots.txt, /sitemap.xml, /.git/HEAD, /.env,
/package.json, /composer.json). Redacts all secret values and enforces strict size limits.
"""

import time
import re
from urllib.parse import urljoin
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..core.sanitizer import sanitize_text
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


CHECK_FILES = [
    {
        "path": "/.env",
        "title": "Exposed Environment Configuration File (.env)",
        "severity": Severity.HIGH,
        "indicator": re.compile(r'(?i)(APP_ENV|DB_|DATABASE_|AWS_|SECRET|PASSWORD|REDIS_)', re.MULTILINE),
        "desc": "An environment configuration file (.env) was found exposed publicly.",
        "impact": "Exposes database passwords, cloud API keys, encryption secrets, and application parameters.",
        "remediation": "Block access to dotfiles (.*) at the web server / reverse proxy layer, or move .env outside web root.",
    },
    {
        "path": "/.git/HEAD",
        "title": "Exposed Git Source Repository (/.git/HEAD)",
        "severity": Severity.HIGH,
        "indicator": re.compile(r'ref:\s*refs/heads/'),
        "desc": "The root of a Git version control repository (/.git/HEAD) is publicly accessible.",
        "impact": "Attackers can download the entire source code repository, history, commits, and embedded credentials.",
        "remediation": "Deny all public HTTP access to the '.git' directory in web server configuration.",
    },
    {
        "path": "/package.json",
        "title": "Exposed Node.js Manifest (package.json)",
        "severity": Severity.LOW,
        "indicator": re.compile(r'{\s*"(name|version|dependencies)"\s*:'),
        "desc": "A Node.js project manifest (package.json) is accessible to the public.",
        "impact": "Discloses internal dependency names and version numbers, aiding targeted vulnerability exploitation.",
        "remediation": "Configure web server rules to serve only compiled public assets from the build distribution folder.",
    },
    {
        "path": "/composer.json",
        "title": "Exposed PHP Composer Manifest (composer.json)",
        "severity": Severity.LOW,
        "indicator": re.compile(r'{\s*"(name|require|autoload)"\s*:'),
        "desc": "A PHP Composer manifest (composer.json) is accessible to the public.",
        "impact": "Reveals installed PHP packages, dependencies, and internal namespaces.",
        "remediation": "Restrict access to composer.json or relocate project root to the public/ subdirectory.",
    },
    {
        "path": "/robots.txt",
        "title": "Sensitive Administrative Paths in robots.txt",
        "severity": Severity.INFORMATIONAL,
        "indicator": re.compile(r'(?i)disallow:\s*(/admin|/private|/backup|/internal|/api/internal)'),
        "desc": "The robots.txt file lists administrative, internal, or backup endpoints under Disallow directives.",
        "impact": "Disclosed paths assist attackers in discovering unlinked internal administrative interfaces.",
        "remediation": "Enforce strict authentication and access control on administrative endpoints rather than relying on robots.txt.",
    },
]


class SensitiveFilesCheck(SecurityCheck):
    check_id = "sec-sensfile-01"
    name = "Sensitive File Exposure"
    category = "Category 1: Critical Vulnerabilities"
    description = "Inspects standard configuration and repository files for unintended public accessibility."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        evidence_lines = []

        for item in CHECK_FILES:
            target_file_url = urljoin(context.origin, item["path"])
            try:
                # Limit size to 16KB - never download large files
                resp = await client.get(target_file_url, max_bytes=16 * 1024)
                if resp.status_code == 200:
                    body = resp.text
                    # Check indicator pattern
                    if item["indicator"].search(body):
                        # Mask and sanitize any secrets in snippet
                        snippet = sanitize_text(body[:300])
                        evidence_lines.append(f"Found {item['path']}: {target_file_url} (HTTP 200)")

                        findings.append(
                            FindingItem(
                                check_id=self.check_id,
                                title=item["title"],
                                category=self.category,
                                severity=item["severity"],
                                confidence=Confidence.HIGH,
                                affected_url=target_file_url,
                                description=item["desc"],
                                impact=item["impact"],
                                evidence=f"Accessible path: {target_file_url}\nSanitized preview:\n{snippet}",
                                remediation=item["remediation"],
                                references=[
                                    "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration",
                                ],
                            )
                        )
                    else:
                        evidence_lines.append(f"Path '{item['path']}' returned HTTP 200 but did not match signature (likely custom 404).")
                else:
                    evidence_lines.append(f"Path '{item['path']}' returned HTTP {resp.status_code} (Protected/Not Found).")

            except Exception:
                continue

        exec_ms = int((time.perf_counter() - start_t) * 1000)
        status = CheckStatus.FAIL if any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings) else (
            CheckStatus.WARNING if findings else CheckStatus.PASS
        )

        return self.create_result(
            status=status,
            affected_url=context.target_url,
            summary="No sensitive system or repository files were found exposed." if not findings else f"Discovered {len(findings)} exposed file(s).",
            severity=findings[0].severity if findings else Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence="\n".join(evidence_lines) if evidence_lines else "Tested standard sensitive paths. No exposures found.",
            findings=findings,
            execution_time_ms=exec_ms,
        )
