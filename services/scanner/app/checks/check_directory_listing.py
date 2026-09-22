"""
Check 6: Directory Listing
Checks a conservative set of safe paths (/assets/, /static/, /uploads/) to detect
unrestricted server directory listings. Avoids aggressive crawling and caps response sizes.
"""

import time
import re
from urllib.parse import urljoin
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


TEST_PATHS = ["/assets/", "/static/", "/uploads/"]
DIR_LISTING_PATTERNS = [
    re.compile(r'<title>\s*Index of\s+[^<]+</title>', re.IGNORECASE),
    re.compile(r'<h1>\s*Index of\s+[^<]+</h1>', re.IGNORECASE),
    re.compile(r'Directory listing for\s+', re.IGNORECASE),
    re.compile(r'\[To Parent Directory\]', re.IGNORECASE),
    re.compile(r'<a\s+href="[^"]*">\s*Parent Directory\s*</a>', re.IGNORECASE),
]


class DirectoryListingCheck(SecurityCheck):
    check_id = "sec-dirlist-01"
    name = "Directory Listing"
    category = "Category 2: Common & Dangerous Vulnerabilities"
    description = "Inspects standard static directories for exposed directory indexing and unauthenticated file enumeration."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        evidence_lines = []

        for path in TEST_PATHS:
            target_path_url = urljoin(context.origin, path)
            try:
                # Cap response at 32 KB to avoid downloading large listings
                resp = await client.get(target_path_url, max_bytes=32 * 1024)
                if resp.status_code == 200:
                    body = resp.text
                    is_listing = any(pattern.search(body) for pattern in DIR_LISTING_PATTERNS)
                    if is_listing:
                        evidence_lines.append(f"Directory index found at: {target_path_url} (HTTP 200)")
                        findings.append(
                            FindingItem(
                                check_id=self.check_id,
                                title=f"Exposed Directory Listing on '{path}'",
                                category=self.category,
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                affected_url=target_path_url,
                                description=f"The server allows directory browsing on the path '{path}'.",
                                impact="Attackers can enumerate sensitive files, backups, logs, or unlinked scripts stored in this folder.",
                                evidence=f"HTTP 200 returned on '{target_path_url}' with directory indexing markers (e.g. 'Index of').",
                                remediation="Disable automatic directory indexing in web server configuration (e.g., 'Options -Indexes' in Apache, or 'autoindex off;' in Nginx).",
                                references=[
                                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
                                ],
                            )
                        )
                    else:
                        evidence_lines.append(f"Path '{path}' returned standard application response without indexing.")
                else:
                    evidence_lines.append(f"Path '{path}' returned status {resp.status_code}.")

            except Exception:
                # Individual path failure does not abort scan
                continue

        exec_ms = int((time.perf_counter() - start_t) * 1000)
        status = CheckStatus.FAIL if findings else CheckStatus.PASS

        return self.create_result(
            status=status,
            affected_url=context.target_url,
            summary="No directory listing indicators discovered on tested paths." if not findings else f"Discovered {len(findings)} exposed directory listing(s).",
            severity=Severity.MEDIUM if findings else Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence="\n".join(evidence_lines) if evidence_lines else "Checked /assets/, /static/, /uploads/. No indexing detected.",
            findings=findings,
            execution_time_ms=exec_ms,
        )
