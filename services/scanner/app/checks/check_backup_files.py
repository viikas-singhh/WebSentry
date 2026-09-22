"""
Check 8: Backup File Exposure
Probes a safe, conservative set of backup filenames (/index.php.bak, /config.php.old, /backup.zip).
Enforces response size limits and never downloads archive payloads.
"""

import time
from urllib.parse import urljoin
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..core.sanitizer import sanitize_text
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


BACKUP_CANDIDATES = [
    {"path": "/index.php.bak", "type": "script_backup", "severity": Severity.MEDIUM},
    {"path": "/config.php.old", "type": "config_backup", "severity": Severity.HIGH},
    {"path": "/backup.zip", "type": "archive_backup", "severity": Severity.HIGH},
]


class BackupFilesCheck(SecurityCheck):
    check_id = "sec-backup-01"
    name = "Backup File Exposure"
    category = "Information Disclosure"
    description = "Checks for leftover editor backup, archive, or swap files exposed in the web root."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        evidence_lines = []

        for candidate in BACKUP_CANDIDATES:
            path = candidate["path"]
            target_url = urljoin(context.origin, path)

            try:
                # Use HEAD or small capped GET (max 4KB)
                resp = await client.get(target_url, max_bytes=4096)
                if resp.status_code == 200:
                    content_type = resp.headers.get("content-type", "").lower()
                    # Distinguish genuine backup file from SPA / HTML custom 404
                    is_html = "text/html" in content_type
                    body_start = resp.text[:200].lower()

                    if path.endswith(".zip") and ("zip" in content_type or "octet-stream" in content_type or not is_html):
                        evidence_lines.append(f"Exposed archive: {target_url} (Content-Type: {content_type})")
                        findings.append(
                            FindingItem(
                                check_id=self.check_id,
                                title=f"Exposed Backup Archive: '{path}'",
                                category=self.category,
                                severity=candidate["severity"],
                                confidence=Confidence.HIGH,
                                affected_url=target_url,
                                description=f"A backup archive file was discovered accessible at '{path}'.",
                                impact="Full or partial backups often contain source code, database dumps, and configuration secrets.",
                                evidence=f"HTTP 200 OK returned on {target_url}. Content-Type: {content_type}. (Download truncated by safety controls)",
                                remediation="Remove all archive and backup files from public web directories immediately.",
                                references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"],
                            )
                        )
                    elif (path.endswith(".bak") or path.endswith(".old")) and not (is_html and ("404" in body_start or "not found" in body_start)):
                        snippet = sanitize_text(resp.text[:150])
                        evidence_lines.append(f"Exposed backup file: {target_url} (Content-Type: {content_type})")
                        findings.append(
                            FindingItem(
                                check_id=self.check_id,
                                title=f"Exposed Backup File: '{path}'",
                                category=self.category,
                                severity=candidate["severity"],
                                confidence=Confidence.HIGH,
                                affected_url=target_url,
                                description=f"A backup file was discovered accessible at '{path}'.",
                                impact="Exposed backup scripts or config files can bypass server PHP/script interpreters and leak plain-text code.",
                                evidence=f"HTTP 200 OK on {target_url}.\nSanitized preview:\n{snippet}",
                                remediation="Delete or restrict access to all .bak, .old, and editor swap files.",
                                references=["https://owasp.org/"],
                            )
                        )
                    else:
                        evidence_lines.append(f"Path '{path}' returned HTTP 200 but content appears to be a generic HTML page.")
                else:
                    evidence_lines.append(f"Path '{path}' returned HTTP {resp.status_code}.")

            except Exception:
                continue

        exec_ms = int((time.perf_counter() - start_t) * 1000)
        status = CheckStatus.FAIL if any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings) else (
            CheckStatus.WARNING if findings else CheckStatus.PASS
        )

        return self.create_result(
            status=status,
            affected_url=context.target_url,
            summary="No exposed backup files detected on standard paths." if not findings else f"Discovered {len(findings)} exposed backup file(s).",
            severity=findings[0].severity if findings else Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence="\n".join(evidence_lines) if evidence_lines else "Tested standard backup extensions. None found.",
            findings=findings,
            execution_time_ms=exec_ms,
        )
