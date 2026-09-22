"""
Check: Insecure Data Storage & Exposed Dumps
Checks if sensitive data is stored insecurely or exposed via database dumps and unencrypted storage files.
Category 1: Critical Vulnerabilities (High Priority)
"""

import time
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

STORAGE_PROBES = [
    ("/dump.sql", "SQL Database Dump", ["CREATE TABLE", "INSERT INTO", "VALUES ("]),
    ("/backup.sql", "SQL Database Backup", ["CREATE TABLE", "INSERT INTO", "VALUES ("]),
    ("/database.sql", "Database Dump File", ["CREATE TABLE", "INSERT INTO", "VALUES ("]),
    ("/users.sql", "User Credentials Dump", ["INSERT INTO", "password", "email"]),
    ("/database.sqlite", "SQLite Database File", ["SQLite format 3"]),
    ("/db.sqlite3", "Django/Python SQLite DB", ["SQLite format 3"]),
    ("/app.db", "Application Database File", ["SQLite format 3"]),
    ("/data.db", "Data Store File", ["SQLite format 3"]),
]


class DataStorageCheck(SecurityCheck):
    check_id = "sec-data-storage-01"
    name = "Insecure Data Storage"
    category = "Category 1: Critical Vulnerabilities"
    description = "Probes for publicly accessible database dumps (.sql), SQLite stores (.db), and unencrypted data files exposing customer records or credentials."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        exposed_files = []

        try:
            for path, desc, signatures in STORAGE_PROBES:
                probe_url = f"{context.origin}{path}"
                try:
                    resp = await client.get(probe_url, max_bytes=32768)
                    if resp.status_code == 200:
                        content_sample = resp.text or ""
                        # Verify signatures
                        if any(sig in content_sample for sig in signatures):
                            exposed_files.append(path)
                            findings.append(
                                FindingItem(
                                    check_id=self.check_id,
                                    title=f"Publicly Accessible Database Dump or Storage File at '{path}'",
                                    category=self.category,
                                    severity=Severity.CRITICAL,
                                    confidence=Confidence.HIGH,
                                    affected_url=probe_url,
                                    description=(
                                        f"A sensitive data storage asset ({desc}) was found publicly accessible at '{path}'. "
                                        "The response content matches database storage signatures, indicating that internal database records "
                                        "or credential dumps are directly downloadable without authentication."
                                    ),
                                    impact=(
                                        "Catastrophic data breach: immediate compromise of all user accounts, plaintext passwords, "
                                        "cryptographic salts, personal identifiable information (PII), and proprietary records."
                                    ),
                                    evidence=f"Path: {path}\nAsset: {desc}\nStatus: {resp.status_code}\nMatched Signatures: {', '.join([s for s in signatures if s in content_sample])}",
                                    remediation=(
                                        "Immediately delete or restrict access to database dumps in the web root. "
                                        "Configure web server rules to deny access to .sql, .db, and .sqlite files. "
                                        "Verify that all passwords in databases are hashed using salted Argon2id or bcrypt."
                                    ),
                                    references=[
                                        "https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure",
                                        "https://cwe.mitre.org/data/definitions/312.html",
                                    ],
                                )
                            )
                except Exception:
                    pass

            exec_ms = int((time.perf_counter() - start_t) * 1000)

            if findings:
                return self.create_result(
                    status=CheckStatus.FAIL,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    summary=f"Critical insecure data storage exposure: {len(findings)} database file(s) accessible ({', '.join(exposed_files)}).",
                    evidence="\n".join([f.evidence for f in findings]),
                    remediation="Remove database dumps from public docroots and enforce encryption at rest.",
                    references=["https://cwe.mitre.org/data/definitions/312.html"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary="No exposed database dumps or unencrypted storage files identified.",
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"Insecure data storage check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
