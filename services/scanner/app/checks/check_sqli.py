"""
Check: SQL Injection (SQLi)
Tests if user-supplied input is properly sanitized before being used in database queries.
Category 1: Critical Vulnerabilities (High Priority)
"""

import time
import re
from typing import List
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

# Common database error regex patterns (non-destructive detection)
SQL_ERROR_PATTERNS = [
    (r"you have an error in your sql syntax", "MySQL"),
    (r"warning:\s*mysql_", "MySQL"),
    (r"unclosed quotation mark after the character string", "MSSQL"),
    (r"microsoft ole db provider for odbc drivers", "MSSQL"),
    (r"pg_query\(\):\s*query failed:", "PostgreSQL"),
    (r"syntax error at or near", "PostgreSQL"),
    (r"ora-[0-9]{5}", "Oracle"),
    (r"sqlite3::sqlexception", "SQLite"),
    (r"sqlite error", "SQLite"),
    (r"near \".*\": syntax error", "SQLite"),
    (r"org\.hibernate\.exception", "Hibernate/JPA"),
    (r"driver.*sql.*syntax", "Generic SQL"),
    (r"unexpected token in statement", "SQL Engine"),
]


class SqliCheck(SecurityCheck):
    check_id = "sec-sqli-01"
    name = "SQL Injection (SQLi)"
    category = "Category 1: Critical Vulnerabilities"
    description = "Tests if input parameters are susceptible to SQL syntax manipulation or database error disclosure."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        tested_params: List[str] = []
        detected_errors: List[str] = []

        try:
            # Baseline request
            base_resp = await client.get(context.target_url)
            parsed = urlparse(context.target_url)
            params = parse_qs(parsed.query)

            # Test query parameters if present, or test standard search/query params
            params_to_test = dict(params)
            if not params_to_test:
                # Test standard probe parameter: ?q=1 and ?search=1
                params_to_test = {"q": ["test"], "search": ["1"]}

            for param_name in list(params_to_test.keys())[:3]:
                tested_params.append(param_name)
                # Non-destructive test probe
                probe_val = "1' OR '1'='1"
                test_query = dict(params_to_test)
                test_query[param_name] = [probe_val]
                new_query = urlencode(test_query, doseq=True)
                test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

                probe_resp = await client.get(test_url)
                body_lower = (probe_resp.text or "").lower()

                # Check for SQL error patterns in response
                for pattern, db_type in SQL_ERROR_PATTERNS:
                    match = re.search(pattern, body_lower)
                    if match:
                        detected_errors.append(f"{db_type}: '{match.group(0)}' in parameter '{param_name}'")
                        findings.append(
                            FindingItem(
                                check_id=self.check_id,
                                title=f"SQL Database Error Disclosure via Parameter '{param_name}'",
                                category=self.category,
                                severity=Severity.CRITICAL,
                                confidence=Confidence.HIGH,
                                affected_url=test_url,
                                description=(
                                    f"The application returned a database error signature ({db_type}) when tested with a "
                                    f"special character probe in parameter '{param_name}'. This strongly indicates that user input "
                                    "is concatenated directly into dynamic SQL queries without parameterized binding."
                                ),
                                impact=(
                                    "Severe vulnerability allowing attackers to bypass authentication, read or modify sensitive database records, "
                                    "execute administrative database operations, or achieve full host compromise."
                                ),
                                evidence=f"Parameter: {param_name}\nProbe: {probe_val}\nMatched Pattern: {match.group(0)}\nHTTP Status: {probe_resp.status_code}",
                                remediation=(
                                    "Use parameterized queries (prepared statements) or Object-Relational Mapping (ORM) frameworks for all database interactions. "
                                    "Never concatenate unsanitized user input into raw SQL queries. Disable verbose database error displays in production environments."
                                ),
                                references=[
                                    "https://owasp.org/www-community/attacks/SQL_Injection",
                                    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                                    "https://cwe.mitre.org/data/definitions/89.html",
                                ],
                            )
                        )
                        break

            exec_ms = int((time.perf_counter() - start_t) * 1000)

            if findings:
                return self.create_result(
                    status=CheckStatus.FAIL,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    summary=f"SQL Injection indicator detected across parameters: {', '.join(detected_errors)}.",
                    evidence="\n".join(detected_errors),
                    remediation="Employ parameterized SQL statements and disable database error leaks.",
                    references=["https://owasp.org/www-community/attacks/SQL_Injection"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary=f"No SQL syntax error leak or unhandled database exception observed across tested parameters ({', '.join(tested_params)}).",
                remediation="Ensure all database access layers continue to use parameterized queries and ORMs.",
                references=["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"SQL injection check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
