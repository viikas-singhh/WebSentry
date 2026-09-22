"""
Check: Unprotected Administrative Functions
Checks if administrative endpoints are accessible without authentication.
Category 2: Common & Dangerous Vulnerabilities
"""

import time
import re
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

ADMIN_PATHS = [
    ("/admin/dashboard", "Admin Dashboard"),
    ("/admin/users", "User Management Interface"),
    ("/admin/settings", "System Settings Console"),
    ("/wp-admin/admin-ajax.php", "WordPress Admin Endpoint"),
    ("/administrator/index.php", "Joomla Administrator"),
    ("/backend/dashboard", "Backend Management Dashboard"),
    ("/controlpanel/", "Control Panel"),
    ("/api/admin/", "Administrative API Endpoint"),
]

AUTH_BYPASS_INDICATORS = [
    re.compile(r"(admin\s+dashboard|user\s+management|system\s+settings|manage\s+users|site\s+administration)", re.IGNORECASE),
    re.compile(r"(total\s+users|active\s+sessions|server\s+status|database\s+backup)", re.IGNORECASE),
]


class UnprotectedAdminCheck(SecurityCheck):
    check_id = "sec-unprotected-admin-01"
    name = "Unprotected Administrative Functions"
    category = "Category 2: Common & Dangerous Vulnerabilities"
    description = "Probes common administrative routes to verify that access control and authentication barriers are strictly enforced."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        exposed_admins = []

        try:
            for path, desc in ADMIN_PATHS:
                probe_url = f"{context.origin}{path}"
                try:
                    resp = await client.get(probe_url, max_bytes=32768)
                    # If it returns HTTP 200 without redirecting to a login page
                    if resp.status_code == 200 and not resp.is_redirect:
                        body = resp.text or ""
                        is_login_page = any(k in body.lower() for k in ["login", "sign in", "password", "authenticate"])
                        has_admin_content = any(p.search(body) for p in AUTH_BYPASS_INDICATORS)

                        if has_admin_content and not is_login_page:
                            exposed_admins.append(f"{desc} at '{path}'")
                            findings.append(
                                FindingItem(
                                    check_id=self.check_id,
                                    title=f"Unprotected Administrative Function at '{path}'",
                                    category=self.category,
                                    severity=Severity.CRITICAL,
                                    confidence=Confidence.HIGH,
                                    affected_url=probe_url,
                                    description=(
                                        f"The administrative interface '{desc}' at '{path}' responded with HTTP 200 OK "
                                        "and displayed administrative operational content without redirecting to a login page or requiring authorization credentials."
                                    ),
                                    impact="Unauthenticated visitors can execute privileged administrative operations, access customer records, and alter global application configuration.",
                                    evidence=f"Path: {path}\nStatus: {resp.status_code}\nAdmin Content Detected: Yes\nLogin Required: No",
                                    remediation=(
                                        "Implement strict authentication checks and Role-Based Access Control (RBAC) middleware for all administrative routes. "
                                        "Ensure unauthenticated requests are immediately denied (HTTP 401/403) or redirected to the authentication portal."
                                    ),
                                    references=[
                                        "https://owasp.org/www-project-top-ten/2017/A5_2017-Broken_Access_Control",
                                        "https://cwe.mitre.org/data/definitions/284.html",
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
                    summary=f"Unprotected administrative functions detected: {len(findings)} path(s) accessible without login.",
                    evidence="\n".join([f.evidence for f in findings]),
                    remediation="Apply authentication barriers and RBAC to all administrative endpoints.",
                    references=["https://cwe.mitre.org/data/definitions/284.html"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary="Administrative paths are protected by authentication or return access denied.",
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"Unprotected admin check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
