"""
Check: Default or Weak Credentials
Checks for common management panels, default installations, and default credential indicators.
Category 2: Common & Dangerous Vulnerabilities
"""

import time
import re
from typing import List
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

DEFAULT_PANEL_PROBES = [
    ("/admin/", "Administrative Panel", ["admin", "login", "password"]),
    ("/wp-login.php", "WordPress Admin Portal", ["user_login", "user_pass", "wordpress"]),
    ("/phpmyadmin/", "phpMyAdmin Database Portal", ["pma_username", "pma_password", "phpmyadmin"]),
    ("/manager/html", "Apache Tomcat Web Manager", ["tomcat", "manager"]),
    ("/solr/", "Apache Solr Dashboard", ["solr admin", "solr core"]),
    ("/grafana/login", "Grafana Dashboard", ["grafana", "login"]),
    ("/kibana/", "Kibana Dashboard", ["kibana"]),
]

DEFAULT_HINT_PATTERNS = [
    re.compile(r"default\s+(username|user|password|credentials)", re.IGNORECASE),
    re.compile(r"admin\s*:\s*admin", re.IGNORECASE),
    re.compile(r"initial\s+password", re.IGNORECASE),
    re.compile(r"first\s+time\s+setup", re.IGNORECASE),
]


class DefaultCredsCheck(SecurityCheck):
    check_id = "sec-default-creds-01"
    name = "Default or Weak Credentials"
    category = "Category 2: Common & Dangerous Vulnerabilities"
    description = "Scans for exposed administrative panels, database managers, and indicators of unconfigured default credentials."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        detected_panels = []

        try:
            for path, panel_name, keywords in DEFAULT_PANEL_PROBES:
                probe_url = f"{context.origin}{path}"
                try:
                    resp = await client.get(probe_url, max_bytes=32768)
                    if resp.status_code in (200, 401):
                        body = (resp.text or "").lower()
                        # Check keyword match
                        matched_kw = [kw for kw in keywords if kw in body]
                        if len(matched_kw) >= 2 or resp.status_code == 401:
                            has_default_hint = any(p.search(body) for p in DEFAULT_HINT_PATTERNS)
                            detected_panels.append(f"{panel_name} at {path}")

                            severity = Severity.HIGH if has_default_hint else Severity.MEDIUM
                            findings.append(
                                FindingItem(
                                    check_id=self.check_id,
                                    title=f"Exposed {panel_name} at '{path}'",
                                    category=self.category,
                                    severity=severity,
                                    confidence=Confidence.HIGH,
                                    affected_url=probe_url,
                                    description=(
                                        f"The administrative interface '{panel_name}' is reachable at '{path}' (HTTP {resp.status_code}). "
                                        f"{'Page content references default credential hints or setup messages. ' if has_default_hint else ''}"
                                        "Exposed management portals are heavily targeted by automated credential stuffing and default dictionary attacks."
                                    ),
                                    impact="Potential full administrative takeover if default or weak credentials (e.g. admin:admin, admin:password) remain unchanged.",
                                    evidence=f"Path: {path}\nStatus: {resp.status_code}\nDefault credential hint found: {has_default_hint}",
                                    remediation=(
                                        "Restrict access to administrative portals using IP allowlisting or VPN gating. "
                                        "Disable default accounts, enforce multi-factor authentication (MFA), and verify strong password policies."
                                    ),
                                    references=[
                                        "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration",
                                        "https://cwe.mitre.org/data/definitions/287.html",
                                    ],
                                )
                            )
                except Exception:
                    pass

            exec_ms = int((time.perf_counter() - start_t) * 1000)

            if findings:
                return self.create_result(
                    status=CheckStatus.WARNING,
                    severity=findings[0].severity,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    summary=f"Identified {len(findings)} exposed administrative portal(s) requiring credential hardening.",
                    evidence="\n".join([f.evidence for f in findings]),
                    remediation="Restrict administrative access and enforce multi-factor authentication.",
                    references=["https://cwe.mitre.org/data/definitions/287.html"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary="No exposed administrative panels or default credential indicators identified.",
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"Default credentials check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
