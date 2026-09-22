"""
Check: Insecure Direct Object References (IDOR)
Tests if an attacker can access object records by manipulating sequential or predictable object identifiers in URLs.
Category 1: Critical Vulnerabilities (High Priority)
"""

import time
import re
from typing import List
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

# Common IDOR parameter names
IDOR_PARAM_NAMES = {"id", "user_id", "userid", "account_id", "profile_id", "order_id", "doc_id", "item_id", "uid"}
ID_PATH_REGEX = re.compile(r"/(user|account|profile|order|invoice|document|item)s?/([0-9]{1,8})(/.*)?$", re.IGNORECASE)


class IdorCheck(SecurityCheck):
    check_id = "sec-idor-01"
    name = "Insecure Direct Object References (IDOR)"
    category = "Category 1: Critical Vulnerabilities"
    description = "Tests for sequential or predictable object identifiers in URLs and parameters vulnerable to horizontal authorization bypass."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        parsed = urlparse(context.target_url)

        try:
            # 1. Check URL query parameters
            query_params = parse_qs(parsed.query)
            for param, vals in query_params.items():
                if param.lower() in IDOR_PARAM_NAMES and vals:
                    val = vals[0]
                    if val.isdigit():
                        # Try adjacent ID
                        adjacent_id = str(int(val) + 1)
                        test_query = dict(query_params)
                        test_query[param] = [adjacent_id]
                        new_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(test_query, doseq=True), parsed.fragment))

                        adj_resp = await client.get(new_url)
                        if adj_resp.status_code == 200 and len(adj_resp.text or "") > 200:
                            findings.append(
                                FindingItem(
                                    check_id=self.check_id,
                                    title=f"Potential Insecure Direct Object Reference (IDOR) on Parameter '{param}'",
                                    category=self.category,
                                    severity=Severity.HIGH,
                                    confidence=Confidence.MEDIUM,
                                    affected_url=new_url,
                                    description=(
                                        f"The URL exposes a sequential numerical identifier in parameter '{param}={val}'. Testing an adjacent "
                                        f"identifier ('{adjacent_id}') returned HTTP 200 OK without requiring re-authentication or access verification."
                                    ),
                                    impact="Attackers can enumerate and retrieve other users' confidential records, profiles, or orders by sequentially incrementing object IDs.",
                                    evidence=f"Original: {param}={val}\nTested: {param}={adjacent_id}\nHTTP Status: {adj_resp.status_code}\nResponse Size: {len(adj_resp.text or '')} bytes",
                                    remediation=(
                                        "Implement robust server-side authorization checks on every request to ensure the authenticated user owns or is permitted to access the requested resource. "
                                        "Use unpredictable cryptographically secure UUIDs/GUIDs or indirect reference maps instead of auto-incrementing integers."
                                    ),
                                    references=[
                                        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References",
                                        "https://cwe.mitre.org/data/definitions/639.html",
                                    ],
                                )
                            )

            # 2. Check URL path patterns
            path_match = ID_PATH_REGEX.search(parsed.path)
            if path_match:
                resource_type = path_match.group(1)
                num_id = path_match.group(2)
                adj_id = str(int(num_id) + 1)
                new_path = parsed.path.replace(f"/{num_id}", f"/{adj_id}", 1)
                new_url = urlunparse((parsed.scheme, parsed.netloc, new_path, parsed.params, parsed.query, parsed.fragment))

                adj_resp = await client.get(new_url)
                if adj_resp.status_code == 200 and len(adj_resp.text or "") > 200:
                    findings.append(
                        FindingItem(
                            check_id=self.check_id,
                            title=f"Predictable Object Reference in Path '/{resource_type}/{num_id}'",
                            category=self.category,
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            affected_url=new_url,
                            description=(
                                f"The resource path contains an auto-incrementing numerical identifier '/{num_id}'. "
                                f"Accessing adjacent resource '/{adj_id}' returned HTTP 200 OK without authorization enforcement."
                            ),
                            impact="Enables unauthorized resource harvesting across user records or administrative documents.",
                            evidence=f"Path: {parsed.path} -> {new_path}\nHTTP Status: {adj_resp.status_code}",
                            remediation="Validate access permissions against the authenticated session on the backend. Replace sequential IDs with UUIDv4.",
                            references=["https://cwe.mitre.org/data/definitions/639.html"],
                        )
                    )

            exec_ms = int((time.perf_counter() - start_t) * 1000)

            if findings:
                return self.create_result(
                    status=CheckStatus.WARNING,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    affected_url=context.target_url,
                    summary=f"Identified {len(findings)} potential IDOR exposure(s) with sequential resource IDs.",
                    evidence=findings[0].evidence,
                    remediation="Enforce server-side authorization matrices on all object accesses and adopt UUIDs.",
                    references=["https://cwe.mitre.org/data/definitions/639.html"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary="No unprotected sequential or predictable numerical object references detected in URL structure.",
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"IDOR check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
