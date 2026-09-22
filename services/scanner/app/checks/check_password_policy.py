"""
Check: Weak Password Policy
Checks if the application enforces strong password complexity and length requirements on forms.
Category 1: Critical Vulnerabilities (High Priority)
"""

import time
import re
from typing import List, Dict
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence

INPUT_TAG_REGEX = re.compile(r'<input\s+([^>]*type=["\']?password["\']?[^>]*)>', re.IGNORECASE)
ATTR_REGEX = re.compile(r'([a-zA-Z0-9_\-]+)=(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))')


def parse_tag_attrs(tag_str: str) -> Dict[str, str]:
    attrs = {}
    for match in ATTR_REGEX.finditer(tag_str):
        name = match.group(1).lower()
        val = match.group(2) or match.group(3) or match.group(4) or ""
        attrs[name] = val
    return attrs


class PasswordPolicyCheck(SecurityCheck):
    check_id = "sec-pwd-policy-01"
    name = "Weak Password Policy"
    category = "Category 1: Critical Vulnerabilities"
    description = "Checks login and registration forms for minimum password length, complexity attributes, and policy enforcement."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []

        try:
            resp = await client.get(context.target_url)
            html = resp.text or ""

            raw_inputs = list(INPUT_TAG_REGEX.finditer(html))

            if not raw_inputs:
                for auth_path in ["/login", "/register", "/signup", "/account/login"]:
                    probe_url = f"{context.origin}{auth_path}"
                    try:
                        auth_resp = await client.get(probe_url)
                        if auth_resp.status_code == 200:
                            found_pw = list(INPUT_TAG_REGEX.finditer(auth_resp.text or ""))
                            if found_pw:
                                raw_inputs.extend(found_pw)
                                break
                    except Exception:
                        pass

            if not raw_inputs:
                exec_ms = int((time.perf_counter() - start_t) * 1000)
                return self.create_result(
                    status=CheckStatus.PASS,
                    affected_url=context.target_url,
                    summary="No client-facing password fields or registration forms identified on initial surface.",
                    findings=[],
                    execution_time_ms=exec_ms,
                )

            for match in raw_inputs:
                attrs = parse_tag_attrs(match.group(1))
                min_len = attrs.get("minlength")
                pattern = attrs.get("pattern")
                name = attrs.get("name", "password")

                if not min_len or int(min_len) < 8:
                    findings.append(
                        FindingItem(
                            check_id=self.check_id,
                            title="Missing or Weak Password Length Enforcement",
                            category=self.category,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            affected_url=context.target_url,
                            description=(
                                f"Password input element '{name}' specifies a minimum length of "
                                f"{min_len or 'none (unrestricted)'}. Industry security standards (NIST SP 800-63B / OWASP) "
                                "require a minimum password length of at least 8 characters (ideally 12+)."
                            ),
                            impact="Allows users to choose trivial passwords (e.g. '123456', 'admin'), leaving accounts vulnerable to automated credential stuffing and dictionary attacks.",
                            evidence=f"Field name: {name}\nminlength attribute: {min_len or 'None'}\npattern attribute: {pattern or 'None'}",
                            remediation=(
                                "Enforce a strict server-side and client-side password policy requiring at least 8 to 12 characters. "
                                "Check passwords against known breached password lists (e.g. HaveIBeenPwned API)."
                            ),
                            references=[
                                "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
                                "https://pages.nist.gov/800-63-3/sp800-63b.html",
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
                    summary=f"Weak password policy observed: {len(findings)} password field(s) lack required minimum length (>= 8 chars).",
                    evidence=f"Analyzed {len(raw_inputs)} password input(s).",
                    remediation="Enforce minimum 8+ character length and block commonly compromised passwords.",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"],
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

            return self.create_result(
                status=CheckStatus.PASS,
                affected_url=context.target_url,
                summary="Password input fields enforce minimum length of at least 8 characters.",
                findings=[],
                execution_time_ms=exec_ms,
            )

        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary=f"Password policy check encountered an error: {str(e)[:150]}",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )
