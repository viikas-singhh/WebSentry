"""
Check 9: Technology Detection
Detects web servers, application frameworks, and front-end libraries using headers,
meta tags, and script references. All findings are classified as Informational.
"""

import time
import re
from typing import List, Set
from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


TECH_SIGNATURES = [
    {"name": "Next.js", "category": "Web Framework", "header": "x-powered-by", "pattern": re.compile(r'next\.js', re.I)},
    {"name": "Next.js", "category": "Web Framework", "body": re.compile(r'/_next/static/|__NEXT_DATA__', re.I)},
    {"name": "React", "category": "JavaScript Library", "body": re.compile(r'react(-dom)?(\.production|\.development)?\.js|data-reactroot', re.I)},
    {"name": "Vue.js", "category": "JavaScript Framework", "body": re.compile(r'vue(\.min)?\.js|data-v-[a-f0-9]', re.I)},
    {"name": "WordPress", "category": "CMS", "body": re.compile(r'/wp-content/|/wp-includes/|<meta name="generator" content="WordPress', re.I)},
    {"name": "PHP", "category": "Language/Platform", "header": "x-powered-by", "pattern": re.compile(r'php', re.I)},
    {"name": "Express", "category": "Web Framework", "header": "x-powered-by", "pattern": re.compile(r'express', re.I)},
    {"name": "ASP.NET", "category": "Web Framework", "header": "x-powered-by", "pattern": re.compile(r'asp\.net', re.I)},
    {"name": "Nginx", "category": "Web Server", "header": "server", "pattern": re.compile(r'nginx', re.I)},
    {"name": "Apache", "category": "Web Server", "header": "server", "pattern": re.compile(r'apache', re.I)},
    {"name": "Cloudflare", "category": "CDN / Reverse Proxy", "header": "server", "pattern": re.compile(r'cloudflare', re.I)},
    {"name": "Bootstrap", "category": "UI Framework", "body": re.compile(r'bootstrap(\.min)?\.(css|js)', re.I)},
    {"name": "jQuery", "category": "JavaScript Library", "body": re.compile(r'jquery(-[0-9\.]+)?(\.min)?\.js', re.I)},
]


class TechDetectionCheck(SecurityCheck):
    check_id = "sec-tech-01"
    name = "Technology Fingerprinting"
    category = "Category 4: Information Gathering & Fingerprinting"
    description = "Passively identifies server technologies, frameworks, CMS platforms, and client-side libraries."

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings: List[FindingItem] = []
        detected_techs: Set[str] = set()
        evidence_lines = []

        try:
            resp = await client.get(context.target_url)
        except Exception as e:
            exec_ms = int((time.perf_counter() - start_t) * 1000)
            return self.create_result(
                status=CheckStatus.ERROR,
                affected_url=context.target_url,
                summary="Failed to fetch target for technology detection.",
                error_message=str(e),
                execution_time_ms=exec_ms,
            )

        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.text

        # 1. Header signatures
        for sig in TECH_SIGNATURES:
            if "header" in sig:
                h_val = headers.get(sig["header"])
                if h_val and sig["pattern"].search(h_val):
                    tech_desc = f"{sig['name']} ({sig['category']})"
                    if tech_desc not in detected_techs:
                        detected_techs.add(tech_desc)
                        evidence_lines.append(f"Header '{sig['header']}: {h_val}' -> Identified {sig['name']}")

            # 2. Body signatures
            if "body" in sig and sig["name"] not in [t.split(" (")[0] for t in detected_techs]:
                if sig["body"].search(body):
                    tech_desc = f"{sig['name']} ({sig['category']})"
                    detected_techs.add(tech_desc)
                    evidence_lines.append(f"HTML Content Marker -> Identified {sig['name']}")

        # Generator meta tag
        generator_match = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']+)["\']', body, re.IGNORECASE)
        if generator_match:
            gen_val = generator_match.group(1).strip()
            evidence_lines.append(f"Meta tag: generator='{gen_val}'")
            detected_techs.add(f"{gen_val} (Generator Meta)")

        # Generate informational findings
        if detected_techs:
            tech_list_str = ", ".join(sorted(detected_techs))
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Identified Application Technologies",
                    category=self.category,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    affected_url=context.target_url,
                    description=f"The following software components and frameworks were fingerprinted: {tech_list_str}.",
                    impact="Disclosing technology stacks simplifies attacker reconnaissance by narrowing down candidate exploit catalogs.",
                    evidence="\n".join(evidence_lines),
                    remediation="Minimize exposed version details and banner headers (e.g. Server, X-Powered-By).",
                    references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"],
                )
            )

        exec_ms = int((time.perf_counter() - start_t) * 1000)

        return self.create_result(
            status=CheckStatus.PASS,
            affected_url=context.target_url,
            summary=f"Detected {len(detected_techs)} technology signature(s)." if detected_techs else "No distinct technology signatures identified.",
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence="\n".join(evidence_lines) if evidence_lines else "No specific server or framework headers revealed.",
            findings=findings,
            execution_time_ms=exec_ms,
        )
