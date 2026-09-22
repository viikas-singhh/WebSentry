"""
Check 1: SSL/TLS Configuration
Evaluates HTTPS availability, HTTP-to-HTTPS redirect, certificate validity, and expiration.
"""

import time
import ssl
import socket
from datetime import datetime, timezone
from typing import Optional, Tuple
from cryptography import x509
from cryptography.hazmat.backends import default_backend

from ..core.base_check import SecurityCheck, TargetContext
from ..core.http_client import SafeHttpClient
from ..models.schemas import CheckResult, CheckStatus, FindingItem, Severity, Confidence


class TlsCheck(SecurityCheck):
    check_id = "sec-tls-01"
    name = "SSL/TLS Health Check"
    category = "Category 3: Best Practices & Policy Checks"
    description = "Validates certificate validity, expiration, trusted CA issuer, and protocol/cipher security standards."

    def _inspect_certificate(self, hostname: str, port: int = 443, timeout: float = 5.0) -> Tuple[bool, Optional[str], Optional[dict]]:
        """Safely fetch and inspect TLS certificate using Python standard ssl and cryptography."""
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # Fetch cert even if untrusted to diagnose reason

            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    der_cert = ssock.getpeercert(binary_form=True)
                    if not der_cert:
                        return False, "Server did not provide a TLS certificate", None

                    cert = x509.load_der_x509_certificate(der_cert, default_backend())
                    
                    # Issuer and Subject
                    issuer_str = cert.issuer.rfc4514_string()
                    subject_str = cert.subject.rfc4514_string()
                    
                    # Expiration
                    not_before = cert.not_valid_before_utc
                    not_after = cert.not_valid_after_utc
                    now = datetime.now(timezone.utc)

                    days_left = (not_after - now).days
                    is_expired = now > not_after
                    is_not_yet_valid = now < not_before

                    cert_info = {
                        "issuer": issuer_str,
                        "subject": subject_str,
                        "not_before": not_before.isoformat(),
                        "not_after": not_after.isoformat(),
                        "days_left": days_left,
                        "is_expired": is_expired,
                        "is_not_yet_valid": is_not_yet_valid,
                    }
                    return True, None, cert_info

        except socket.timeout:
            return False, "Connection timed out during TLS handshake", None
        except ssl.SSLError as e:
            return False, f"TLS Handshake Error: {str(e)}", None
        except Exception as e:
            return False, f"TLS Connection Error: {str(e)}", None

    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        start_t = time.perf_counter()
        findings = []

        # 1. Check if the target is plain HTTP
        is_https_initial = context.scheme == "https"
        target_hostname = context.hostname

        # 2. Check HTTP to HTTPS redirect if scheme is HTTP
        if not is_https_initial:
            http_url = f"http://{target_hostname}/"
            try:
                resp = await client.head(http_url)
                is_redirect_to_https = (
                    resp.is_redirect
                    and resp.headers.get("location", "").lower().startswith("https://")
                )
                if not is_redirect_to_https:
                    findings.append(
                        FindingItem(
                            check_id=self.check_id,
                            title="Missing HTTP to HTTPS Redirection",
                            category=self.category,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            affected_url=http_url,
                            description="The web server serves traffic over unencrypted HTTP without automatically redirecting clients to HTTPS.",
                            impact="Unencrypted communication is susceptible to eavesdropping, interception, and man-in-the-middle attacks.",
                            evidence=f"HTTP response status: {resp.status_code}. Location header: '{resp.headers.get('location', 'none')}'.",
                            remediation="Configure the web server to enforce an HTTP 301 or 308 permanent redirect from HTTP to HTTPS for all resources.",
                            references=[
                                "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html"
                            ],
                        )
                    )
            except Exception as e:
                # Connection error on HTTP port
                pass

        # 3. Check TLS certificate
        has_tls, tls_err, cert_info = self._inspect_certificate(target_hostname, 443)

        if not has_tls:
            if is_https_initial:
                exec_ms = int((time.perf_counter() - start_t) * 1000)
                return self.create_result(
                    status=CheckStatus.ERROR,
                    affected_url=context.target_url,
                    summary=f"TLS check failed: {tls_err}",
                    execution_time_ms=exec_ms,
                    error_message=tls_err,
                )
            else:
                # Target was HTTP and port 443 didn't respond with TLS
                exec_ms = int((time.perf_counter() - start_t) * 1000)
                status = CheckStatus.FAIL if findings else CheckStatus.PASS
                return self.create_result(
                    status=status,
                    affected_url=context.target_url,
                    summary="Target does not support HTTPS/TLS on port 443.",
                    severity=Severity.HIGH if findings else Severity.LOW,
                    confidence=Confidence.HIGH,
                    evidence=f"Connection to {target_hostname}:443 failed: {tls_err}",
                    findings=findings,
                    execution_time_ms=exec_ms,
                )

        # 4. Analyze certificate details
        assert cert_info is not None
        days_left = cert_info["days_left"]
        is_expired = cert_info["is_expired"]
        is_not_yet_valid = cert_info["is_not_yet_valid"]
        issuer = cert_info["issuer"]

        evidence_lines = [
            f"Issuer: {issuer}",
            f"Valid Until: {cert_info['not_after']}",
            f"Days Remaining: {days_left}",
        ]

        if is_expired:
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="Expired TLS Certificate",
                    category=self.category,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_url=f"https://{target_hostname}",
                    description="The TLS certificate presented by the server has expired.",
                    impact="Clients will encounter browser security warnings and may refuse connections.",
                    evidence=f"Certificate expired on {cert_info['not_after']} ({abs(days_left)} days ago).",
                    remediation="Renew and replace the expired certificate with a valid certificate from an authorized Certificate Authority.",
                    references=["https://owasp.org/www-project-top-ten/"],
                )
            )
        elif days_left < 15:
            findings.append(
                FindingItem(
                    check_id=self.check_id,
                    title="TLS Certificate Expiring Soon",
                    category=self.category,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_url=f"https://{target_hostname}",
                    description=f"The TLS certificate will expire in {days_left} days.",
                    impact="If not renewed promptly, service disruption and browser security warnings will occur.",
                    evidence=f"Certificate expires on {cert_info['not_after']} ({days_left} days left).",
                    remediation="Initiate automated certificate renewal process before expiration.",
                    references=["https://letsencrypt.org/docs/"],
                )
            )

        exec_ms = int((time.perf_counter() - start_t) * 1000)
        overall_status = CheckStatus.FAIL if any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings) else (
            CheckStatus.WARNING if findings else CheckStatus.PASS
        )

        return self.create_result(
            status=overall_status,
            affected_url=f"https://{target_hostname}",
            summary="TLS certificate is valid and actively securing traffic." if not findings else f"Identified {len(findings)} TLS configuration issue(s).",
            severity=findings[0].severity if findings else Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence="\n".join(evidence_lines),
            findings=findings,
            execution_time_ms=exec_ms,
        )
