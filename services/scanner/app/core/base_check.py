"""
Base SecurityCheck interface and TargetContext for SECORA.
"""

from abc import ABC, abstractmethod
from typing import List, Optional
from urllib.parse import urlparse
from pydantic import BaseModel
from ..models.schemas import (
    CheckResult,
    CheckStatus,
    FindingItem,
    FindingStatus,
    Severity,
    Confidence,
)
from .http_client import SafeHttpClient


class TargetContext(BaseModel):
    """Execution context for a scan target."""
    target_url: str
    hostname: str
    scheme: str
    port: int
    origin: str
    allow_private: bool = False

    @classmethod
    def from_url(cls, url: str, allow_private: bool = False) -> "TargetContext":
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        port_suffix = f":{port}" if (scheme == "https" and port != 443) or (scheme == "http" and port != 80) else ""
        origin = f"{scheme}://{hostname}{port_suffix}"
        return cls(
            target_url=url,
            hostname=hostname,
            scheme=scheme,
            port=port,
            origin=origin,
            allow_private=allow_private,
        )


class SecurityCheck(ABC):
    """Abstract base class for all SECORA security checks."""
    check_id: str
    name: str
    category: str
    description: str

    @abstractmethod
    async def run(self, context: TargetContext, client: SafeHttpClient) -> CheckResult:
        """Executes check against target context and returns CheckResult."""
        pass

    def create_result(
        self,
        status: CheckStatus,
        affected_url: str,
        summary: str,
        severity: Optional[Severity] = None,
        confidence: Optional[Confidence] = None,
        evidence: Optional[str] = None,
        remediation: Optional[str] = None,
        references: Optional[List[str]] = None,
        findings: Optional[List[FindingItem]] = None,
        execution_time_ms: int = 0,
        error_message: Optional[str] = None,
    ) -> CheckResult:
        return CheckResult(
            check_id=self.check_id,
            name=self.name,
            category=self.category,
            status=status,
            severity=severity,
            confidence=confidence,
            affected_url=affected_url,
            summary=summary,
            evidence=evidence,
            remediation=remediation,
            references=references or [],
            findings=findings or [],
            execution_time_ms=execution_time_ms,
            error_message=error_message,
        )
