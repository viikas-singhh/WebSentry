"""
Scan Engine orchestrator for SECORA.
Runs registered checks in sequence, updates scan progress, handles errors gracefully,
and aggregates findings.
"""

import asyncio
import time
import traceback
from datetime import datetime, timezone
from typing import Dict, List, Optional, Callable, Awaitable

from ..models.schemas import (
    ScanStatus,
    CheckStatus,
    Severity,
    Confidence,
    CheckResult,
    FindingItem,
    ScanCheckProgress,
    ScanStatusResponse,
    ScanResultsResponse,
)
from .base_check import SecurityCheck, TargetContext
from .http_client import SafeHttpClient
from .ssrf import validate_target_url

# Import all checks across 4 categories
from ..checks.check_sqli import SqliCheck
from ..checks.check_xss import XssCheck
from ..checks.check_cookies import CookiesCheck
from ..checks.check_password_policy import PasswordPolicyCheck
from ..checks.check_idor import IdorCheck
from ..checks.check_data_transmission import DataTransmissionCheck
from ..checks.check_data_storage import DataStorageCheck
from ..checks.check_sensitive_files import SensitiveFilesCheck

from ..checks.check_default_creds import DefaultCredsCheck
from ..checks.check_verbose_errors import VerboseErrorsCheck
from ..checks.check_directory_listing import DirectoryListingCheck
from ..checks.check_unprotected_admin import UnprotectedAdminCheck
from ..checks.check_csrf import CsrfCheck
from ..checks.check_vuln_deps import VulnDepsCheck
from ..checks.check_cors import CorsCheck

from ..checks.check_headers import HeadersCheck
from ..checks.check_tls import TlsCheck
from ..checks.check_clickjacking import ClickjackingCheck

from ..checks.check_tech_detection import TechDetectionCheck
from ..checks.check_info_disclosure import InfoDisclosureCheck


ALL_CHECKS: List[SecurityCheck] = [
    # Category 1: Critical Vulnerabilities (High Priority)
    SqliCheck(),
    XssCheck(),
    CookiesCheck(),
    PasswordPolicyCheck(),
    IdorCheck(),
    DataTransmissionCheck(),
    DataStorageCheck(),
    SensitiveFilesCheck(),

    # Category 2: Common & Dangerous Vulnerabilities
    DefaultCredsCheck(),
    VerboseErrorsCheck(),
    DirectoryListingCheck(),
    UnprotectedAdminCheck(),
    CsrfCheck(),
    VulnDepsCheck(),
    CorsCheck(),

    # Category 3: Best Practices & Policy Checks
    HeadersCheck(),
    TlsCheck(),
    ClickjackingCheck(),

    # Category 4: Information Gathering & Fingerprinting
    TechDetectionCheck(),
    InfoDisclosureCheck(),
]


class ScanJob:
    """Represents an active or completed scan job in memory."""
    def __init__(
        self,
        scan_id: str,
        target_url: str,
        scan_profile: str = "basic",
        environment: str = "Production",
        allow_private: bool = False,
    ):
        self.scan_id = scan_id
        self.target_url = target_url
        self.scan_profile = scan_profile
        self.environment = environment
        self.allow_private = allow_private

        self.status = ScanStatus.QUEUED
        self.current_check: Optional[str] = None
        self.completed_checks = 0
        self.total_checks = len(ALL_CHECKS)
        self.started_at: Optional[datetime] = None
        self.completed_at: Optional[datetime] = None
        self.duration_seconds: float = 0.0
        self.error_message: Optional[str] = None

        self.check_progress_list: List[ScanCheckProgress] = []
        self.check_results: List[CheckResult] = []
        self.findings: List[FindingItem] = []

    def to_status_response(self) -> ScanStatusResponse:
        return ScanStatusResponse(
            scan_id=self.scan_id,
            target_url=self.target_url,
            status=self.status,
            current_check=self.current_check,
            completed_checks=self.completed_checks,
            total_checks=self.total_checks,
            started_at=self.started_at,
            completed_at=self.completed_at,
            error_message=self.error_message,
            checks=self.check_progress_list,
        )

    def to_results_response(self) -> ScanResultsResponse:
        passed = sum(1 for c in self.check_results if c.status == CheckStatus.PASS)
        failed = sum(1 for c in self.check_results if c.status == CheckStatus.FAIL)
        warnings = sum(1 for c in self.check_results if c.status == CheckStatus.WARNING)
        errors = sum(1 for c in self.check_results if c.status == CheckStatus.ERROR)

        severity_summary = {
            "CRITICAL": sum(1 for f in self.findings if f.severity == Severity.CRITICAL),
            "HIGH": sum(1 for f in self.findings if f.severity == Severity.HIGH),
            "MEDIUM": sum(1 for f in self.findings if f.severity == Severity.MEDIUM),
            "LOW": sum(1 for f in self.findings if f.severity == Severity.LOW),
            "INFORMATIONAL": sum(1 for f in self.findings if f.severity == Severity.INFORMATIONAL),
        }

        category_summary: Dict[str, int] = {}
        for f in self.findings:
            category_summary[f.category] = category_summary.get(f.category, 0) + 1

        return ScanResultsResponse(
            scan_id=self.scan_id,
            target_url=self.target_url,
            status=self.status,
            scan_profile=self.scan_profile,
            environment=self.environment,
            started_at=self.started_at,
            completed_at=self.completed_at,
            duration_seconds=self.duration_seconds,
            total_checks=self.total_checks,
            passed=passed,
            failed=failed,
            warnings=warnings,
            errors=errors,
            severity_summary=severity_summary,
            category_summary=category_summary,
            check_results=self.check_results,
            findings=self.findings,
            error_message=self.error_message,
        )


class ScanEngine:
    """Manages scan job execution and storage."""
    def __init__(self):
        self.jobs: Dict[str, ScanJob] = {}

    def get_job(self, scan_id: str) -> Optional[ScanJob]:
        return self.jobs.get(scan_id)

    def create_job(
        self,
        scan_id: str,
        target_url: str,
        scan_profile: str = "basic",
        environment: str = "Production",
        allow_private: bool = False,
    ) -> ScanJob:
        job = ScanJob(
            scan_id=scan_id,
            target_url=target_url,
            scan_profile=scan_profile,
            environment=environment,
            allow_private=allow_private,
        )
        self.jobs[scan_id] = job
        return job

    async def execute_scan(self, job: ScanJob) -> None:
        """Executes all checks for the scan job asynchronously."""
        job.status = ScanStatus.RUNNING
        job.started_at = datetime.now(timezone.utc)
        start_mono = time.perf_counter()

        # Target and SSRF validation
        is_safe, err_msg, normalized_url = validate_target_url(
            job.target_url, allow_private=job.allow_private
        )
        if not is_safe:
            job.status = ScanStatus.FAILED
            job.error_message = f"Target validation failed: {err_msg}"
            job.completed_at = datetime.now(timezone.utc)
            job.duration_seconds = round(time.perf_counter() - start_mono, 2)
            return

        assert normalized_url is not None
        context = TargetContext.from_url(normalized_url, allow_private=job.allow_private)
        client = SafeHttpClient(allow_private=job.allow_private)

        for check in ALL_CHECKS:
            job.current_check = check.name
            try:
                result = await check.run(context, client)
            except Exception as e:
                # Catch any unhandled exception in an individual check
                result = check.create_result(
                    status=CheckStatus.ERROR,
                    affected_url=normalized_url,
                    summary=f"Internal error executing {check.name}",
                    error_message=f"{str(e)}: {traceback.format_exc(limit=2)}",
                )

            job.check_results.append(result)
            job.findings.extend(result.findings)

            job.check_progress_list.append(
                ScanCheckProgress(
                    check_id=check.check_id,
                    name=check.name,
                    category=check.category,
                    status=result.status,
                    execution_time_ms=result.execution_time_ms,
                )
            )
            job.completed_checks += 1

        job.current_check = None
        job.completed_at = datetime.now(timezone.utc)
        job.duration_seconds = round(time.perf_counter() - start_mono, 2)

        has_errors = any(c.status == CheckStatus.ERROR for c in job.check_results)
        if has_errors:
            job.status = ScanStatus.COMPLETED_WITH_ERRORS
        else:
            job.status = ScanStatus.COMPLETED
