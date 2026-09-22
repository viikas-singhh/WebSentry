"""
Pydantic schemas and enums for SECORA Scanner Service.
"""

from enum import Enum
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field
from datetime import datetime


class ScanStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    COMPLETED_WITH_ERRORS = "COMPLETED_WITH_ERRORS"
    FAILED = "FAILED"


class CheckStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(str, Enum):
    OPEN = "OPEN"
    REVIEWED = "REVIEWED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    RESOLVED = "RESOLVED"


class FindingItem(BaseModel):
    id: Optional[str] = None
    check_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    status: FindingStatus = FindingStatus.OPEN
    affected_url: str
    description: str
    impact: str
    evidence: str
    remediation: str
    references: List[str] = Field(default_factory=list)


class CheckResult(BaseModel):
    check_id: str
    name: str
    category: str
    status: CheckStatus
    severity: Optional[Severity] = None
    confidence: Optional[Confidence] = None
    affected_url: str
    summary: str
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    findings: List[FindingItem] = Field(default_factory=list)
    execution_time_ms: int = 0
    error_message: Optional[str] = None


class ScanStartRequest(BaseModel):
    scan_id: str
    target_url: str
    scan_profile: str = "basic"
    environment: str = "Production"
    allow_private: bool = False


class ScanStartResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    target_url: str
    message: str


class ScanCheckProgress(BaseModel):
    check_id: str
    name: str
    category: str
    status: CheckStatus
    execution_time_ms: int = 0


class ScanStatusResponse(BaseModel):
    scan_id: str
    target_url: str
    status: ScanStatus
    current_check: Optional[str] = None
    completed_checks: int = 0
    total_checks: int = 10
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    checks: List[ScanCheckProgress] = Field(default_factory=list)


class ScanResultsResponse(BaseModel):
    scan_id: str
    target_url: str
    status: ScanStatus
    scan_profile: str
    environment: str
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    duration_seconds: float = 0.0
    total_checks: int
    passed: int
    failed: int
    warnings: int
    errors: int
    severity_summary: Dict[str, int]
    category_summary: Dict[str, int]
    check_results: List[CheckResult]
    findings: List[FindingItem]
    error_message: Optional[str] = None
