from pydantic import BaseModel, Field
from typing import Optional, Literal
from enum import Enum


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class ScanType(str, Enum):
    oss = "open-source"
    code = "code"
    iac = "iac"
    container = "container"


class PolicyDecision(str, Enum):
    block = "block"
    warn = "warn"
    accept = "accept"


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    scan_type: ScanType
    package_or_rule: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    fix_available: bool = False
    fix_version: Optional[str] = None
    cve: Optional[list[str]] = Field(default_factory=list)
    cvss_score: Optional[float] = None
    exploit_maturity: Optional[str] = None
    description: Optional[str] = None
    remediation: Optional[str] = None
    project: Optional[str] = None

    risk_score: float = 0.0
    policy_decision: PolicyDecision = PolicyDecision.accept


class ScanSummary(BaseModel):
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    blocked: int = 0
    warned: int = 0
    accepted: int = 0
    fix_available_count: int = 0
    scan_types_present: list[str] = Field(default_factory=list)


class ReportPayload(BaseModel):
    findings: list[Finding]
    summary: ScanSummary
    project_name: str = "Unknown Project"
    scanned_at: str = ""
