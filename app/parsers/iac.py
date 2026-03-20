"""
Parser for `snyk iac test --json` output (Infrastructure as Code scanning).
"""
import json
import hashlib  # noqa: used for sha256 content hashing, not cryptography
from typing import Any
from app.models import Finding, Severity, ScanType


SEVERITY_MAP = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "low": Severity.low,
    "info": Severity.info,
}


def parse(data: dict[str, Any], project: str = "unknown") -> list[Finding]:
    findings: list[Finding] = []

    results = data if isinstance(data, list) else [data]

    for result in results:
        target_file = result.get("targetFile", "")
        proj_name = result.get("projectName") or project

        for issue in result.get("infrastructureAsCodeIssues", []):
            severity_raw = issue.get("severity", "low").lower()
            severity = SEVERITY_MAP.get(severity_raw, Severity.low)

            issue_id = issue.get("id", "unknown")
            unique_id = hashlib.sha256(
                f"{issue_id}:{target_file}:{proj_name}".encode()
            ).hexdigest()[:12]

            findings.append(Finding(
                id=unique_id,
                title=issue.get("title", "IaC misconfiguration"),
                severity=severity,
                scan_type=ScanType.iac,
                package_or_rule=issue_id,
                file_path=target_file,
                line_number=issue.get("lineNumber"),
                fix_available=bool(issue.get("resolve")),
                description=issue.get("impact", ""),
                remediation=issue.get("resolve", ""),
                project=proj_name,
            ))

    return findings


def parse_file(path: str, project: str = "unknown") -> list[Finding]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return parse(data, project)
