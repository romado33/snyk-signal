"""
Parser for `snyk test --json` output (Open Source / dependency scanning).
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

EXPLOIT_MATURITY_MAP = {
    "mature": 1.0,
    "proof-of-concept": 0.6,
    "no-known-exploit": 0.2,
    "no-data": 0.1,
}


def parse(data: dict[str, Any], project: str = "unknown") -> list[Finding]:
    findings: list[Finding] = []

    # snyk test --json can return a single result or a list of results
    results = data if isinstance(data, list) else [data]

    for result in results:
        vulnerabilities = result.get("vulnerabilities", [])
        proj_name = result.get("projectName") or project

        for vuln in vulnerabilities:
            vuln_id = vuln.get("id", "")
            unique_id = hashlib.sha256(
                f"{vuln_id}:{vuln.get('packageName')}:{proj_name}".encode()
            ).hexdigest()[:12]

            severity_raw = vuln.get("severity", "low").lower()
            severity = SEVERITY_MAP.get(severity_raw, Severity.low)

            # Fix available if upgradePath has a non-empty entry
            upgrade_path = vuln.get("upgradePath", [])
            fix_available = any(upgrade_path)
            fix_version = None
            if fix_available and len(upgrade_path) > 1 and upgrade_path[1]:
                fix_version = str(upgrade_path[1]).split("@")[-1]

            cves = vuln.get("identifiers", {}).get("CVE", [])
            cvss = vuln.get("cvssScore")

            exploit_raw = vuln.get("exploit", "no-data").lower().replace(" ", "-")
            exploit_maturity = exploit_raw if exploit_raw in EXPLOIT_MATURITY_MAP else "no-data"

            findings.append(Finding(
                id=unique_id,
                title=vuln.get("title", "Unknown vulnerability"),
                severity=severity,
                scan_type=ScanType.oss,
                package_or_rule=f"{vuln.get('packageName')}@{vuln.get('version')}",
                fix_available=fix_available,
                fix_version=fix_version,
                cve=cves,
                cvss_score=float(cvss) if cvss is not None else None,
                exploit_maturity=exploit_maturity,
                description=vuln.get("description", ""),
                remediation=vuln.get("fixedIn", [None])[0] if vuln.get("fixedIn") else None,
                project=proj_name,
            ))

    return findings


def parse_file(path: str, project: str = "unknown") -> list[Finding]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return parse(data, project)
