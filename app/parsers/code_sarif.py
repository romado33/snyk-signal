"""
Parser for `snyk code test --sarif` output (SAST / proprietary code scanning).
SARIF 2.1.0 format — https://docs.oasis-open.org/sarif/sarif/v2.1.0/
"""
import json
import hashlib  # noqa: used for sha256 content hashing, not cryptography
from typing import Any
from app.models import Finding, Severity, ScanType


LEVEL_TO_SEVERITY = {
    "error": Severity.high,
    "warning": Severity.medium,
    "note": Severity.low,
    "none": Severity.info,
}

SNYK_SEVERITY_MAP = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "low": Severity.low,
}


def _extract_severity(rule: dict, result: dict) -> Severity:
    # Snyk Code embeds severity in rule properties
    props = rule.get("properties", {})
    snyk_sev = props.get("tags", [])
    for tag in snyk_sev:
        lower = tag.lower()
        if lower in SNYK_SEVERITY_MAP:
            return SNYK_SEVERITY_MAP[lower]

    # Fall back to SARIF level
    level = result.get("level", "warning").lower()
    return LEVEL_TO_SEVERITY.get(level, Severity.medium)


def parse(data: dict[str, Any], project: str = "unknown") -> list[Finding]:
    findings: list[Finding] = []

    for run in data.get("runs", []):
        tool = run.get("tool", {})
        rules_by_id: dict[str, dict] = {}

        for rule in tool.get("driver", {}).get("rules", []):
            rules_by_id[rule.get("id", "")] = rule

        results = run.get("results", [])
        for result in results:
            rule_id = result.get("ruleId", "unknown")
            rule = rules_by_id.get(rule_id, {})

            # Primary location
            locations = result.get("locations", [])
            file_path = None
            line_number = None
            if locations:
                phys = locations[0].get("physicalLocation", {})
                file_path = phys.get("artifactLocation", {}).get("uri")
                line_number = phys.get("region", {}).get("startLine")

            message = result.get("message", {})
            title = rule.get("shortDescription", {}).get("text") or rule_id
            description = message.get("text") or rule.get("fullDescription", {}).get("text", "")

            severity = _extract_severity(rule, result)

            unique_id = hashlib.sha256(
                f"{rule_id}:{file_path}:{line_number}:{project}".encode()
            ).hexdigest()[:12]

            help_uri = rule.get("helpUri", "")
            remediation = rule.get("help", {}).get("text", "") or help_uri

            findings.append(Finding(
                id=unique_id,
                title=title,
                severity=severity,
                scan_type=ScanType.code,
                package_or_rule=rule_id,
                file_path=file_path,
                line_number=line_number,
                fix_available=False,
                description=description,
                remediation=remediation,
                project=project,
            ))

    return findings


def parse_file(path: str, project: str = "unknown") -> list[Finding]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return parse(data, project)
