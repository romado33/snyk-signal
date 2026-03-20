"""
Generates exec_summary.md — CISO / leadership-facing, plain language risk narrative.
"""
from datetime import datetime, timezone
from app.models import Finding, ScanSummary, PolicyDecision, ScanType


def _scan_type_label(t: ScanType) -> str:
    return {
        ScanType.oss: "Open Source Dependencies",
        ScanType.code: "Proprietary Code (SAST)",
        ScanType.iac: "Infrastructure as Code",
        ScanType.container: "Container Images",
    }.get(t, t.value)


def generate(findings: list[Finding], summary: ScanSummary, project_name: str) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    blocked = [f for f in findings if f.policy_decision == PolicyDecision.block]
    fixed_available = [f for f in findings if f.fix_available]

    # Group by scan type
    by_type: dict[str, list[Finding]] = {}
    for f in findings:
        key = f.scan_type.value
        by_type.setdefault(key, []).append(f)

    # Compute quick win: % of findings that have a fix right now
    pct_fixable = (
        round(len(fixed_available) / summary.total * 100) if summary.total > 0 else 0
    )

    # Risk headline
    if summary.critical > 0:
        headline = (
            f"**{summary.critical} critical {'vulnerability' if summary.critical == 1 else 'vulnerabilities'}** "
            f"require immediate attention."
        )
    elif summary.high > 0:
        headline = (
            f"No critical vulnerabilities detected. "
            f"**{summary.high} high-severity {'issue' if summary.high == 1 else 'issues'}** "
            f"should be prioritised in the next sprint."
        )
    else:
        headline = (
            "No critical or high-severity vulnerabilities detected. "
            "Posture is relatively healthy — focus on medium findings and hardening."
        )

    lines = [
        f"# Snyk Signal — Executive Security Summary",
        f"**Project:** {project_name}  ",
        f"**Report Date:** {now}  ",
        "",
        "---",
        "",
        "## Headline",
        "",
        headline,
        "",
        "---",
        "",
        "## Risk Snapshot",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Total findings | {summary.total} |",
        f"| Critical | {summary.critical} |",
        f"| High | {summary.high} |",
        f"| Medium | {summary.medium} |",
        f"| Low | {summary.low} |",
        f"| **Blocked (must fix)** | **{summary.blocked}** |",
        f"| Warned (fix soon) | {summary.warned} |",
        f"| Fix available right now | {len(fixed_available)} ({pct_fixable}%) |",
        "",
        "---",
        "",
        "## Findings by Scan Type",
        "",
    ]

    for scan_type, type_findings in by_type.items():
        crits = sum(1 for f in type_findings if f.severity.value == "critical")
        highs = sum(1 for f in type_findings if f.severity.value == "high")
        label = _scan_type_label(ScanType(scan_type))
        lines.append(
            f"- **{label}**: {len(type_findings)} findings "
            f"({crits} critical, {highs} high)"
        )

    lines += [
        "",
        "---",
        "",
        "## Recommended 2-Week Remediation Plan",
        "",
        "### Week 1 — Fix Now",
        "",
    ]

    if blocked:
        lines.append("Address all **BLOCK** policy findings. Top priorities:")
        lines.append("")
        for f in blocked[:5]:
            fix_note = f"Fix: upgrade to `{f.fix_version}`" if f.fix_version else "No automated fix — manual review required"
            lines.append(f"1. **{f.title}** ({f.severity.value.upper()}, risk score {f.risk_score})  ")
            lines.append(f"   {fix_note}")
            lines.append("")
    else:
        lines.append("_No BLOCK-level findings. Proceed to Week 2._")
        lines.append("")

    lines += [
        "### Week 2 — Harden",
        "",
        "Resolve WARN-level findings and establish policy baselines:",
        "",
        "- Configure Snyk policy gates in CI/CD to enforce BLOCK rules automatically",
        "- Review WARN findings with engineering leads for sprint inclusion",
        "- Enable Snyk PR checks on all active repositories",
        "- Schedule monthly SBOM review to track supply chain drift",
        "",
        "---",
        "",
        "## Quick Win",
        "",
        f"**{pct_fixable}% of findings have an available fix today.**  ",
        "Running `snyk fix` or updating flagged packages in your package manager resolves "
        "these immediately with no code changes required.",
        "",
        "---",
        "",
        "## AI-Generated Code Note",
        "",
        "If your team uses AI coding assistants (GitHub Copilot, Cursor, ChatGPT), "
        "Snyk Code and Open Source scans should be run on **every** AI-generated commit. "
        "AI-generated code frequently introduces insecure patterns and unpinned dependencies "
        "that are invisible without automated scanning.",
        "",
        "---",
        "_Generated by [Snyk Signal](https://github.com/your-handle/snyk-signal)_",
    ]

    return "\n".join(lines)
