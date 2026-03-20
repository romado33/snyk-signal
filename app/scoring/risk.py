"""
Risk-based prioritization engine.

Computes a 0-100 risk score for each finding and applies a policy decision
(block / warn / accept) based on config/policy.yml rules.

Score formula (configurable weights in policy.yml):
  severity       (0.45)  -- critical=1.0, high=0.75, medium=0.45, low=0.15
  fix_available  (0.25)  -- penalises unfixed findings less (they can't act on them)
  criticality    (0.20)  -- tier1=1.0, tier2=0.6, tier3=0.3, unknown=0.5
  exploit_maturity(0.10) -- mature=1.0, proof-of-concept=0.6, no-known=0.2, no-data=0.1
"""
import logging
import yaml
from pathlib import Path
from app.models import Finding, PolicyDecision, Severity

logger = logging.getLogger("snyk_signal.scoring")

SEVERITY_SCORES = {
    Severity.critical: 1.0,
    Severity.high: 0.75,
    Severity.medium: 0.45,
    Severity.low: 0.15,
    Severity.info: 0.05,
}

EXPLOIT_SCORES = {
    "mature": 1.0,
    "proof-of-concept": 0.6,
    "no-known-exploit": 0.2,
    "no-data": 0.1,
}

TIER_SCORES = {
    "tier1": 1.0,
    "tier2": 0.6,
    "tier3": 0.3,
}

_policy_cache: dict[str, dict] = {}


def _load_policy(policy_path: str = "/data/config/policy.yml") -> dict:
    if policy_path in _policy_cache:
        return _policy_cache[policy_path]

    p = Path(policy_path)
    if not p.exists():
        p = Path(__file__).parent.parent.parent / "config" / "policy.yml"
    with open(p, "r") as f:
        policy = yaml.safe_load(f)

    weights = policy.get("scoring_weights", {})
    total = sum(weights.values())
    if weights and abs(total - 1.0) > 0.01:
        logger.warning(
            "Scoring weights sum to %.3f (expected 1.0) — normalizing", total
        )
        for key in weights:
            weights[key] = weights[key] / total

    _policy_cache[policy_path] = policy
    logger.info("Loaded policy from %s", p)
    return policy


def _get_tier(project: str | None, service_criticality: dict) -> str:
    if not project:
        return "unknown"
    proj_lower = project.lower()
    for tier, names in service_criticality.items():
        if any(n.lower() in proj_lower for n in names):
            return tier
    return "unknown"


def _apply_policy(finding: Finding, rules: dict) -> PolicyDecision:
    for rule in rules.get("block", []):
        sev_match = rule.get("severity") == finding.severity.value
        fix_required = rule.get("fix_available")
        if sev_match:
            if fix_required is None or fix_required == finding.fix_available:
                return PolicyDecision.block

    for rule in rules.get("warn", []):
        sev_match = rule.get("severity") == finding.severity.value
        fix_required = rule.get("fix_available")
        if sev_match:
            if fix_required is None or fix_required == finding.fix_available:
                return PolicyDecision.warn

    return PolicyDecision.accept


def score_findings(findings: list[Finding], policy_path: str = "/data/config/policy.yml") -> list[Finding]:
    try:
        policy = _load_policy(policy_path)
    except Exception as exc:
        logger.error("Failed to load policy: %s — using defaults", exc)
        policy = {"rules": {}, "service_criticality": {}, "scoring_weights": {}}

    weights = policy.get("scoring_weights", {})
    w_sev = weights.get("severity", 0.45)
    w_fix = weights.get("fix_available", 0.25)
    w_crit = weights.get("service_criticality", 0.20)
    w_exploit = weights.get("exploit_maturity", 0.10)

    service_criticality = policy.get("service_criticality", {})
    rules = policy.get("rules", {})

    for finding in findings:
        sev_score = SEVERITY_SCORES.get(finding.severity, 0.15)

        fix_score = 1.0 if finding.fix_available else 0.4

        tier = _get_tier(finding.project, service_criticality)
        crit_score = TIER_SCORES.get(tier, 0.5)

        exploit_score = EXPLOIT_SCORES.get(finding.exploit_maturity or "no-data", 0.1)

        raw = (
            sev_score * w_sev +
            fix_score * w_fix +
            crit_score * w_crit +
            exploit_score * w_exploit
        )
        finding.risk_score = round(raw * 100, 1)
        finding.policy_decision = _apply_policy(finding, rules)

    return sorted(findings, key=lambda f: f.risk_score, reverse=True)
