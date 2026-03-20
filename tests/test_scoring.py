"""Tests for the risk scoring and policy engine."""
import pytest
from app.models import Finding, Severity, ScanType, PolicyDecision
from app.scoring.risk import score_findings, _apply_policy, _get_tier, SEVERITY_SCORES


def _make_finding(**overrides) -> Finding:
    defaults = dict(
        id="test-001",
        title="Test vulnerability",
        severity=Severity.high,
        scan_type=ScanType.oss,
        fix_available=True,
        project="api-service",
    )
    defaults.update(overrides)
    return Finding(**defaults)


class TestScoring:
    def test_critical_scores_higher_than_low(self, policy_path):
        findings = [
            _make_finding(id="crit", severity=Severity.critical),
            _make_finding(id="low", severity=Severity.low),
        ]
        scored = score_findings(findings, policy_path=policy_path)
        crit = next(f for f in scored if f.id == "crit")
        low = next(f for f in scored if f.id == "low")
        assert crit.risk_score > low.risk_score

    def test_fix_available_increases_score(self, policy_path):
        findings = [
            _make_finding(id="fixable", fix_available=True),
            _make_finding(id="no-fix", fix_available=False),
        ]
        scored = score_findings(findings, policy_path=policy_path)
        fixable = next(f for f in scored if f.id == "fixable")
        no_fix = next(f for f in scored if f.id == "no-fix")
        assert fixable.risk_score > no_fix.risk_score

    def test_sorted_descending(self, policy_path):
        findings = [
            _make_finding(id="low", severity=Severity.low),
            _make_finding(id="crit", severity=Severity.critical),
            _make_finding(id="med", severity=Severity.medium),
        ]
        scored = score_findings(findings, policy_path=policy_path)
        scores = [f.risk_score for f in scored]
        assert scores == sorted(scores, reverse=True)

    def test_score_range_0_to_100(self, policy_path):
        findings = [
            _make_finding(id="crit", severity=Severity.critical, exploit_maturity="mature"),
            _make_finding(id="info", severity=Severity.info, fix_available=False, exploit_maturity="no-data"),
        ]
        scored = score_findings(findings, policy_path=policy_path)
        for f in scored:
            assert 0 <= f.risk_score <= 100

    def test_empty_findings(self, policy_path):
        scored = score_findings([], policy_path=policy_path)
        assert scored == []

    def test_fallback_on_missing_policy(self, tmp_path):
        findings = [_make_finding()]
        scored = score_findings(findings, policy_path=str(tmp_path / "nonexistent.yml"))
        assert len(scored) == 1
        assert scored[0].risk_score > 0


class TestPolicyEngine:
    def test_critical_blocked(self, policy_path):
        findings = [_make_finding(severity=Severity.critical)]
        scored = score_findings(findings, policy_path=policy_path)
        assert scored[0].policy_decision == PolicyDecision.block

    def test_high_with_fix_blocked(self, policy_path):
        findings = [_make_finding(severity=Severity.high, fix_available=True)]
        scored = score_findings(findings, policy_path=policy_path)
        assert scored[0].policy_decision == PolicyDecision.block

    def test_high_without_fix_warned(self, policy_path):
        findings = [_make_finding(severity=Severity.high, fix_available=False)]
        scored = score_findings(findings, policy_path=policy_path)
        assert scored[0].policy_decision == PolicyDecision.warn

    def test_medium_warned(self, policy_path):
        findings = [_make_finding(severity=Severity.medium)]
        scored = score_findings(findings, policy_path=policy_path)
        assert scored[0].policy_decision == PolicyDecision.warn

    def test_low_accepted(self, policy_path):
        findings = [_make_finding(severity=Severity.low)]
        scored = score_findings(findings, policy_path=policy_path)
        assert scored[0].policy_decision == PolicyDecision.accept


class TestTierMapping:
    def test_tier1_services(self):
        criticality = {"tier1": ["api", "auth", "payment"]}
        assert _get_tier("api-service", criticality) == "tier1"
        assert _get_tier("auth-gateway", criticality) == "tier1"

    def test_unknown_project(self):
        criticality = {"tier1": ["api"]}
        assert _get_tier("random-service", criticality) == "unknown"

    def test_none_project(self):
        assert _get_tier(None, {"tier1": ["api"]}) == "unknown"
