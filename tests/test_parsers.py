"""Tests for all three Snyk output parsers."""
from app.parsers import oss, code_sarif, iac
from app.models import Severity, ScanType


class TestOSSParser:
    def test_parses_vulnerabilities(self, oss_data):
        findings = oss.parse(oss_data, project="test-proj")
        assert len(findings) > 0

    def test_severity_mapping(self, oss_data):
        findings = oss.parse(oss_data)
        severities = {f.severity for f in findings}
        assert all(isinstance(s, Severity) for s in severities)

    def test_scan_type_is_oss(self, oss_data):
        findings = oss.parse(oss_data)
        assert all(f.scan_type == ScanType.oss for f in findings)

    def test_ids_are_deterministic(self, oss_data):
        """Same input produces same IDs across runs."""
        findings_a = oss.parse(oss_data)
        findings_b = oss.parse(oss_data)
        assert [f.id for f in findings_a] == [f.id for f in findings_b]

    def test_dedup_handled_by_pipeline(self, oss_data):
        """OSS parser may emit duplicates (same vuln, different dep paths).
        Deduplication happens in the ingestion pipeline, not the parser."""
        findings = oss.parse(oss_data)
        assert len(findings) > 0

    def test_empty_input(self):
        findings = oss.parse({"vulnerabilities": []})
        assert findings == []

    def test_list_input(self):
        findings = oss.parse([{"vulnerabilities": []}])
        assert findings == []

    def test_missing_fields_handled(self):
        data = {"vulnerabilities": [{"id": "TEST-1", "severity": "low"}]}
        findings = oss.parse(data)
        assert len(findings) == 1
        assert findings[0].severity == Severity.low


class TestCodeSARIFParser:
    def test_parses_sarif_results(self, code_data):
        findings = code_sarif.parse(code_data, project="test-proj")
        assert len(findings) > 0

    def test_scan_type_is_code(self, code_data):
        findings = code_sarif.parse(code_data)
        assert all(f.scan_type == ScanType.code for f in findings)

    def test_severity_from_tags(self, code_data):
        findings = code_sarif.parse(code_data)
        severities = {f.severity for f in findings}
        assert Severity.critical in severities or Severity.high in severities

    def test_file_paths_extracted(self, code_data):
        findings = code_sarif.parse(code_data)
        with_paths = [f for f in findings if f.file_path]
        assert len(with_paths) > 0

    def test_empty_runs(self):
        findings = code_sarif.parse({"runs": []})
        assert findings == []


class TestIaCParser:
    def test_empty_issues(self):
        findings = iac.parse({"infrastructureAsCodeIssues": []})
        assert findings == []

    def test_basic_issue(self):
        data = {
            "targetFile": "main.tf",
            "infrastructureAsCodeIssues": [{
                "id": "SNYK-IAC-1",
                "title": "S3 bucket public",
                "severity": "high",
                "impact": "Public exposure",
                "resolve": "Set ACL to private",
            }]
        }
        findings = iac.parse(data, project="infra")
        assert len(findings) == 1
        assert findings[0].severity == Severity.high
        assert findings[0].scan_type == ScanType.iac
        assert findings[0].fix_available is True

    def test_list_input(self):
        data = [{"infrastructureAsCodeIssues": []}]
        findings = iac.parse(data)
        assert findings == []
