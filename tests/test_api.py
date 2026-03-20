"""Tests for the FastAPI endpoints."""
import io
import json


class TestHealthEndpoint:
    def test_health_returns_ok(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"

    def test_health_no_auth_required(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200


class TestDashboard:
    def test_dashboard_returns_html(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        assert "text/html" in resp.headers["content-type"]
        assert "Snyk Signal" in resp.text


class TestReportEndpoint:
    def test_report_returns_payload(self, client):
        resp = client.get("/api/report?project=demo")
        assert resp.status_code == 200
        data = resp.json()
        assert "findings" in data
        assert "summary" in data
        assert data["summary"]["total"] > 0

    def test_report_contains_scored_findings(self, client):
        resp = client.get("/api/report?project=demo")
        data = resp.json()
        for f in data["findings"]:
            assert f["risk_score"] > 0
            assert f["policy_decision"] in ("block", "warn", "accept")


class TestSummaryEndpoint:
    def test_summary_returns_stats(self, client):
        resp = client.get("/api/summary?project=demo")
        assert resp.status_code == 200
        data = resp.json()
        assert "summary" in data
        assert "top5" in data
        assert len(data["top5"]) <= 5


class TestFindingsEndpoint:
    def test_findings_filter_by_severity(self, client):
        resp = client.get("/api/findings?severity=critical")
        assert resp.status_code == 200
        data = resp.json()
        for f in data["findings"]:
            assert f["severity"] == "critical"

    def test_findings_filter_by_decision(self, client):
        resp = client.get("/api/findings?decision=block")
        assert resp.status_code == 200
        data = resp.json()
        for f in data["findings"]:
            assert f["policy_decision"] == "block"


class TestIngestEndpoint:
    def test_ingest_rejects_dotfile(self, client):
        resp = client.post(
            "/api/ingest",
            files={"file": (".hidden.json", b"{}", "application/json")},
        )
        assert resp.status_code == 400

    def test_ingest_rejects_path_traversal(self, client):
        resp = client.post(
            "/api/ingest",
            files={"file": ("../../etc/passwd", b"x", "application/json")},
        )
        assert resp.status_code in (400, 200)
        if resp.status_code == 200:
            data = resp.json()
            assert ".." not in data["file"]


class TestDownloadEndpoint:
    def test_download_404_for_unknown_file(self, client):
        resp = client.get("/api/download/evil.sh")
        assert resp.status_code == 404

    def test_download_after_report(self, client):
        client.get("/api/report?project=demo")
        resp = client.get("/api/download/triage.md")
        assert resp.status_code == 200
