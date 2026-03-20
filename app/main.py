"""
Snyk Signal — FastAPI backend
Ingests Snyk scan outputs, scores findings, and serves a dashboard + reports.
"""
import os
import json
import logging
import secrets
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks, Security
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import APIKeyHeader

from app.models import Finding, ScanSummary, ReportPayload, PolicyDecision, ScanType
from app.parsers import oss, code_sarif, iac
from app.scoring.risk import score_findings
from app.reports import triage, exec_summary

logger = logging.getLogger("snyk_signal")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)

_base = Path(__file__).parent.parent


def _resolve_dir(env_key: str, docker_path: str, local_fallback: str) -> Path:
    if os.getenv(env_key):
        return Path(os.environ[env_key])
    docker = Path(docker_path)
    if docker.exists():
        return docker
    return _base / local_fallback


SCANS_DIR = _resolve_dir("SCANS_DIR", "/data/scans", "samples/snyk-outputs")
OUT_DIR = _resolve_dir("OUT_DIR", "/data/out", "out")
CONFIG_DIR = _resolve_dir("CONFIG_DIR", "/data/config", "config")
POLICY_PATH = str(CONFIG_DIR / "policy.yml")

OUT_DIR.mkdir(parents=True, exist_ok=True)

# ─── API Key Auth ────────────────────────────────────────────────────────────
# Set SNYK_SIGNAL_API_KEY in .env to enable. When unset, auth is skipped (dev mode).
API_KEY = os.getenv("SNYK_SIGNAL_API_KEY", "")
_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def _verify_api_key(api_key: str = Security(_api_key_header)):
    if not API_KEY:
        return  # auth disabled in dev mode
    if not api_key or not secrets.compare_digest(api_key, API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


app = FastAPI(
    title="Snyk Signal",
    description="Risk-based prioritization and reporting layer for Snyk findings",
    version="1.1.0",
)

static_dir = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


# ─── Pipeline Cache ──────────────────────────────────────────────────────────
# Avoids re-parsing every JSON file on every request.

class _PipelineCache:
    def __init__(self):
        self.payload: ReportPayload | None = None
        self._scan_dir_mtime: float = 0.0
        self._project: str = ""

    def _dir_mtime(self, scan_dir: Path) -> float:
        """Latest mtime across all JSON files in the scan directory."""
        try:
            return max(
                (p.stat().st_mtime for p in scan_dir.glob("*.json")),
                default=0.0,
            )
        except OSError:
            return 0.0

    def get(self, project: str) -> ReportPayload:
        current_mtime = self._dir_mtime(SCANS_DIR)
        if (
            self.payload is not None
            and self._project == project
            and current_mtime == self._scan_dir_mtime
        ):
            logger.debug("Pipeline cache hit for project=%s", project)
            return self.payload

        logger.info("Running pipeline for project=%s (cache miss)", project)
        raw = _ingest_scan_dir(SCANS_DIR, project)
        scored = score_findings(raw, policy_path=POLICY_PATH)
        summary = _build_summary(scored)
        self.payload = ReportPayload(
            findings=scored,
            summary=summary,
            project_name=project,
            scanned_at=datetime.now(timezone.utc).isoformat(),
        )
        self._scan_dir_mtime = current_mtime
        self._project = project
        return self.payload

    def invalidate(self):
        self.payload = None


_cache = _PipelineCache()


# ─── Helpers ────────────────────────────────────────────────────────────────

def _build_summary(findings: list[Finding]) -> ScanSummary:
    s = ScanSummary()
    s.total = len(findings)
    for f in findings:
        if f.severity.value == "critical":
            s.critical += 1
        elif f.severity.value == "high":
            s.high += 1
        elif f.severity.value == "medium":
            s.medium += 1
        elif f.severity.value == "info":
            s.info += 1
        else:
            s.low += 1
        if f.policy_decision == PolicyDecision.block:
            s.blocked += 1
        elif f.policy_decision == PolicyDecision.warn:
            s.warned += 1
        else:
            s.accepted += 1
        if f.fix_available:
            s.fix_available_count += 1
    s.scan_types_present = list({f.scan_type.value for f in findings})
    return s


def _ingest_scan_dir(scan_dir: Path, project_name: str = "demo") -> list[Finding]:
    """Auto-detect and parse all Snyk output files in a directory."""
    findings: list[Finding] = []
    seen_ids: set[str] = set()

    for path in scan_dir.glob("*.json"):
        try:
            with open(path) as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Skipping %s: %s", path.name, exc)
            continue

        name = path.stem.lower()
        parsed: list[Finding] = []

        if "code" in name or "sarif" in name or data.get("runs"):
            parsed = code_sarif.parse(data, project=project_name)
        elif "iac" in name or "infrastructureAsCodeIssues" in str(data)[:200]:
            parsed = iac.parse(data, project=project_name)
        else:
            try:
                parsed = oss.parse(data, project=project_name)
            except Exception as exc:
                logger.warning("OSS parse failed for %s: %s", path.name, exc)

        for finding in parsed:
            if finding.id not in seen_ids:
                seen_ids.add(finding.id)
                findings.append(finding)

        logger.info("Parsed %s: %d findings (%s)", path.name, len(parsed), name)

    logger.info("Total ingested: %d unique findings", len(findings))
    return findings


def _write_reports(payload: ReportPayload) -> None:
    triage_md = triage.generate(payload.findings, payload.summary, payload.project_name)
    exec_md = exec_summary.generate(payload.findings, payload.summary, payload.project_name)

    (OUT_DIR / "triage.md").write_text(triage_md, encoding="utf-8")
    (OUT_DIR / "exec_summary.md").write_text(exec_md, encoding="utf-8")
    (OUT_DIR / "findings.json").write_text(
        json.dumps([f.model_dump() for f in payload.findings], indent=2),
        encoding="utf-8",
    )
    (OUT_DIR / "summary.json").write_text(
        json.dumps(payload.summary.model_dump(), indent=2),
        encoding="utf-8",
    )
    logger.info("Reports written to %s", OUT_DIR)


# ─── Routes ─────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def dashboard():
    html_path = static_dir / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.get("/api/report", dependencies=[Security(_verify_api_key)])
async def get_report(project: str = "demo"):
    """Main endpoint: ingest scan files, score, return full payload."""
    payload = _cache.get(project)
    _write_reports(payload)
    return payload


@app.get("/api/summary", dependencies=[Security(_verify_api_key)])
async def get_summary(project: str = "demo"):
    """Quick summary stats only — used by n8n for Slack/email dispatch."""
    payload = _cache.get(project)
    return {
        "project": project,
        "summary": payload.summary.model_dump(),
        "top5": [f.model_dump() for f in payload.findings[:5]],
        "scanned_at": payload.scanned_at,
    }


@app.post("/api/ingest", dependencies=[Security(_verify_api_key)])
async def ingest_file(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    project: str = "demo",
):
    """Accept a Snyk output file upload (from CI/CD or n8n)."""
    safe_name = Path(file.filename).name
    if not safe_name or safe_name.startswith("."):
        raise HTTPException(status_code=400, detail="Invalid filename")
    dest = SCANS_DIR / safe_name
    SCANS_DIR.mkdir(parents=True, exist_ok=True)
    content = await file.read()
    dest.write_bytes(content)
    logger.info("Ingested file: %s (%d bytes)", safe_name, len(content))

    _cache.invalidate()
    payload = _cache.get(project)
    background_tasks.add_task(_write_reports, payload)
    return {"status": "accepted", "file": safe_name, "project": project}


@app.get("/api/findings", dependencies=[Security(_verify_api_key)])
async def get_findings(
    project: str = "demo",
    severity: str = None,
    decision: str = None,
    scan_type: str = None,
):
    """Filtered findings — used by dashboard JS."""
    payload = _cache.get(project)
    results = payload.findings

    if severity:
        results = [f for f in results if f.severity.value == severity.lower()]
    if decision:
        results = [f for f in results if f.policy_decision.value == decision.lower()]
    if scan_type:
        results = [f for f in results if f.scan_type.value == scan_type.lower()]

    return {"findings": [f.model_dump() for f in results], "total": len(results)}


@app.get("/api/download/{filename}", dependencies=[Security(_verify_api_key)])
async def download_report(filename: str):
    """Download a generated report file."""
    allowed = {"triage.md", "exec_summary.md", "findings.json", "summary.json"}
    if filename not in allowed:
        raise HTTPException(status_code=404)
    path = OUT_DIR / filename
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report not yet generated. Call /api/report first.")
    return FileResponse(str(path), filename=filename)


@app.get("/health")
async def health():
    return {"status": "ok", "version": "1.1.0"}
