# ⚡ Snyk Signal

> A risk-based prioritization and reporting layer for Snyk findings.  
> Built to demonstrate how an Implementation Consultant reduces security noise,  
> communicates risk clearly, and drives remediation at scale.

---

## The Problem

Snyk surfaces a lot of findings. Real customers get overwhelmed:

- Developers don't know what to fix first
- Security teams can't communicate risk to leadership
- CI/CD pipelines block on noise, not signal
- No one has a clear "fix now vs. fix later vs. accept" view

**Snyk Signal solves this.** It sits above Snyk's output and produces three things every customer needs:
1. A risk-scored **developer triage** — ranked by real priority, not just severity
2. A plain-language **executive summary** — what leadership actually needs to see
3. A **policy report** — what should block CI, warn, or be accepted

---

## Demo in 60 Seconds

```bash
# 1. Clone + configure
cp .env.example .env
# Add your SNYK_TOKEN to .env

# 2. Start everything
docker compose up -d

# 3. Open the dashboard
open http://localhost:8000
```

The dashboard loads immediately with sample findings.  
Drop your own Snyk JSON/SARIF outputs into `samples/snyk-outputs/` and hit **Refresh**.

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     Docker Compose                       │
│                                                          │
│  ┌─────────────┐    ┌──────────────┐    ┌────────────┐  │
│  │  Snyk CLI   │───▶│  FastAPI     │───▶│  Web UI    │  │
│  │  (scanner)  │    │  (processor) │    │  (browser) │  │
│  └─────────────┘    └──────┬───────┘    └────────────┘  │
│                             │                            │
│                      ┌──────▼───────┐                   │
│                      │    n8n       │                    │
│                      │ (scheduler + │                    │
│                      │  notifier)   │                    │
│                      └──────────────┘                    │
└─────────────────────────────────────────────────────────┘
```

### Data Flow

```
Snyk scan outputs (JSON/SARIF)
        │
        ▼
   Auto-detection          ← detects OSS / Code / IaC / Container
        │
        ▼
   Normalisation           ← unified Finding model
        │
        ▼
   Business-Context Score  ← Snyk Priority Score data + your service_criticality tiers
        │
        ▼
   Policy Engine           ← policy.yml → BLOCK / WARN / ACCEPT
        │
      ┌─┴──────────────────────────────┐
      ▼                                ▼
  Dashboard (browser)            Markdown reports
  /api/findings                  triage.md
  /api/summary                   exec_summary.md
                                 findings.json
```

---

## Business-Context Score

Snyk already computes an excellent [Priority Score](https://snyk.io/blog/snyk-priority-score/) (0–1000) based on CVSS, exploit maturity, reachability, and fix availability. **Snyk Signal doesn't replace that** — it adds the one dimension Snyk can't know on its own: *your* business context.

Snyk has no way of knowing that your `payment-api` repo is tier-1 critical while your `internal-admin` repo is tier-3. A critical finding in a public-facing payment service is not the same risk as the same CVE in a developer tool used by two people. This score layers that context on top.

Each finding gets a **0–100 business-context score**:

| Factor | Weight | Source |
|---|---|---|
| Severity | 45% | From Snyk output |
| Fix Available | 25% | From Snyk output |
| **Service Criticality** | **20%** | **From your `policy.yml` — Snyk can't know this** |
| Exploit Maturity | 10% | From Snyk output |

The first, second, and fourth factors come directly from Snyk. The third — service criticality — is what you define per customer based on their architecture. That's the additive layer.

Weights are configurable in `config/policy.yml`.

---

## Policy Engine

`config/policy.yml` defines what gets **blocked**, **warned**, or **accepted**:

```yaml
rules:
  block:
    - severity: critical
    - severity: high
      fix_available: true   # Block high only when fixable

  warn:
    - severity: high
      fix_available: false  # Warn on high with no fix yet
    - severity: medium

  accept:
    - severity: low
```

This is the conversation Implementation Consultants have with every customer:  
*"What should block your pipeline? What should you track?"*

---

## Scan Types Supported

| Type | Snyk Product | Output Format |
|---|---|---|
| Open Source dependencies | Snyk Open Source | JSON (`snyk test --json`) |
| Proprietary code (SAST) | Snyk Code | SARIF (`snyk code test --sarif`) |
| Infrastructure as Code | Snyk IaC | JSON (`snyk iac test --json`) |

Drop any of these files into `samples/snyk-outputs/` — the parser auto-detects the type.

---

## n8n Automation

n8n orchestrates the daily workflow:

- **9am weekdays**: fetches the risk summary from the API
- **If BLOCK findings exist**: formats a Slack alert with top findings + links
- **If clean**: posts a green status + regenerates reports
- Import `n8n/flows/snyk-signal-workflow.json` into n8n at http://localhost:5678

---

## Running a Real Scan

```bash
# Set your token
export SNYK_TOKEN=your_token_here

# Sign up free at https://app.snyk.io (no credit card required)
# Free tier includes: Snyk Code (100 scans/month), Open Source, Container, IaC

# Run against the demo target app
bash scripts/scan.sh ./target-app snyk-signal-demo

# Or any repo
bash scripts/scan.sh /path/to/your/repo your-project-name
```

The script saves scan outputs to `samples/snyk-outputs/` and the dashboard auto-refreshes.

---

## Target App

`target-app/` is a deliberately vulnerable Python Flask app used to generate interesting demo findings:

| Vulnerability | Type | CWE |
|---|---|---|
| SQL Injection | Snyk Code | CWE-89 |
| Command Injection | Snyk Code | CWE-78 |
| Insecure Deserialization (pickle) | Snyk Code | CWE-502 |
| Path Traversal | Snyk Code | CWE-22 |
| Hardcoded Secret | Snyk Code | CWE-798 |
| PyYAML RCE (CVE-2017-18342) | Snyk Open Source | CVSS 9.8 |
| Flask DoS (CVE-2018-1000656) | Snyk Open Source | CVSS 7.5 |

---

## Project Structure

```
snyk-signal/
├── app/
│   ├── main.py              # FastAPI app (routes, orchestration)
│   ├── models.py            # Pydantic data models
│   ├── parsers/
│   │   ├── oss.py           # Snyk Open Source JSON parser
│   │   ├── code_sarif.py    # Snyk Code SARIF parser
│   │   └── iac.py           # Snyk IaC JSON parser
│   ├── scoring/
│   │   └── risk.py          # Risk scoring + policy engine
│   ├── reports/
│   │   ├── triage.py        # Developer triage markdown
│   │   └── exec_summary.py  # Executive summary markdown
│   └── static/
│       └── index.html       # Dashboard (vanilla JS, no framework)
├── config/
│   └── policy.yml           # Configurable block/warn/accept rules
├── n8n/
│   └── flows/               # Exportable n8n workflow
├── samples/
│   └── snyk-outputs/        # Drop scan files here
├── scripts/
│   └── scan.sh              # Automated scan runner
├── target-app/              # Deliberately vulnerable demo app
├── out/                     # Generated reports (triage.md, exec_summary.md)
├── docker-compose.yml
├── Dockerfile
└── .env.example
```

---

## API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/` | GET | Dashboard web UI |
| `/api/report` | GET | Full scan → score → report pipeline |
| `/api/summary` | GET | Summary stats + top 5 findings (used by n8n) |
| `/api/findings` | GET | Filtered findings (severity, decision, scan_type) |
| `/api/ingest` | POST | Upload a scan file from CI/CD |
| `/api/download/{file}` | GET | Download generated report |
| `/health` | GET | Health check |

---

## Why I Built This

Snyk is excellent at finding vulnerabilities. It has a great dashboard, a solid Priority Score, and strong integrations. The gap isn't detection — it's **what happens after**.

Real customers struggle with three things Snyk doesn't solve out of the box:

1. **Business context.** Snyk doesn't know which of your repos are customer-facing critical paths. A CVE in your payment API is not the same risk as the same CVE in an internal script.

2. **Cross-scan narrative.** Snyk shows findings per project, per scan type. Leadership needs one sentence: *"Your biggest risk right now is X, fixing Y removes 40% of critical findings in two hours."* Nobody writes that for them.

3. **Portable governance.** Snyk's reporting lives in the Snyk platform. Many customers need these artifacts in their own environment — in CI, in a ticket, in an email — without depending on Snyk's UI.

Snyk Signal produces those three missing pieces as a lightweight layer that consumes Snyk's outputs and adds customer-specific business context, plain-language narrative, and portable automation.

> *"This is the enablement layer I'd build with a customer during onboarding — taking what Snyk already does well and closing the gap between findings and action."*

---

## Resources

- [Snyk Free Plan](https://snyk.io/plans/) — no credit card required
- [The Secure Developer Podcast](https://snyk.io/podcasts/the-secure-developer/) — hosted by Danny Allan, Snyk CTO
- [Snyk Risk-Based Prioritization](https://snyk.io/blog/snyk-risk-score/)
- [SARIF Specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/)
