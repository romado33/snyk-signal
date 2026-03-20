# target-app

This is a **deliberately vulnerable** Python Flask app used as the scan target for the Snyk Signal demo.

It contains the following intentional vulnerabilities for demonstration purposes:

| Vulnerability | Location | CWE |
|---|---|---|
| SQL Injection | `/search` route | CWE-89 |
| Command Injection | `/run` route | CWE-78 |
| Insecure Deserialization | `/load` route | CWE-502 |
| Path Traversal | `/user/<id>` route | CWE-22 |
| Hardcoded Secret | `app.py` line 13 | CWE-798 |

Dependencies are pinned to old versions with known CVEs so Snyk Open Source also has findings to report.

**DO NOT deploy this app anywhere. It is for local demo scanning only.**
