# 🦡 Honeybadger Cred Sniffer

A self-hosted Active Directory offensive analysis platform built for pentesters. Upload BloodHound data and secretsdump output to get instant attack path discovery, ADCS misconfiguration detection, credential correlation, and exportable HTML reports — all from a browser UI running in a Podman container.

---

## !!! Important Notice
⚠️ Educational Use Only
- Honeybadger Cred Sniffer and all associated lab materials are intended strictly for learning, personal skill development, and use in isolated, controlled lab environments.
- These tools are designed to help security professionals understand Active Directory attack techniques in a safe, legal setting. 
- Do not use against any systems, networks, or infrastructure you do not own. If use outside of your lab, you must have explicit written permission to test. 
- Unauthorized use is illegal and unethical. The author and collaborators assumes no liability for misuse.

---
## Features

### BloodHound Analysis
- Upload SharpHound ZIP dumps or individual BloodHound JSON files
- Supports both legacy and BloodHound CE file formats with automatic timestamp/prefix stripping
- Parses users, groups, computers, domains, GPOs, OUs, certificate templates, and enterprise CAs

### Vulnerability Detection
| Check | Severity |
|---|---|
| AS-REP Roastable accounts | Critical |
| Kerberoastable accounts (SPN set) | High |
| Password not required flag | High |
| Unconstrained delegation (non-DC users) | Critical |
| Unconstrained delegation (non-DC computers) | Critical |
| ESC1 — Enrollee-supplied SAN | Critical |
| ESC2 — Any-purpose / no EKU template | High |
| ESC3 — Enrollment agent template | High |
| ESC4 — Writable certificate template ACL | High |
| ESC6 — CA allows SAN in all requests | Critical |
| ESC8 — CA web enrollment (NTLM relay target) | High |

### Attack Path Engine
- Graph-based BFS traversal toward Domain Admin and Enterprise Admin groups
- Edges extracted from ACEs, group memberships, local admin rights, and sessions across all BloodHound source files
- Returns up to 15 shortest paths, prioritised by hop count
- Path risk scoring — shorter paths receive higher scores

### Credential Analysis
Upload a `secretsdump` output and a `hashcat`/`john` potfile to detect:
- Cracked NTLM hashes matched against dumped accounts
- Password reuse clusters (same password across multiple accounts)
- Cracked privileged/admin accounts (pattern-matched)
- Accounts with empty passwords (NTLM hash `31d6cfe0...`)

### Cross-Correlation
Combine a BloodHound job with a Secrets job to surface the highest-risk findings:
- Cracked credentials that also have an active attack path to Domain Admin
- Results scored at `risk_score: 100` and flagged as critical

### Risk Scoring
Every finding includes a numeric `risk_score` (0–100) factoring in:
- Base severity (Critical=100, High=70, Medium=40, Low=15)
- Path hop count (shorter = higher score)
- Finding type multipliers (ESC1, ESC6, and unconstrained delegation are always full score)

### HTML Reporting
Generate a self-contained HTML report per job including all findings, severity badges, risk scores, and rendered attack chain visualisations.

---

## Requirements

- Podman (or Docker)
- Port `2014` available on the host

---

## Build & Run

```bash
podman build -t honeybadgercredsniffer .
podman run -p 2014:2014 honeybadgercredsniffer
```

---

## Usage

| Interface | URL |
|---|---|
| BloodHound Analysis | `http://localhost:2014/static/index.html` |
| Secrets Analyzer | `http://localhost:2014/static/secrets.html` |
| API Root | `http://localhost:2014/` |

### Typical Workflow

1. **Run SharpHound** on the target domain and collect the ZIP output.
2. Open the **BloodHound Analysis** page and upload the ZIP (or individual JSON files).
3. Review findings — attack paths, roastable accounts, and ADCS misconfigs are returned immediately.
4. *(Optional)* Run `secretsdump` and crack NTLM hashes with `hashcat`/`john`.
5. Open the **Secrets Analyzer** page and upload the secretsdump output and potfile.
6. *(Optional)* Use the **Correlate** endpoint to cross-reference cracked accounts against BloodHound paths.
7. Download an HTML report via `/report/{job_id}`.

---

## API Endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/analyze` | Upload BloodHound ZIP or JSON files; returns findings, summary, and SID map |
| `GET` | `/report/{job_id}` | Download HTML report for a completed analysis job |
| `POST` | `/secrets` | Upload secretsdump + potfile; returns cracked creds and findings |
| `POST` | `/correlate` | Cross-correlate a BloodHound job with a Secrets job |

---

## Project Structure

```
honeybadgercredsniffer/
├── Containerfile
├── requirements.txt
└── app/
    ├── main.py          # FastAPI routes and file ingestion
    ├── analyzer.py      # Core BloodHound checks and edge extraction
    ├── correlator.py    # Cross-correlates user findings with attack paths
    ├── graph.py         # BFS graph builder and path finder
    ├── scoring.py       # Risk score engine
    ├── reporter.py      # HTML report generator
    ├── secrets.py       # Secretsdump + potfile analysis
    ├── worker.py        # Async WebSocket-based worker (legacy)
    ├── rules/
    │   └── certs.py     # ADCS ESC1–ESC8 detection rules
    └── static/
        ├── index.html   # BloodHound analysis UI
        └── secrets.html # Secrets analyzer UI
```

---

## Notes

- Uploaded files are processed in memory and cleaned up from `/tmp` after each request — nothing is persisted to disk beyond the results JSON.
- The `/analyze` endpoint accepts both SharpHound CE and legacy SharpHound formats. Filenames with timestamps or `bloodhound-` prefixes are normalised automatically.
- VMs with only one BloodHound file type uploaded (e.g. only `users.json`) will still run — missing file types are skipped gracefully.
- The `worker.py` module contains a WebSocket-based async worker from an earlier version of the pipeline. It is not wired to any current route but is retained for reference.

---

> **⚠️ For authorised security assessments only.** Do not expose this service on a public or shared network interface.
