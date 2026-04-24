# 🧠 BH Analyzer Elite

A full-featured **Active Directory offensive analysis platform** built for:
- BloodHound data analysis
- AD CS misconfiguration detection
- Attack path discovery
- Credential correlation
- Secretsdump + potfile cracking analysis

Runs fully in **Podman (Alpine-based container)** on port **2014**.

---

# 🚀 Features

## 🔍 BloodHound Analysis
- Upload BloodHound ZIP dumps
- Real-time parsing and analysis
- Live progress bar with streaming results

## 🔥 Vulnerability Detection
- AS-REP Roastable users
- Kerberoastable accounts
- Dangerous ACLs
- AD CS misconfigurations (ESC-ready)

## 🧠 Attack Path Engine
- Multi-path discovery to Domain Admin
- Shortest path prioritization
- Graph-based traversal

## ⚔️ Attack Chain Builder
- Step-by-step escalation paths
- Foothold → Privilege Escalation → Domain Admin

## 📊 Risk Scoring
- Each finding includes a `risk_score`
- Prioritization of critical paths

## 🔗 Identity Correlation
- Correlates users across:
  - BloodHound
  - Cracked credentials
- Highlights:
  - Cracked users with DA paths

## 🔐 Secrets Analyzer
Upload:
- secretsdump output
- hashcat/john potfile

Detects:
- Cracked NTLM hashes
- Password reuse clusters
- Privileged account compromise

## 📜 Reporting
- Generate HTML reports
- Includes:
  - Findings
  - Risk scores
  - Attack paths

---

# 📁 Project Structure