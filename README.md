# 🛡️ ScanIQ

> **AI-Powered Security Scanner for Web Applications & Network Infrastructure**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010-orange.svg)](https://owasp.org/www-project-top-ten/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![AI Powered](https://img.shields.io/badge/AI-Groq%20LLM-purple.svg)](https://console.groq.com)

---

## 📌 Overview

**ScanIQ** is an AI-powered security scanner that combines web application and network vulnerability scanning with LLM-powered analysis. It scans targets against the **OWASP Top 10**, detects network misconfigurations, looks up real CVEs via the NIST NVD API, and generates professional **PDF + Markdown reports** — all powered by a free Groq LLM integration.

---

## ✨ Features

| Feature | Details |
|---------|---------|
| **Web Scanning** | OWASP Top 10 — headers, SSL/TLS, XSS, SQLi, CORS, cookies, file exposure |
| **Network Scanning** | Port scanning, service detection, risky service identification |
| **CVE Lookup** | Real-time CVE lookup via NIST NVD API |
| **AI Analysis** | Groq LLM explains every finding in plain English |
| **PDF Reports** | Professional, branded PDF ready for client delivery |
| **Markdown Reports** | GitHub-friendly, machine-readable output |
| **JSON Reports** | Structured data for SIEM/pipeline integration |
| **CVSS Scoring** | Industry-standard vulnerability severity scoring |
| **Risk Score** | Overall security posture score (0–100) |

---

## 🏗️ Architecture

```
scaniq/
├── src/
│   ├── scanner/
│   │   ├── web_scanner.py       # OWASP Top 10 web checks
│   │   └── network_scanner.py   # Port scanning + CVE lookup
│   ├── ai/
│   │   └── analyzer.py          # Groq LLM analysis engine
│   └── reports/
│       └── report_generator.py  # PDF + Markdown + JSON
├── tests/
│   └── test_scaniq.py          # Unit tests
├── reports/                     # Generated reports (gitignored)
├── main.py                      # CLI entry point
└── requirements.txt
```

---

## 🔍 What Gets Scanned

### Web Application (OWASP Top 10)
| Check | OWASP Category |
|-------|---------------|
| Missing Security Headers | A05 - Security Misconfiguration |
| SSL/TLS Configuration | A02 - Cryptographic Failures |
| Sensitive File Exposure | A05 - Security Misconfiguration |
| Cookie Security | A07 - Auth Failures |
| CORS Misconfiguration | A05 - Security Misconfiguration |
| Information Disclosure | A05 - Security Misconfiguration |
| Reflected XSS | A03 - Injection |
| SQL Injection | A03 - Injection |

### Network Infrastructure
| Check | Risk Level |
|-------|-----------|
| FTP (Port 21) | HIGH |
| Telnet (Port 23) | CRITICAL |
| MySQL/PostgreSQL exposed | CRITICAL |
| Redis/MongoDB exposed | CRITICAL |
| Docker API exposed | CRITICAL |
| RDP exposed | HIGH |
| SMB exposed | HIGH |
| CVE lookup via NIST NVD | Variable |

---

## 🚀 Getting Started

### Prerequisites
- Python 3.11+
- Free [Groq API key](https://console.groq.com) (no credit card required)

### Installation

```bash
git clone https://github.com/sunnyoncloud9/scaniq.git
cd scaniq
pip install -r requirements.txt
export GROQ_API_KEY="your_groq_api_key_here"
```

### Usage

```bash
# Full scan (web + network) with AI analysis
python main.py --target example.com

# Web only
python main.py --target example.com --scan-type web

# Network only
python main.py --target 192.168.1.1 --scan-type network

# Skip AI analysis (no API key needed)
python main.py --target example.com --no-ai

# Custom output directory
python main.py --target example.com --output-dir ./my-reports
```

### Run Tests

```bash
python -m pytest tests/ -v
```

---

## 📊 Sample Output

```
 ____                  ___ ___  
/ ___|  ___ __ _ _ __ |_ _/ _ \ 
\___ \ / __/ _` | '_ \ | | | | |
 ___) | (_| (_| | | | || | |_| |
|____/ \___\__,_|_| |_|___\__\_\

        AI-Powered Security Scanner v1.0.0
        Author: Sunny Bhardwaj | github.com/sunnyoncloud9
...

[*] Target     : example.com
[*] Scan Type  : both
[*] AI Analysis: Enabled (Groq)

[*] Starting web scan on https://example.com
  [-] Checking security headers...
  [-] Checking SSL/TLS configuration...
  [-] Checking for sensitive file exposure...
  [-] Checking cookie security...
  [-] Checking CORS configuration...
  [-] Checking information disclosure...
  [-] Testing for XSS vulnerabilities...
  [-] Testing for SQL injection...
[+] Web scan complete. 6 findings.

[*] Starting network scan on example.com
  [+] Resolved example.com → 93.184.216.34
  [-] Scanning 30 common ports...
  [+] Found 2 open ports: [80, 443]
  [-] Looking up CVEs for detected services...
[+] Network scan complete. 2 findings.

[*] Running AI analysis on 8 findings...
[*] Generating reports...

[+] Reports generated:
    PDF      : reports/scaniq_report_example_com_20260521.pdf
    Markdown : reports/scaniq_report_example_com_20260521.md
    JSON     : reports/scaniq_report_example_com_20260521.json

============================================================
📊 SCAN SUMMARY
============================================================
  Risk Level   : MEDIUM (Score: 24/100)
  Total Findings: 8
  HIGH      : 1
  MEDIUM    : 4
  LOW       : 2
  INFO      : 1
============================================================
```

---

## 📄 Report Example

ScanIQ generates three report formats after every scan:

- **PDF** — Professional branded report with cover page, executive summary, CVSS scores, AI analysis, and remediation guidance
- **Markdown** — GitHub-friendly report for documentation and version control
- **JSON** — Machine-readable for SIEM integration or CI/CD pipelines

---

## ⚙️ CI/CD Integration

ScanIQ exits with code `1` if CRITICAL or HIGH findings are detected — making it easy to integrate into CI/CD pipelines as a security gate.

```yaml
# GitHub Actions example
- name: Security Scan
  env:
    GROQ_API_KEY: ${{ secrets.GROQ_API_KEY }}
  run: python main.py --target ${{ env.TARGET_URL }}
```

---

## 🗺️ Roadmap

- [ ] Subdomain enumeration
- [ ] Directory brute forcing
- [ ] JWT vulnerability testing
- [ ] API security testing
- [ ] HTML report format
- [ ] Docker containerization
- [ ] Web dashboard (SaaS version)

---

## ⚠️ Legal Disclaimer

ScanIQ is designed for authorized security testing only. Only scan targets you own or have explicit written permission to test. Unauthorized scanning may be illegal.

---

## 👤 Author

**Sunny Bhardwaj**
- GitHub: [@sunnyoncloud9](https://github.com/sunnyoncloud9)
- LinkedIn: [linkedin.com/in/bhardwajsunny](https://www.linkedin.com/in/bhardwajsunny/)

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.
