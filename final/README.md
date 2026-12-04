# GenSec-XDR: Autonomous Agentic Threat Intelligence & Automated Defense

**Course:** FAU COT 5930 - Security Engineering Systems with Generative AI  
**Assignment:** Final Term Project  
**Student:** Daniel Torres | **FAU ID:** Z23875984  
**Instructor:** Dr. Ionut Cardei  
**GitHub Repository:** [dtorres12025/gensec-Torres-Z23875984](https://github.com/dtorres12025/gensec-Torres-Z23875984)  
**Screencast URL:** Listed in `final/screencast_url.txt`  

---

## 📌 Executive Summary

**GenSec-XDR** is an autonomous agentic incident response and threat intelligence platform engineered for **FAU COT 5930**. The system coordinates a custom **FastMCP Server**, an **Asynchronous Stdio JSON-RPC MCP Client**, modular **`SKILL.md` Cybersecurity Skills**, and **LangGraph ReAct** reasoning to perform threat intelligence and defensive operations not covered in earlier course lab exercises:
1. **Multi-Source Threat Intelligence Aggregation:** Correlates reputation and exposure telemetry from **AbuseIPDB**, **VirusTotal**, **AlienVault OTX**, live **Shodan InternetDB**, and live **FIRST.org EPSS**.
2. **Adversary Attribution & TTP Mapping:** Identifies active threat actor campaigns (e.g., APT29 Cozy Bear, FIN7 Carbanak) and maps indicators to MITRE ATT&CK techniques.
3. **Automated Active Containment:** Synthesizes platform-native host firewall drop rules (`iptables`, `pfctl`, `ufw`, Windows Defender) with allowlist safety guardrails (`REJECTED_BY_GUARDRAIL`) to prevent self-denial-of-service on DNS or loopback addresses.
4. **Cloud Credential Invalidation & Rotation:** Automates emergency revocation and zero-downtime rotation of compromised public cloud API keys (`AWS`, `GitHub`, `GCP`, `Azure`).
5. **Security Log Forensics & NIST SP 800-61 Rev. 2 Reporting:** Performs automated anomaly detection on authentication logs (SSH brute force, sudo privilege escalations, web path traversal) and compiles formal incident documentation.
6. **Screencast Presentation & Teleprompter UI:** Built-in `/presentation` route providing an 8-slide deck paired with a synchronized speaker teleprompter and 15-minute pacing timer.

---

## 🏗️ System Architecture

```text
 ┌────────────────────────────────────────────────────────────────────────┐
 │                   Inbound Security Alert / Syslog                      │
 │        (Unicode NFKC Normalization & Prompt-Injection Sanitizer)       │
 └───────────────────────────────────┬────────────────────────────────────┘
                                     │
                                     ▼
 ┌────────────────────────────────────────────────────────────────────────┐
 │       GenSecXDRAgent (LangGraph ReAct / Deterministic Coordinator)     │
 ├────────────────────────────────────────────────────────────────────────┤
 │  • final/skills/threat-triage/SKILL.md       (IOC Extract & Scoring)   │
 │  • final/skills/active-containment/SKILL.md  (Firewall & Key Rotation) │
 │  • final/skills/incident-forensics/SKILL.md  (Log Analysis & NIST PDF) │
 └───────────────────────────────────┬────────────────────────────────────┘
                                     │
         AsyncExitStack + Stdio JSON-RPC Client (mcp.client.stdio)
                                     │
                                     ▼
 ┌────────────────────────────────────────────────────────────────────────┐
 │              Custom FastMCP Server (`final/mcp_server.py`)             │
 ├────────────────────────────────────────────────────────────────────────┤
 │  [Threat Intelligence Tools]                                           │
 │  1. query_abuseipdb_reputation       -> Abuse confidence, ISP, Tor     │
 │  2. query_virustotal_file_hash       -> Multi-engine ratio & MITRE     │
 │  3. query_alienvault_otx_indicators  -> Adversary attribution & pulses │
 │  4. query_shodan_host_exposure       -> Live Shodan InternetDB + cache │
 │  5. cve_epss_exploit_lookup          -> Live FIRST.org EPSS + CISA KEV │
 │                                                                        │
 │  [Defensive & Remediation Tools]                                       │
 │  6. revoke_and_rotate_cloud_credentials -> AWS/GitHub/GCP key rotation │
 │  7. synthesize_host_firewall_rule       -> iptables/pfctl/ufw/win drops│
 │  8. analyze_auth_log_forensics          -> SSH brute-force & sudo audit│
 │  9. generate_nist_incident_report       -> NIST SP 800-61 Rev. 2 JSON  │
 └────────────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Setup & Execution Instructions

### Prerequisites
- Python 3.11+
- Virtual environment with project dependencies:
```bash
git clone https://github.com/dtorres12025/gensec-Torres-Z23875984.git
cd gensec-Torres-Z23875984
source .venv/bin/activate
```

### 1. Run MCP Server Diagnostics (10/10 Checks)
```bash
.venv/bin/python final/mcp_server.py --test
```

### 2. Run Unit & Integration Test Suite (13/13 Tests)
```bash
.venv/bin/python final/test_final.py
```

### 3. Run Automated CLI Benchmark (Capabilities & Limitations)
```bash
.venv/bin/python final/app.py --test
```

### 4. Launch Web Dashboard & Presentation Teleprompter
```bash
.venv/bin/python final/app.py --serve
```
- **SecOps Triage Dashboard:** `http://127.0.0.1:8000`
- **Screencast Presentation & Teleprompter:** `http://127.0.0.1:8000/presentation`

### 5. Interactive Analyst Terminal REPL
```bash
.venv/bin/python final/app.py --interactive
```

---

## 📊 Rubric Evaluation: Capabilities vs. Limitations

### Demonstrated Capabilities
1. **Real MCP Stdio JSON-RPC Execution:** Asynchronous `AsyncExitStack` sessions invoke all 9 server tools and read MCP resources dynamically.
2. **Multi-Source Threat Telemetry Aggregation:** Correlates live Shodan InternetDB and FIRST.org EPSS with AbuseIPDB, VirusTotal, and AlienVault OTX.
3. **Autonomous Active Containment:** Synthesizes platform-native firewall rules and rotates leaked AWS, GitHub, and GCP credentials.
4. **Log Forensics & NIST Governance:** Detects SSH brute-force bursts and sudo escalations, generating NIST SP 800-61 Rev. 2 reports.

### Demonstrated Limitations
1. **Unverified IP Quarantine Risks (Self-Denial-of-Service):** Automated network blocking without strict allowlisting can sever DNS or CDN traffic (mitigated by `REJECTED_BY_GUARDRAIL`).
2. **External API Quotas & Feed Latency:** Public threat intelligence APIs enforce rate limits, and novel zero-days lack early community signatures.
3. **Operating System Elevation Requirements:** Applying OS firewall rules in production requires `root`/`sudo` privileges, necessitating least-privilege daemon scoping.

---

## 🔒 Code Quality Standards
- **Zero Hard-Coded Keys:** All optional LLM and threat API secrets load dynamically from `.env` (`final/.env.example` template provided).
- **Comprehensive Documentation:** Full PEP 257 docstrings, Python type annotations, and strict input validation across all modules.
