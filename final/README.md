# GenSec-XDR: Autonomous Agentic Threat Intelligence & Automated Defense

**Course:** FAU COT 5930 - Security Engineering Systems with Generative AI  
**Assignment:** Final Term Project  
**Student:** Daniel Torres | **FAU ID:** Z23875984  
**Instructor:** Dr. Ionut Cardei  
**GitHub Repository:** [dtorres12025/gensec-Torres-Z23875984](https://github.com/dtorres12025/gensec-Torres-Z23875984)  
**Screencast URL:** Listed in `final/screencast_url.txt`  

---

## 📌 Executive Summary

**GenSec-XDR** is a production-grade autonomous agentic incident response and threat intelligence platform engineered for **FAU COT 5930**. The system coordinates a custom **Model Context Protocol (MCP) Server**, an **Asynchronous MCP Client**, and modular **Cybersecurity Skills** to perform end-to-end security operations not covered in the standard course lab exercises:
1. **Multi-Source Threat Intelligence Aggregation:** Correlates real-time reputation and telemetry from **AbuseIPDB**, **VirusTotal**, **AlienVault OTX**, **Shodan**, and **FIRST.org EPSS**.
2. **Adversary Attribution & TTP Mapping:** Identifies active nation-state and cybercrime campaigns (e.g., APT29 Cozy Bear, FIN7 Carbanak) and maps indicators to MITRE ATT&CK techniques.
3. **Automated Active Containment:** Synthesizes platform-native host firewall drop rules (`iptables`, `pfctl`, `ufw`, Windows Defender) with allowlist safety guardrails to prevent self-denial-of-service on DNS or localhost.
4. **Cloud Credential Invalidation & Rotation:** Automates emergency revocation and zero-downtime rotation of compromised cloud API keys (AWS IAM, GCP, Azure, GitHub).
5. **Security Log Forensics & NIST SP 800-61 Rev. 2 Reporting:** Performs automated anomaly detection on authentication logs (SSH brute force, sudo privilege escalations, web shells) and compiles publication-ready incident response reports.

---

## 🏗️ System Architecture

```text
 ┌────────────────────────────────────────────────────────────────────────┐
 │                   Inbound Security Alert / Syslog                      │
 └───────────────────────────────────┬────────────────────────────────────┘
                                     │
                                     ▼
 ┌────────────────────────────────────────────────────────────────────────┐
 │           GenSecXDRAgent (ReAct Reasoning & Acting Loop)               │
 ├────────────────────────────────────────────────────────────────────────┤
 │  • Skill 1: ThreatInvestigationSkill (IOC Extraction & Telemetry Query)│
 │  • Skill 2: ActiveContainmentSkill   (Firewall & Key Invalidation)     │
 │  • Skill 3: IncidentForensicsSkill   (Log Analysis & NIST Reporting)   │
 └───────────────────────────────────┬────────────────────────────────────┘
                                     │
            Asynchronous MCP Client (mcp.client.stdio_client)
                                     │
                                     ▼
 ┌────────────────────────────────────────────────────────────────────────┐
 │              Custom FastMCP Server (`final/mcp_server.py`)             │
 ├────────────────────────────────────────────────────────────────────────┤
 │  [Threat Intelligence Tools]                                           │
 │  1. query_abuseipdb_reputation       -> Abuse confidence, ISP, tags    │
 │  2. query_virustotal_file_hash       -> Multi-engine detection & ratio │
 │  3. query_alienvault_otx_indicators  -> Adversary attribution & pulses │
 │  4. query_shodan_host_exposure       -> Exposed ports, banners & CVEs  │
 │  5. cve_epss_exploit_lookup          -> CVSS v3.1, EPSS probability,KEV│
 │                                                                        │
 │  [Defensive & Remediation Tools]                                       │
 │  6. revoke_and_rotate_cloud_creds    -> AWS/GCP session kill & rotation│
 │  7. synthesize_host_firewall_rule    -> iptables/pfctl/ufw drop rules  │
 │  8. analyze_auth_log_forensics       -> SSH brute-force & sudo checks  │
 │  9. generate_nist_incident_report    -> NIST SP 800-61 Rev. 2 document │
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
source .venv/bin/activate  # or: uv venv && uv pip install -e .
```

### 1. Run Diagnostic Test Suite
Verify that all 9 custom MCP tools operate with 100% test accuracy:
```bash
python final/mcp_server.py --test
```

### 2. Run Automated Evaluation Benchmark
Demonstrate system capabilities and limitations across standardized scenarios:
```bash
python final/app.py --test
```

### 3. Launch Interactive SecOps Web Dashboard
Start the embedded dark-mode web application:
```bash
python final/app.py --serve
```
Open **`http://127.0.0.1:8000`** in your browser to interact with 1-click incident presets:
- **Preset 1:** APT29 C2 Inbound Beacon & Tomcat Exploitation.
- **Preset 2:** Leaked AWS IAM Production Credential from Tor Exit.
- **Preset 3:** XZ Backdoor Zero-Day (CVE-2024-3094) Infiltration.
- **Preset 4:** Benign DNS Query (Safety Guardrail Evaluation).

### 4. Interactive Analyst Terminal REPL
```bash
python final/app.py --interactive
```

---

## 📊 Rubric Evaluation: Capabilities vs. Limitations

### Demonstrated Capabilities
1. **Multi-Source Threat Telemetry Aggregation:** Ingests unstructured incident descriptions, extracts indicators (IPs, hashes, CVEs, cloud keys), and correlates multi-feed telemetry.
2. **Autonomous Active Containment:** Instantly synthesizes platform-native firewall rules (`iptables -I INPUT 1 -s <IP> -j DROP`) with strict allowlisting.
3. **Zero-Downtime Cloud Credential Revocation:** Terminates compromised IAM sessions and generates cryptographically secure rotated tokens.
4. **Log Forensic Correlation:** Detects SSH brute force bursts, unauthorized privilege escalation, and directory traversal patterns in raw syslog streams.
5. **Standardized Governance:** Automatically outputs formal NIST SP 800-61 Rev. 2 Computer Security Incident Handling reports.

### Demonstrated Limitations
1. **Unverified IP Quarantine Risks (Self-Denial-of-Service):** Automated network blocking without strict allowlisting can inadvertently sever connections to mission-critical infrastructure (e.g., DNS root servers, CDN endpoints).
2. **External API Quotas & Feed Latency:** Public threat intelligence APIs impose rate limits on standard tiers and require local caching. Zero-day attacks lack community signatures during initial disclosure windows.
3. **Operating System Elevation Requirements:** Production firewall rule insertion requires administrative elevation (`root` / `sudo`), necessitating least-privilege daemon scoping.

---

## 🔒 Code Quality Standards
- **Zero Hard-Coded Keys:** All external API secrets are dynamically loaded from environment variables (`.env`).
- **Comprehensive Documentation:** Full PEP 257 docstrings and Python typing annotations across all modules.
- **Decoupled Architecture:** Clean separation between the FastMCP server, async client, and agent reasoning skills.
