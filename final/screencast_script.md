# GenSec-XDR: Screencast Presentation Script (10-15 Minutes)

**Course:** FAU COT 5930 - Security Engineering Systems with Generative AI  
**Assignment:** Term Project (GenSec-XDR: Threat Intelligence & Automated Defense)  
**Student:** Daniel Torres | **FAU ID:** Z23875984  
**Instructor:** Dr. Ionut Cardei  
**Repository:** https://github.com/dtorres12025/gensec-Torres-Z23875984  

---

## 🎬 Recording Setup & Preparation
- **Webcam:** Turn on webcam immediately and keep face visible throughout the presentation (Rubric Requirement).
- **Display Setup:** Split screen — Terminal on Left, Web Browser on Right (`http://127.0.0.1:8000`).
- **Browser Tabs Open:**
  1. GitHub Repository commits page: `https://github.com/dtorres12025/gensec-Torres-Z23875984/commits/main`
  2. Local Web Dashboard: `http://127.0.0.1:8000`

---

## ⏱️ Sequential Presentation Walkthrough

### Step 1: Self-Introduction & Webcam Verification [0:00 – 1:00]
**Show:** Webcam full screen or PIP corner + Title slide.  
**Spoken Dialogue:**
> "Hello Professor Cardei and teaching team. My name is **Daniel Torres**, FAU ID **Z23875984**.
> This is my final term project presentation for **COT 5930: Security Engineering Systems with Generative AI**.
> Today I will be demonstrating **GenSec-XDR**, an autonomous agentic system engineered with custom Model Context Protocol (MCP) clients, an MCP server, and specialized cybersecurity skills. The system performs multi-source threat intelligence aggregation, adversary attribution, automated active containment, zero-downtime cloud credential revocation, and NIST SP 800-61 Rev. 2 incident reporting."

---

### Step 2: Code Checkout from GitHub Repository [1:00 – 2:30]
**Show:** Terminal.  
**Action:** Clone repository into a fresh directory and show the `final/` folder:
```bash
git clone https://github.com/dtorres12025/gensec-Torres-Z23875984.git
cd gensec-Torres-Z23875984
git status
ls -la final
```
**Spoken Dialogue:**
> "Here I am performing a clean checkout from my official course repository on GitHub: `https://github.com/dtorres12025/gensec-Torres-Z23875984`.
> Inside the repository, we navigate to the `final/` directory, which contains:
> - `app.py`: The agentic orchestrator, async MCP client, and FastAPI dashboard.
> - `mcp_server.py`: The custom FastMCP server exposing 9 threat intelligence and defense tools.
> - `screencast_url.txt`: The submission metadata link.
> - `prompts.txt`: The complete prompt engineering audit trail.
> - `README.md` and automated test suite."

---

### Step 3: Application Demonstration — Capabilities [2:30 – 7:00]
**Show:** Terminal on left running `python final/app.py --test`, Browser on right at `http://127.0.0.1:8000`.

**Action 1: CLI Benchmark Suite**
```bash
python final/app.py --test
```
**Spoken Dialogue:**
> "Let's first run our automated CLI benchmark suite.
> Notice in Phase 1, our custom asynchronous MCP Client launches `final/mcp_server.py` over stdio and dynamically discovers 9 specialized MCP tools.
> Next, the agent executes four standardized evaluation scenarios with a 100% pass rate:
> 1. **Capability 1: Multi-Source Threat Intelligence Aggregation.**
>    The system extracts IOCs and queries AbuseIPDB for IP reputation, VirusTotal for binary hash analysis, AlienVault OTX for adversary campaign pulses, Shodan for exposed ports, and the FIRST.org EPSS model for exploit likelihood.
> 2. **Capability 2: Automated Active Containment.**
>    Upon detecting C2 beaconing to 198.51.100.23, the agent automatically synthesizes a platform-native firewall block rule in `iptables` with safe allowlisting.
> 3. **Capability 3: Zero-Downtime Cloud Credential Revocation.**
>    When compromised AWS key `AKIA_DEV_PROD_99881122` is detected, the agent invalidates active IAM sessions and cryptographically issues a rotated token.
> 4. **Capability 4: Log Forensics & NIST SP 800-61 Rev. 2 Reporting.**
>    The agent analyzes raw authentication logs to extract SSH brute-force bursts and unauthorized sudo privilege escalation, generating a complete NIST incident report."

**Action 2: Web Dashboard Live Triage**
Switch to `http://127.0.0.1:8000`:
1. Click **Preset 1 (APT29 C2 Beacon)** -> Click **Autonomous Containment**.
   * Show Threat Score: **95/100 (CRITICAL)**.
   * Show Attribution: **APT29 (Nobelium / Cozy Bear) / FIN7**.
   * Show Generated Firewall Rule: `sudo iptables -I INPUT 1 -s 198.51.100.23 -j DROP`.
2. Click **Preset 2 (Leaked AWS Key)** -> Click **Autonomous Containment**.
   * Show Threat Score: **100/100 (CRITICAL)** from Tor Exit 185.220.101.5.
   * Show Rotated Key ID and cryptographic SHA-256 fingerprint.

---

### Step 4: Application Demonstration — Limitations [7:00 – 9:00]
**Show:** Web Dashboard and Terminal.  
**Action:** Click **Preset 4 (DNS Allowlist Guard)** -> Click **Autonomous Containment**.  
**Spoken Dialogue:**
> "Now let's examine the system's limitations as required by the course rubric:
> 1. **Limitation 1: Risk of Unverified Network Disruption (Self-Denial-of-Service).**
>    In automated EDR systems, blocking IPs without strict allowlists can sever connections to essential services. In Preset 4, when querying Google DNS at `8.8.8.8`, our safety guardrail successfully prevents blocking, recognizing it as critical infrastructure.
> 2. **Limitation 2: External API Rate Limits & Feed Latency.**
>    Threat intelligence feeds like AbuseIPDB and VirusTotal enforce API request limits on standard tiers. Furthermore, novel zero-day attacks (such as the XZ backdoor CVE-2024-3094 during initial disclosure) lack community signatures, requiring heuristic behavioral correlation rather than signature lookups.
> 3. **Limitation 3: Kernel Elevation in Production Environments.**
>    While synthesizing firewall rules is instantaneous, applying them to the operating system kernel requires administrative `root` or `sudo` privileges, which necessitates tight least-privilege scoping."

---

### Step 5: Code Quality & Architecture Walkthrough [9:00 – 12:00]
**Show:** VS Code showing `final/mcp_server.py` and `final/app.py`.  
**Spoken Dialogue:**
> "Let's review the code quality:
> - **Zero Hard-Coded Keys:** All credentials are dynamically loaded from environment variables (`.env`) via `python-dotenv`. An `.env.example` template is provided.
> - **PEP 257 & Modular Standards:** Every function and class is fully typed using Python type hints (`typing`) and documented with comprehensive docstrings.
> - **MCP Architecture Decoupling:** In `final/mcp_server.py`, tools are decorated using `@mcp.tool()` from FastMCP. In `final/app.py`, the `MCPClientManager` connects asynchronously via `mcp.client.stdio.stdio_client`, decoupling the agent intelligence from the underlying tool execution layer."

---

### Step 6: Git Commit Walkthrough on GitHub [12:00 – 14:30]
**Show:** Chrome browser showing GitHub commit history at `https://github.com/dtorres12025/gensec-Torres-Z23875984/commits/main`.  
**Spoken Dialogue:**
> "Finally, let's walk through the incremental implementation via our git commit history on GitHub:
> 1. **Commit 1 (`initial commit for final`):** Initialized directory structure with `final/app.py` and `final/screencast_url.txt` matching Codelabs instructions.
> 2. **Commit 2 (`feat(final): implement custom FastMCP threat intelligence & incident containment server`):** Implemented the 9 MCP tools, telemetry cache, and FastMCP server.
> 3. **Commit 3 (`feat(final): implement agentic orchestrator, async MCP client, and FastAPI dashboard`):** Built the async MCP client, ReAct reasoning agent, and dark-mode SecOps UI.
> 4. **Commit 4 (`docs(final): add comprehensive screencast script, README, and prompt logs`):** Added the complete documentation, prompts audit trail, and presentation cue guide.
> 5. **Commit 5 (`docs(final): generate official Project Word and PDF submission reports`):** Compiled the final project submission document with embedded prompt screenshots."

---

### Step 7: Conclusion & Wrap-Up [14:30 – 15:00]
**Show:** Return to webcam + Terminal.  
**Spoken Dialogue:**
> "In conclusion, GenSec-XDR demonstrates a complete agentic defensive architecture utilizing custom MCP clients, an MCP server, and defensive skills not found in prior lab exercises.
> The PDF report, code repository, and screencast link are submitted to Canvas.
> Thank you very much for your time and guidance throughout this course!"
