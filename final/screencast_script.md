# GenSec-XDR: Screencast Presentation Script (10–15 Minutes)

**Course:** FAU COT 5930 - Security Engineering Systems with Generative AI  
**Assignment:** Term Project (`GenSec-XDR: Autonomous Threat Intelligence & Automated Defense`)  
**Student:** Daniel Torres | **FAU ID:** Z23875984  
**Instructor:** Dr. Ionut Cardei  
**Repository:** https://github.com/dtorres12025/gensec-Torres-Z23875984  

---

## 🎬 Recording Setup & Preparation
- **Webcam:** Turn on your webcam initially and keep your face visible in the corner throughout (Rubric Requirement).
- **Interactive Teleprompter:** Launch the app and open **`http://127.0.0.1:8000/presentation`** (or open `final/presentation.html` directly) so you can advance slides with `→` / Spacebar and read the verbatim script with live 15-minute pacing timer.
- **Browser Tabs Open:**
  1. `http://127.0.0.1:8000/presentation` (Slide Deck + Teleprompter)
  2. `http://127.0.0.1:8000` (GenSec-XDR SecOps Web Dashboard)
  3. `https://github.com/dtorres12025/gensec-Torres-Z23875984/commits/main` (GitHub Commit Walkthrough)

---

## ⏱️ Sequential Presentation Walkthrough (Matches Rubric Order)

### Slide 1: Self-Introduction & Webcam Verification [0:00 – 1:15]
**Visual Cue:** Webcam ON in corner + Slide 1. Click **▶ Start** on the teleprompter timer.  
**Spoken Script:**
> "Hello Professor Cardei and teaching team. My name is **Daniel Torres**, FAU ID **Z23875984**.
> This is my final term project demonstration for **COT 5930: Security Engineering Systems with Generative AI**.
> Today I am presenting **GenSec-XDR**, an autonomous agentic threat intelligence and automated defense system engineered with custom **Model Context Protocol (MCP)** clients, a custom FastMCP server, modular **SKILL.md** workflows, and LangGraph ReAct reasoning.
> The application performs multi-source threat intelligence enrichment, adversary attribution, automated host firewall containment, zero-downtime cloud credential revocation, authentication log forensics, and formal NIST SP 800-61 Rev. 2 reporting—capabilities not found in any earlier lab exercises."

---

### Slide 2: Code Checkout from GitHub Repository [1:15 – 2:30]
**Visual Cue:** Switch to macOS Terminal and run a fresh clone & directory listing:
```bash
git clone https://github.com/dtorres12025/gensec-Torres-Z23875984.git
cd gensec-Torres-Z23875984
ls -la final/
```
**Spoken Script:**
> "First, following the sequential rubric order, I am demonstrating a clean source code checkout from my course repository on GitHub: `dtorres12025/gensec-Torres-Z23875984`.
> Inside the `final/` directory created in our initial commit, we have:
> - `mcp_server.py`: Our custom FastMCP server exposing 9 security tools, 2 resources, and 2 prompt templates.
> - `app.py`: Our asynchronous stdio JSON-RPC MCP client, LangGraph ReAct coordinator, and FastAPI web dashboard.
> - `skills/`: Three modular `SKILL.md` workflows loaded dynamically at runtime (`threat-triage`, `active-containment`, `incident-forensics`).
> - `test_final.py`: Our comprehensive integration test suite verifying real MCP protocol round-trips."

---

### Slide 3: Architecture & Custom MCP Functionality [2:30 – 4:30]
**Visual Cue:** Show `final/mcp_server.py` and `final/skills/` in VSCode.  
**Spoken Script:**
> "Let's look at the custom MCP architecture not found in any lab exercises:
> `final/mcp_server.py` exposes 9 tools. Notably, `query_shodan_host_exposure` queries the live Shodan InternetDB API with zero API key required, and `cve_epss_exploit_lookup` queries the live FIRST.org EPSS API in real time, with deterministic fallbacks for offline or RFC 5737 test networks.
> On the client side in `final/app.py`, `MCPClientManager` manages an asynchronous `AsyncExitStack` over stdio JSON-RPC, executing genuine MCP `session.call_tool` calls across our three modular `SKILL.md` workflows—and integrating with LangGraph's `create_react_agent` and Google Gemini when an LLM API key is configured."

---

### Slide 4: Live Demonstration — System Capabilities [4:30 – 8:30]
**Visual Cue:** Run CLI benchmark in Terminal, then switch to Browser at `http://127.0.0.1:8000`:
```bash
.venv/bin/python final/app.py --test
```
Then on `http://127.0.0.1:8000`:
1. Click **Preset 1: APT29 C2 Beacon** -> **⚡ Autonomous Containment**.
2. Click **Preset 2: Leaked AWS Key** -> **⚡ Autonomous Containment**.
3. Click **▶ Run Automated Benchmark**.

**Spoken Script:**
> "Now let's demonstrate the application's live capabilities.
> First, in the terminal, running `python final/app.py --test` connects over `mcp-stdio-jsonrpc`, loads our three `SKILL.md` workflows, discovers all 9 MCP tools, and executes four end-to-end incident scenarios—including live EPSS scoring for CVE-2024-3094—with a 100% pass rate.
> Switching to the live web dashboard at `http://127.0.0.1:8000`:
> - On **Preset 1 (APT29 C2 Beacon)**, clicking Autonomous Containment triggers 8 MCP RPC calls, scores 95/100 CRITICAL, attributes APT29 and FIN7, synthesizes an `iptables` drop rule, parses the auth logs, and generates a NIST SP 800-61 Rev. 2 report.
> - On **Preset 2 (Leaked AWS Key)**, the agent detects the Tor exit node, scores 100/100, and revokes and rotates the compromised AWS credential.
> - Finally, clicking **Run Automated Benchmark** executes all 4 presets concurrently right in the UI."

---

### Slide 5: Live Demonstration — System Limitations [8:30 – 10:30]
**Visual Cue:** In the Web Dashboard, click **Preset 4: DNS Allowlist Guard** -> **⚡ Autonomous Containment**.  
**Spoken Script:**
> "Next, let's demonstrate the system's limitations as required by the rubric.
> **Limitation 1: Self-Denial-of-Service from Automated Network Blocking.** If an autonomous defense tool blindly blocks IPs, it can sever DNS or CDN connectivity. In Preset 4, querying `8.8.8.8` triggers our safety guardrail, keeping traffic permitted without disruption.
> **Limitation 2: External API Rate Limits and Zero-Day Signature Latency.** Free threat APIs impose rate limits, and novel vulnerabilities lack community IOCs during initial disclosure—requiring fallback telemetry and log forensics.
> **Limitation 3: Kernel Privilege Elevation and Prompt Injection Risk.** Executing live OS firewall changes requires `sudo` privileges, which would be dangerous if an alert contained prompt injection—so we sanitize untrusted directives and emit auditable containment commands."

---

### Slide 6: Code Quality & Security Engineering Standards [10:30 – 12:00]
**Visual Cue:** Show `final/.env.example` and docstrings/typing in VSCode, then run `.venv/bin/python final/test_final.py`.  
**Spoken Script:**
> "Reviewing code quality: our codebase contains zero unused imports or dead variables, uses full PEP 257 docstrings and Python type annotations, and enforces strict validation on IPs, file hashes, and CVE identifiers.
> Importantly, there are **zero hard-coded API keys** anywhere in source control. All optional LLM and threat API keys are loaded dynamically from environment variables, with `final/.env.example` documented and `.env` excluded in `.gitignore`.
> Running `python final/test_final.py` verifies every MCP tool, live stdio JSON-RPC session, skill manifest, prompt-injection sanitizer, and FastAPI endpoint with a 100% pass rate."

---

### Slide 7: Source Code Walkthrough via Git Commits [12:00 – 14:00]
**Visual Cue:** Open `https://github.com/dtorres12025/gensec-Torres-Z23875984/commits/main` in Chrome and walk through commits chronologically.  
**Spoken Script:**
> "Finally, let's walk through our source code via our incremental git commit history on GitHub:
> - **Commit 1 (`initial commit for final`):** Created the `final/` directory with `app.py` and `screencast_url.txt` per Codelabs.
> - **Commit 2:** Implemented `final/mcp_server.py` with our 9 custom threat intelligence and defensive remediation tools, resources, and prompts.
> - **Commit 3:** Built the agentic orchestrator in `final/app.py`, async MCP client, CLI benchmark, and `test_final.py`.
> - **Commit 4:** Generated prompt screenshots and compiled the Word and PDF submission reports.
> - **Commits 5 & 6:** Added the interactive presentation teleprompter, upgraded MCP calls to live stdio JSON-RPC with live Shodan InternetDB & EPSS feeds, added `SKILL.md` manifests, and finalized all verification tests."

---

### Slide 8: Conclusion & Canvas Deliverables [14:00 – 15:00]
**Visual Cue:** Return to webcam + Slide 8 before stopping the recording.  
**Spoken Script:**
> "In conclusion, GenSec-XDR demonstrates a complete, end-to-end generative AI security engineering system integrating custom MCP clients, a FastMCP server, modular security skills, live OSINT feeds, and automated active containment.
> All source code is pushed to GitHub, the screencast link is recorded in `final/screencast_url.txt` and our report, and the verified PDF is uploaded to Canvas.
> Thank you very much for watching and for a great semester in COT 5930!"
