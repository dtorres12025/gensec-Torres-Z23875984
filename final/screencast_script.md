# GenSec-XDR Screencast Script (Easy-to-Read Guide)

**Target Length:** 8–12 minutes (Max 15 minutes)  
**Student:** Daniel Torres (`Z23875984`) | **Course:** FAU COT 5930  

---

## Before You Hit Record (Quick Setup)
1. **Start the app** in Terminal:
   ```bash
   cd "/Users/danieltorres/Documents/FAU Fall 2026/COT5930/gensec-Torres-Z23875984" && .venv/bin/python final/app.py --serve
   ```
2. **Open 3 browser tabs:**
   - **Tab 1:** `http://127.0.0.1:8000/presentation` (Presentation Slides — press **`→`** to go to the next slide)
   - **Tab 2:** `http://127.0.0.1:8000` (The live GenSec-XDR dashboard)
   - **Tab 3:** `https://github.com/dtorres12025/gensec-Torres-Z23875984/commits/main` (Your GitHub commits)
   - Keep this `screencast_script.md` file open on your **second screen** to read from.
3. **Turn on your webcam** (the rubric requires seeing your face on camera at the start).

---

## Part 1: Intro (0:00 – 1:00)
**On screen:** Webcam ON + Slide 1. Click **▶ Start** on the timer.

**Read out loud:**
> "Hi everyone, my name is Daniel Torres, and my FAU ID is Z23875984.  
> This is my final project for COT 5930, Security Engineering Systems with Generative AI.  
>
> For my project, I built **GenSec-XDR** — an AI-powered threat intelligence and incident response assistant.  
> Basically, when a security alert comes in, my app uses a custom MCP server, a custom MCP client, and security skills to check if an IP, file hash, or CVE is actually dangerous, block bad IPs, rotate leaked cloud keys, check login logs, and write up a formal NIST incident report."

---

## Part 2: GitHub Code Checkout (1:00 – 2:00)
**On screen:** Open a fresh Terminal window (use `/tmp` so you don't touch your main folder) and run:
```bash
cd /tmp
git clone https://github.com/dtorres12025/gensec-Torres-Z23875984.git
cd gensec-Torres-Z23875984
ls -la final/
```

**Read out loud:**
> "First, let me pull a fresh copy of the project straight from my GitHub repository.  
> Inside the `final` folder, here are the main files:
> - `mcp_server.py` — my custom MCP server with 9 threat intel and defense tools.
> - `app.py` — my MCP client, agent pipeline, and the web dashboard.
> - `skills/` — three `SKILL.md` files that guide how the agent handles triage, containment, and forensics.
> - `test_final.py` — my automated test suite.
> - And `screencast_url.txt` — where my video link goes."

---

## Part 3: How It Works — Custom MCP & Skills (2:00 – 3:30)
**On screen:** Stay on **Slide 3** (you can click the file tabs `final/mcp_server.py`, `final/app.py`, and `SKILL.md` right inside the slide to show the code without opening VS Code!).

**Read out loud:**
> "Let me quickly explain the new features I built that weren't in the class labs.  
>
> On the server side in `mcp_server.py`, I created 9 tools. Five of them do threat intelligence lookups — AbuseIPDB, VirusTotal, AlienVault OTX, Shodan, and CVE exploit scoring. Two of these — Shodan InternetDB and FIRST.org EPSS — actually pull live data from the internet without needing an API key, and fall back to local test data when offline.  
>
> The other four tools handle defense: generating firewall block rules, rotating leaked AWS or GitHub keys, scanning auth logs for brute-force attacks, and creating a NIST incident report.  
>
> On the client side in `app.py`, my MCP client opens a real stdio connection to the server, loads the three `SKILL.md` workflows, and can also connect to Google Gemini or OpenAI through LangGraph if an API key is set in `.env`."

---

## Part 4: Live Demo — Capabilities (3:30 – 7:00)
**On screen (Terminal):** Run the CLI benchmark in your main repo:
```bash
cd "/Users/danieltorres/Documents/FAU Fall 2026/COT5930/gensec-Torres-Z23875984"
.venv/bin/python final/app.py --test
```

**Read out loud while it runs:**
> "Now let's see it in action. First I'll run the CLI benchmark with `--test`.  
> You can see the MCP client connect over stdio, discover all 9 tools, and run through 4 real-world test scenarios — including pulling a live EPSS exploit score for the XZ Utils backdoor `CVE-2024-3094`. All 4 pass."

**On screen (Browser Tab 2 — `http://127.0.0.1:8000`):**
1. Click **Preset 1: APT29 C2 Beacon** → click **⚡ Autonomous Containment**.
2. Click **Preset 2: Leaked AWS Key** → click **⚡ Autonomous Containment**.
3. Click **▶ Run Automated Benchmark**.

**Read out loud as you click:**
> "Now let's look at the web dashboard.  
> First, I'll load **Preset 1**, which is a simulated APT29 attack with a suspicious IP, a Cobalt Strike hash, and Log4Shell. When I click **Autonomous Containment**, it runs 8 real MCP tool calls, gives it a **95 out of 100 CRITICAL** score, identifies APT29, generates an `iptables` block command, spots the SSH brute-force attempts in the logs, and creates a NIST report.  
>
> Next, I'll click **Preset 2**, where an AWS key is leaked from a Tor exit node. When I run it, the score hits **100 out of 100**, it blocks the Tor IP, and it automatically revokes and rotates that AWS key with a new audit ID.  
>
> And if I click **Run Automated Benchmark** right here, it tests all 4 presets in one click and shows the pass summary."

---

## Part 5: Live Demo — Limitations (7:00 – 8:45)
**On screen (Browser Tab 2 — `http://127.0.0.1:8000`):**
Click **Preset 4: DNS Allowlist Guard** → click **⚡ Autonomous Containment**.

**Read out loud:**
> "Now let's talk honestly about the system's limitations.  
>
> **First, blocking the wrong IP can break your own network.** If an automated tool blindly blocks every IP it sees, it could block Google DNS or a company gateway and take your own servers offline. In **Preset 4**, when I test Google DNS `8.8.8.8`, you can see our safety guardrail kicks in and refuses to block it — keeping the score at 0.  
>
> **Second, external API limits and zero-day delays.** Free threat feeds have strict rate limits, and brand-new zero-day attacks won't have signatures yet right when they come out.  
>
> **Third, root permissions and prompt injection.** Actually applying firewall rules to a Linux or Mac kernel requires `sudo` access. Giving an AI agent root access is risky if an attacker hides a prompt injection inside an alert — which is why my app strips out override prompts first and outputs the firewall command safely for review instead of running `sudo` blindly."

---

## Part 6: Code Quality & Tests (8:45 – 10:00)
**On screen:** Show **Slide 6** (click between the `final/.env.example` and `final/app.py` tabs right on the slide), then switch to Terminal and run:
```bash
.venv/bin/python final/test_final.py
```

**Read out loud:**
> "For code quality: there are zero hard-coded API keys anywhere in the code. Everything loads from `.env`, and I included an `.env.example` template while keeping `.env` ignored in `.gitignore`. Every function has docstrings, type hints, and strict input checks.  
>
> Let me run `test_final.py` — here you can see all 13 unit and integration tests passing, including real MCP stdio calls, resource reads, and the web dashboard endpoints."

---

## Part 7: GitHub Commits Walkthrough (10:00 – 11:45)
**On screen (Browser Tab 3 — GitHub Commits Page):**
Open `https://github.com/dtorres12025/gensec-Torres-Z23875984/commits/main` and click through your `final` commits from oldest to newest.

**Read out loud:**
> "Finally, let's walk through how I built this step-by-step using my git commits on GitHub:
> - **First commit (`initial commit for final`):** Set up the `final` folder with `app.py` and `screencast_url.txt`.
> - **Second commit:** Built `mcp_server.py` with the 9 threat intel and defense tools.
> - **Third commit:** Built `app.py` with the MCP client, dashboard, and test suite.
> - **Fourth & Fifth commits:** Added the interactive presentation teleprompter and generated the Word and PDF reports.
> - **Latest commit:** Upgraded everything to live stdio JSON-RPC, added live Shodan InternetDB and EPSS feeds, added the `SKILL.md` files, and expanded the test suite to 13 passing tests."

---

## Part 8: Wrap-Up (11:45 – 12:15)
**On screen:** Switch back to Slide 8 + webcam.

**Read out loud:**
> "To wrap up, GenSec-XDR shows how a custom MCP server, MCP client, and security skills can work together to triage threats and automate defense safely.  
> All code is pushed to GitHub, and the PDF report and video link are ready on Canvas.  
> Thanks for watching!"
