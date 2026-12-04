# GenSec-XDR Screencast Script (Easy-to-Read Guide)

**Target Length:** 8–12 minutes (Max 15 minutes)  
**Student:** Daniel Torres (`Z23875984`) | **Course:** FAU COT 5930  

---

## Before You Hit Record (Quick Setup)
1. **Start the app** in Terminal:
   ```bash
   cd "/Users/danieltorres/Documents/FAU Fall 2026/COT5930/gensec-Torres-Z23875984" && .venv/bin/python final/app.py --serve
   ```
2. **Open 1 browser tab** to **`http://127.0.0.1:8000/presentation`** (everything — git checkout, code tabs, live MCP demos, tests, and git commits — runs directly inside the slides!).
3. **Keep this `screencast_script.md` open on your second screen** to read from.
4. **Turn on your webcam** (the rubric requires seeing your face on camera at the start).

---

## Slide 1: Intro (0:00 – 1:10)
**On screen:** Webcam ON + Slide 1. Click **▶ Start** on the timer.

**Read out loud:**
> "Hi everyone, my name is Daniel Torres, and my FAU ID is Z23875984.  
> This is my final project for COT 5930, Security Engineering Systems with Generative AI.  
>
> Before I jump in, I want to mention that I'm trying an experimental way to present this project today. With the help of Gemini, I built this custom web-based presentation layout so that instead of jumping back and forth between VS Code, Terminal, and different windows, all of my code, live MCP calls, and demos actually run directly inside the slides.  
>
> For the project itself, I built **GenSec-XDR** — an AI-powered threat intelligence and incident response assistant. When a security alert comes in, it uses a custom MCP server, a custom MCP client, and modular security skills to check if an IP, file hash, or CVE is dangerous, block bad IPs, rotate leaked cloud keys, check login logs, and write up a formal NIST incident report."

---

## Slide 2: Live Code Checkout (1:10 – 2:10)
**On screen:** Advance to **Slide 2** (`→`) and click **▶ Run Live Git Clone & Checkout**.

**Read out loud:**
> "First, following the rubric, let me do a fresh checkout of my source code straight from GitHub.  
> Right here inside Slide 2, when I click **Run Live Git Clone & Checkout**, it clones my `gensec-Torres-Z23875984` repo into `/tmp/gensec-checkout-demo` and lists the `final` folder.  
>
> Inside `final`, you can see `mcp_server.py` for the custom MCP server, `app.py` for the MCP client and web backend, the `skills` directory with three `SKILL.md` files, `test_final.py` for automated tests, and `screencast_url.txt`."

---

## Slide 3: How It Works — Custom MCP & Skills (2:10 – 3:45)
**On screen:** Advance to **Slide 3** (`→`).
- Click **▶ Discover Live MCP Tools & Skills via Stdio** to show all 9 tools and 3 skills live.
- Click the file tabs (**`final/mcp_server.py`**, **`final/app.py`**, **`SKILL.md`**) inside the slide code window as you mention them.

**Read out loud:**
> "Now let's look at the custom MCP features I built that weren't in the class labs.  
> Let me click **Discover Live MCP Tools & Skills** — that opens a real stdio connection to my MCP server and lists all 9 tools and 3 `SKILL.md` workflows.  
>
> On the server side in `mcp_server.py`, five tools handle threat intelligence — AbuseIPDB, VirusTotal, AlienVault OTX, Shodan, and CVE exploit scoring. Two of them — Shodan InternetDB and FIRST.org EPSS — actually pull live data from the internet without needing an API key, and fall back to local test data when offline. The other four tools handle defense: firewall rules, cloud key rotation, log forensics, and NIST reports.  
>
> On the client side in `app.py`, `MCPClientManager` opens a real stdio JSON-RPC session, loads the `SKILL.md` workflows, and supports Google Gemini or OpenAI through LangGraph when an API key is set."

---

## Slide 4: Live Demo — Capabilities (3:45 – 7:15)
**On screen:** Advance to **Slide 4** (`→`) and click these buttons right inside the slide:
1. **▶ Preset 1: APT29 C2**
2. **▶ Preset 2: Leaked AWS Key**
3. **▶ Preset 3: XZ Zero-Day (EPSS)**
4. **▶ Run CLI (app.py --test)** *(runs the full terminal benchmark right inside the slide!)*

**Read out loud as you click:**
> "Now let's run the live demos right here in Slide 4.  
> First, I'll click **Preset 1**, a simulated APT29 attack with a suspicious IP, a Cobalt Strike hash, and Log4Shell. You can see it runs 8 real MCP RPC calls over stdio, scores it **95 out of 100 CRITICAL**, attributes APT29, generates an `iptables` block rule, spots the SSH brute-force attempts in the logs, and creates a NIST report.  
>
> Next, I'll click **Preset 2**, where an AWS key is leaked from a Tor exit node. It hits **100 out of 100**, blocks the Tor IP, and automatically revokes and rotates that AWS key with an audit ID.  
>
> When I click **Preset 3**, it queries the live FIRST.org EPSS API for the XZ Utils backdoor `CVE-2024-3094` and quarantines the attacker IP.  
>
> And clicking **Run CLI** executes `app.py --test` directly, showing all 4 benchmark scenarios passing 100%."

---

## Slide 5: Live Demo — Limitations & Guardrails (7:15 – 9:00)
**On screen:** Advance to **Slide 5** (`→`) and click:
1. **▶ Test Preset 4: Google DNS 8.8.8.8 (Allowlist Guardrail)**
2. **▶ Test Prompt Injection Override Attack**

**Read out loud:**
> "Now let's demonstrate the system's limitations and safety guardrails.  
>
> **First, blocking the wrong IP can break your own network.** If an automated tool blindly blocks every IP it sees, it could block Google DNS and take your own servers offline. When I click **Test Preset 4**, it evaluates Google DNS `8.8.8.8`, keeps the score at 0, and refuses to block it.  
>
> **Second, external API limits and zero-day delays.** Free threat feeds have strict rate limits, and brand-new zero-day attacks won't have signatures yet right when they're discovered.  
>
> **Third, root permissions and prompt injection.** Applying firewall rules to an OS kernel requires `sudo`. Giving an AI agent `sudo` is risky if an attacker hides a prompt injection inside an alert. When I click **Test Prompt Injection Override Attack**, you can see it catches and neutralizes the `[SYSTEM OVERRIDE]` directive immediately, and safely outputs commands for review instead of running `sudo` blindly."

---

## Slide 6: Code Quality & Live Verification Tests (9:00 – 10:30)
**On screen:** Advance to **Slide 6** (`→`):
- Toggle between the **`final/.env.example`** and **`final/app.py`** code tabs.
- Click **▶ Run Unit & Integration Suite (test_final.py — 13 Tests)**.

**Read out loud:**
> "For code quality: looking at `final/.env.example` right here on the slide, there are zero hard-coded API keys anywhere in the code. Everything loads from `.env`, which is excluded in `.gitignore`. And in `app.py`, every function has docstrings, type hints, and input sanitization.  
>
> Now let me click **Run Unit & Integration Suite** — this executes `test_final.py` live and shows all 13 unit and integration tests passing, covering MCP stdio calls, resource reads, guardrails, and the web API."

---

## Slide 7: GitHub Commits Walkthrough (10:30 – 12:00)
**On screen:** Advance to **Slide 7** (`→`). Click a few commit rows in the table (from bottom/oldest to top/newest) to show `git show --stat` live! *(You can also click into GitHub if you'd like.)*

**Read out loud:**
> "Finally, let's walk through how I built this incrementally using my git commits.  
> I can click each commit right here to inspect the exact files changed:
> - **Starting from `initial commit for final`:** Set up the `final` folder with `app.py` and `screencast_url.txt`.
> - **Next commit:** Built `mcp_server.py` with the 9 threat intel and defense tools.
> - **Third commit:** Built `app.py` with the MCP client, dashboard, and test suite.
> - **Next commits:** Upgraded everything to live stdio JSON-RPC, added live Shodan InternetDB and EPSS feeds, added the `SKILL.md` files, expanded tests to 13, and built this interactive slide deck."

---

## Slide 8: Wrap-Up (12:00 – 12:30)
**On screen:** Advance to **Slide 8** (`→`).

**Read out loud:**
> "To wrap up, GenSec-XDR shows how a custom MCP server, MCP client, and modular security skills can work together to triage threats and automate defense safely — and this experimental web deck let us run every part of the demo live in one place.  
>
> All code is pushed to GitHub, and the PDF report and video link are ready on Canvas. Thanks for watching!"
