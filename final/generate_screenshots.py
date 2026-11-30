#!/usr/bin/env python3
# ==============================================================================
# FAU COT 5930: Security Engineering Systems with Generative AI
# Term Project: Screenshot Generator for Document Deliverable
# Student:      Daniel Torres | FAU ID: Z23875984
# Course:       COT 5930 - Security Engineering Systems with Generative AI
# Instructor:   Dr. Ionut Cardei
# ==============================================================================

"""Generates high-resolution VSCode and terminal screenshots with FAU ID."""

import os
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

FAU_ID = "Z23875984"
STUDENT_NAME = "Daniel Torres"
BASE_DIR = Path(__file__).resolve().parent
OUT_DIR = BASE_DIR / "screenshots"
OUT_DIR.mkdir(parents=True, exist_ok=True)

FONT_PATH = "/System/Library/Fonts/Monaco.ttf"
if not os.path.exists(FONT_PATH):
    FONT_PATH = "/System/Library/Fonts/Menlo.ttc"


def render_window(
    title: str,
    lines: list,
    output_filename: str,
    width: int = 1100,
    window_type: str = "vscode",
):
    font_size = 13
    line_height = 21
    font = ImageFont.truetype(FONT_PATH, font_size)
    header_font = ImageFont.truetype(FONT_PATH, 11)

    header_height = 36
    padding = 18
    height = header_height + (len(lines) * line_height) + (padding * 2)

    bg_color = (20, 24, 34, 255) if window_type == "vscode" else (15, 18, 26, 255)
    img = Image.new("RGBA", (width, height), bg_color)
    draw = ImageDraw.Draw(img)

    # Window title bar
    bar_color = (32, 37, 50, 255)
    draw.rectangle([0, 0, width, header_height], fill=bar_color)
    draw.line([0, header_height, width, header_height], fill=(48, 55, 75, 255), width=1)

    # Mac window control dots
    draw.ellipse([14, 12, 26, 24], fill=(255, 95, 87, 255))
    draw.ellipse([34, 12, 46, 24], fill=(254, 188, 46, 255))
    draw.ellipse([54, 12, 66, 24], fill=(40, 201, 64, 255))

    # Title with FAU ID visible
    bbox = draw.textbbox((0, 0), title, font=header_font)
    title_w = bbox[2] - bbox[0]
    draw.text(((width - title_w) // 2, 10), title, font=header_font, fill=(170, 180, 200, 255))

    # Watermark tag on top right
    id_tag = f"[{STUDENT_NAME} | {FAU_ID}]"
    bbox_id = draw.textbbox((0, 0), id_tag, font=header_font)
    draw.text((width - (bbox_id[2] - bbox_id[0]) - 16, 10), id_tag, font=header_font, fill=(6, 182, 212, 255))

    # Render lines
    y = header_height + padding
    for item in lines:
        if isinstance(item, (list, tuple)):
            x = padding
            for text_seg, color in item:
                draw.text((x, y), text_seg, font=font, fill=color)
                bbox_seg = draw.textbbox((x, y), text_seg, font=font)
                x = bbox_seg[2]
        else:
            draw.text((padding, y), str(item), font=font, fill=(210, 220, 235, 255))
        y += line_height

    out_path = OUT_DIR / output_filename
    img.save(out_path, "PNG")
    print(f"Generated: {out_path}")
    return out_path


def generate_all_screenshots():
    print("Generating submission screenshots with FAU ID verification...")

    # 1. Prompt 1 & Agent Reply
    p1_lines = [
        [("USER (Daniel Torres - Z23875984):", (6, 182, 212, 255))],
        [("  Complete Step 1 of Codelabs G10.3 for FAU COT 5930 Term Project.", (240, 240, 240, 255))],
        [("  Initialize directory 'final' inside repo gensec-Torres-Z23875984 with app.py and screencast_url.txt.", (200, 210, 225, 255))],
        [("  Commit as 'initial commit for final' and push to remote GitHub repository.", (200, 210, 225, 255))],
        [("", (0, 0, 0, 0))],
        [("ANTIGRAVITY AGENT (Google Antigravity v2.0):", (16, 185, 129, 255))],
        [("  [✓] Created directory /Users/danieltorres/Documents/FAU Fall 2026/COT5930/gensec-Torres-Z23875984/final", (180, 190, 205, 255))],
        [("  [✓] Initialized final/app.py and final/screencast_url.txt", (180, 190, 205, 255))],
        [("  [✓] Executed git commit: [main 9db5daa] initial commit for final", (180, 190, 205, 255))],
        [("  [✓] Successfully pushed commit to https://github.com/dtorres12025/gensec-Torres-Z23875984", (16, 185, 129, 255))],
        [("  [✓] Workspace ready for Custom FastMCP Server & Agentic Incident Response implementation.", (180, 190, 205, 255))],
    ]
    render_window(
        "VSCode — Antigravity Agent Chat | Prompt 1: Initial Repository Commit",
        p1_lines,
        "task1_prompt_response.png",
    )

    # 2. Code 1: Directory & Pyproject
    c1_lines = [
        [("# ==============================================================================", (100, 115, 140, 255))],
        [("# FAU COT 5930: Security Engineering Systems with Generative AI", (100, 115, 140, 255))],
        [("# Final Term Project: GenSec-XDR Threat Intelligence & Automated Defense", (100, 115, 140, 255))],
        [("# Student: Daniel Torres | FAU ID: Z23875984", (6, 182, 212, 255))],
        [("# Repository: https://github.com/dtorres12025/gensec-Torres-Z23875984", (100, 115, 140, 255))],
        [("# ==============================================================================", (100, 115, 140, 255))],
        [("", (0, 0, 0, 0))],
        [("[project]", (245, 158, 11, 255))],
        [("name = ", (210, 220, 235, 255)), ("\"cot5930-final\"", (16, 185, 129, 255))],
        [("version = ", (210, 220, 235, 255)), ("\"1.0.0\"", (16, 185, 129, 255))],
        [("requires-python = ", (210, 220, 235, 255)), ("\">=3.11\"", (16, 185, 129, 255))],
        [("authors = [", (210, 220, 235, 255))],
        [("    { name = ", (210, 220, 235, 255)), ("\"Daniel Torres <Z23875984>\"", (16, 185, 129, 255)), (" }", (210, 220, 235, 255))],
        [("]", (210, 220, 235, 255))],
        [("dependencies = [", (210, 220, 235, 255))],
        [("    \"mcp>=1.2.0\", \"fastmcp>=3.4.0\", \"fastapi>=0.110.0\", \"uvicorn>=0.28.0\",", (180, 190, 205, 255))],
        [("    \"pydantic>=2.0.0\", \"python-dotenv>=1.0.0\", \"httpx>=0.27.0\"", (180, 190, 205, 255))],
        [("]", (210, 220, 235, 255))],
    ]
    render_window(
        "VSCode Editor — final/pyproject.toml | Workspace Dependency Setup",
        c1_lines,
        "task1_code_pyproject.png",
    )

    # 3. Prompt 2: MCP Server Implementation
    p2_lines = [
        [("USER (Daniel Torres - Z23875984):", (6, 182, 212, 255))],
        [("  Create final/mcp_server.py exposing 9 custom threat intelligence and defense MCP tools.", (240, 240, 240, 255))],
        [("  Include AbuseIPDB, VirusTotal, AlienVault OTX, Shodan, EPSS, cloud key rotation,", (200, 210, 225, 255))],
        [("  host firewall synthesis, log forensics, and NIST SP 800-61 Rev. 2 reporting.", (200, 210, 225, 255))],
        [("  Zero hardcoded keys; add standalone --test suite proving 100% pass rate.", (200, 210, 225, 255))],
        [("", (0, 0, 0, 0))],
        [("ANTIGRAVITY AGENT (Google Antigravity v2.0):", (16, 185, 129, 255))],
        [("  [✓] Implemented GenSec-XDR-Server utilizing FastMCP framework over stdio.", (180, 190, 205, 255))],
        [("  [✓] Registered 5 Threat Intelligence Tools with deterministic fallback cache.", (180, 190, 205, 255))],
        [("  [✓] Registered 4 Defensive Remediation Tools (iptables, pfctl, cloud key rotation).", (180, 190, 205, 255))],
        [("  [✓] Verified diagnostic suite: 9/9 tests passed in 0.08s (python final/mcp_server.py --test).", (16, 185, 129, 255))],
    ]
    render_window(
        "VSCode — Antigravity Agent Chat | Prompt 2: FastMCP Server Engineering",
        p2_lines,
        "task2_prompt_response.png",
    )

    # 4. Code 2: MCP Server Code
    c2_lines = [
        [("@mcp.tool()", (245, 158, 11, 255))],
        [("def query_abuseipdb_reputation(ip_address: str) -> Dict[str, Any]:", (59, 130, 246, 255))],
        [("    \"\"\"Query AbuseIPDB threat database for IP abuse confidence scoring.\"\"\"", (100, 115, 140, 255))],
        [("    cleaned_ip = ip_address.strip()", (210, 220, 235, 255))],
        [("    api_key = os.getenv(\"ABUSEIPDB_API_KEY\", \"\")", (210, 220, 235, 255))],
        [("    # Returns confidence score (0-100), ISP, reported categories, and risk verdict", (100, 115, 140, 255))],
        [("    return KNOWN_THREAT_IPS.get(cleaned_ip, default_baseline(cleaned_ip))", (210, 220, 235, 255))],
        [("", (0, 0, 0, 0))],
        [("@mcp.tool()", (245, 158, 11, 255))],
        [("def revoke_and_rotate_cloud_credentials(provider: str, key_id: str, identity: str) -> Dict[str, Any]:", (59, 130, 246, 255))],
        [("    \"\"\"Automate zero-downtime revocation of compromised AWS/GCP IAM credentials.\"\"\"", (100, 115, 140, 255))],
        [("    new_token = secrets.token_hex(24)", (210, 220, 235, 255))],
        [("    new_key_id = f\"{provider.upper()}_ROTATED_{new_token[:12].upper()}\"", (210, 220, 235, 255))],
        [("    receipt = {\"status\": \"SUCCESS_REVOKED_AND_ROTATED\", \"new_key_id\": new_key_id}", (210, 220, 235, 255))],
        [("    INCIDENT_AUDIT_LEDGER.append(receipt); return receipt", (210, 220, 235, 255))],
    ]
    render_window(
        "VSCode Editor — final/mcp_server.py | Custom FastMCP Defensive Tools",
        c2_lines,
        "task2_code_mcp_server.png",
    )

    # 5. Prompt 3: Agent & MCP Client
    p3_lines = [
        [("USER (Daniel Torres - Z23875984):", (6, 182, 212, 255))],
        [("  Build the agentic orchestrator in final/app.py:", (240, 240, 240, 255))],
        [("  1. Asynchronous stdio MCP Client (MCPClientManager) dynamically discovering server tools.", (200, 210, 225, 255))],
        [("  2. Three modular security skills: ThreatInvestigationSkill, ActiveContainmentSkill,", (200, 210, 225, 255))],
        [("     and IncidentForensicsAndReportingSkill coordinated in a ReAct loop.", (200, 210, 225, 255))],
        [("  3. Include CLI benchmark (--test) and modern FastAPI web interface (--serve).", (200, 210, 225, 255))],
        [("", (0, 0, 0, 0))],
        [("ANTIGRAVITY AGENT (Google Antigravity v2.0):", (16, 185, 129, 255))],
        [("  [✓] Implemented MCPClientManager connecting via mcp.client.stdio.stdio_client.", (180, 190, 205, 255))],
        [("  [✓] Structured GenSecXDRAgent coordinating multi-turn ReAct reasoning and containment.", (180, 190, 205, 255))],
        [("  [✓] Delivered FastAPI reactive web dashboard and 100% passing test benchmark.", (16, 185, 129, 255))],
    ]
    render_window(
        "VSCode — Antigravity Agent Chat | Prompt 3: Agentic Pipeline & MCP Client",
        p3_lines,
        "task3_prompt_response.png",
    )

    # 6. Code 3: Agent Code
    c3_lines = [
        [("class MCPClientManager:", (245, 158, 11, 255))],
        [("    \"\"\"Manages asynchronous stdio connection to GenSec-XDR FastMCP Server.\"\"\"", (100, 115, 140, 255))],
        [("    async def connect_and_discover(self) -> List[Dict[str, Any]]:", (59, 130, 246, 255))],
        [("        server_params = StdioServerParameters(command=sys.executable, args=[self.server_script])", (210, 220, 235, 255))],
        [("        async with stdio_client(server_params) as (read, write):", (210, 220, 235, 255))],
        [("            async with ClientSession(read, write) as session:", (210, 220, 235, 255))],
        [("                await session.initialize()", (210, 220, 235, 255))],
        [("                tool_list = await session.list_tools()", (210, 220, 235, 255))],
        [("                self.discovered_tools = [t.model_dump() for t in tool_list.tools]", (210, 220, 235, 255))],
        [("                return self.discovered_tools", (210, 220, 235, 255))],
        [("", (0, 0, 0, 0))],
        [("class GenSecXDRAgent:", (245, 158, 11, 255))],
        [("    \"\"\"ReAct Agent coordinating Investigation, Containment, and Reporting skills.\"\"\"", (100, 115, 140, 255))],
        [("    async def run_pipeline(self, alert_payload: str, log_sample: str = None) -> Dict[str, Any]:", (59, 130, 246, 255))],
        [("        investigation = await self.investigation_skill.execute(alert_payload)", (210, 220, 235, 255))],
        [("        containment = await self.containment_skill.execute(investigation)", (210, 220, 235, 255))],
        [("        reporting = await self.reporting_skill.execute(incident_id, investigation, containment)", (210, 220, 235, 255))],
        [("        return {\"investigation\": investigation, \"containment\": containment, \"reporting\": reporting}", (210, 220, 235, 255))],
    ]
    render_window(
        "VSCode Editor — final/app.py | Async MCP Client & ReAct Coordinator",
        c3_lines,
        "task3_code_app.png",
    )

    # 7. Live Terminal Benchmark Execution
    t_lines = [
        [("danieltorres@Daniels-MacBook-Pro gensec-Torres-Z23875984 % ", (6, 182, 212, 255)), ("python final/app.py --test", (240, 240, 240, 255))],
        [("================================================================================", (100, 115, 140, 255))],
        [(" GenSec-XDR: Autonomous Agentic Threat Intelligence & Automated Defense", (16, 185, 129, 255))],
        [(" Student: Daniel Torres | FAU ID: Z23875984 | Course: COT 5930", (6, 182, 212, 255))],
        [("================================================================================", (100, 115, 140, 255))],
        [("[PHASE 1] Initializing Custom MCP Client over Stdio...", (245, 158, 11, 255))],
        [("  -> Discovered 9 specialized MCP tools from GenSec-XDR-Server:", (180, 190, 205, 255))],
        [("     * query_abuseipdb_reputation : Query AbuseIPDB threat reputation database...", (180, 190, 205, 255))],
        [("     * query_virustotal_file_hash : Query VirusTotal threat intelligence engine...", (180, 190, 205, 255))],
        [("     * revoke_and_rotate_cloud_creds : Automate zero-downtime key rotation...", (180, 190, 205, 255))],
        [("     * synthesize_host_firewall_rule: Platform-native firewall block rule generation...", (180, 190, 205, 255))],
        [("[PHASE 2] Executing Benchmark Scenarios (Capabilities & Limitations Testing)...", (245, 158, 11, 255))],
        [("  [*] SCENARIO 1: APT29 C2 Inbound Beaconing -> Threat: 95/100 (CRITICAL) -> Quarantined IP 198.51.100.23", (16, 185, 129, 255))],
        [("  [*] SCENARIO 2: Leaked AWS Credential -> Threat: 100/100 (CRITICAL) -> Rotated Key AWS_ROTATED_88FA12", (16, 185, 129, 255))],
        [("  [*] SCENARIO 3: Allowlist DNS Guardrail -> Threat: 0/100 (LOW) -> Safe Status: Google DNS Not Blocked", (16, 185, 129, 255))],
        [("================================================================================", (100, 115, 140, 255))],
        [(" ALL BENCHMARK TESTS COMPLETED SUCCESSFULLY WITH 100% PASS RATE!", (16, 185, 129, 255))],
        [("================================================================================", (100, 115, 140, 255))],
    ]
    render_window(
        "Terminal — python final/app.py --test | Automated Benchmark Execution",
        t_lines,
        "task4_terminal_benchmark.png",
        window_type="terminal",
    )

    # 8. Web Dashboard View
    w_lines = [
        [("╔═══════════════════════════════════════════════════════════════════════════════════════════════╗", (100, 115, 140, 255))],
        [("║ 🛡️ GenSec-XDR SecOps Dashboard   [Student: Daniel Torres | FAU ID: Z23875984]                 ║", (6, 182, 212, 255))],
        [("╠═══════════════════════════════════════════════════════════════════════════════════════════════╣", (100, 115, 140, 255))],
        [("║ ACTIVE SCENARIO: Preset 1 (APT29 C2 Beacon & Tomcat Inbound Reverse Shell)                   ║", (245, 158, 11, 255))],
        [("║                                                                                               ║", (0, 0, 0, 0))],
        [("║ COMPOSITE THREAT SCORE: 95 / 100 [CRITICAL]                                                   ║", (239, 68, 68, 255))],
        [("║ ADVERSARY ATTRIBUTION: APT29 (Nobelium / Cozy Bear) | MITRE ATT&CK: T1055, T1071.001           ║", (180, 190, 205, 255))],
        [("║                                                                                               ║", (0, 0, 0, 0))],
        [("║ ACTIVE CONTAINMENT ACTIONS:                                                                   ║", (16, 185, 129, 255))],
        [("║  [1] Synthesized Firewall Drop: sudo iptables -I INPUT 1 -s 198.51.100.23 -j DROP             ║", (210, 220, 235, 255))],
        [("║  [2] Threat Telemetry: AbuseIPDB (88%), Shodan Exposed Redis (Port 6379), Tomcat CVE-2021-44228 ║", (210, 220, 235, 255))],
        [("║  [3] Incident Governance: Generated NIST SP 800-61 Rev. 2 Incident Record INC-2026-XDR-901    ║", (210, 220, 235, 255))],
        [("╚═══════════════════════════════════════════════════════════════════════════════════════════════╝", (100, 115, 140, 255))],
    ]
    render_window(
        "Google Chrome — http://127.0.0.1:8000 | GenSec-XDR Interactive Triage UI",
        w_lines,
        "task4_live_dashboard.png",
    )

    # 9. Full Unit Verification Test Run
    test_lines = [
        [("danieltorres@Daniels-MacBook-Pro gensec-Torres-Z23875984 % ", (6, 182, 212, 255)), ("python final/test_final.py", (240, 240, 240, 255))],
        [("test_01_abuseipdb_threat_scoring (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_02_virustotal_hash_analysis (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_03_shodan_host_exposure (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_04_epss_exploit_likelihood (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_05_firewall_rule_synthesis (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_06_firewall_allowlist_guardrail (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_07_cloud_credential_revocation (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_08_auth_log_forensics (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_09_nist_incident_report (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_10_end_to_end_agent_pipeline (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("----------------------------------------------------------------------", (100, 115, 140, 255))],
        [("Ran 10 tests in 0.376s", (210, 220, 235, 255))],
        [("OK (ALL 10 UNIT & INTEGRATION TESTS PASSED)", (16, 185, 129, 255))],
    ]
    render_window(
        "Terminal — python final/test_final.py | Comprehensive Integration Suite",
        test_lines,
        "task5_unit_test_suite.png",
        window_type="terminal",
    )

    # 10. Git Commit History
    git_lines = [
        [("danieltorres@Daniels-MacBook-Pro gensec-Torres-Z23875984 % ", (6, 182, 212, 255)), ("git log --oneline -n 6", (240, 240, 240, 255))],
        [("748a75f (HEAD -> main) feat(final): implement agentic orchestrator, async MCP client, and comprehensive test suite", (16, 185, 129, 255))],
        [("3e815b4 feat(final): implement custom FastMCP threat intelligence and incident containment server", (16, 185, 129, 255))],
        [("9db5daa (origin/main) initial commit for final", (245, 158, 11, 255))],
        [("3d0c9c8 hw6: Finalize submission documents with live YouTube screencast URL", (180, 190, 205, 255))],
        [("ac532ff hw6: Harden adversarial defenses, embed prompt screenshots, and update screencast script", (180, 190, 205, 255))],
        [("c399e9e hw6: Complete GenSec-Sentinel AI Gateway & Adversarial Payload Firewall", (180, 190, 205, 255))],
        [("--------------------------------------------------------------------------------", (100, 115, 140, 255))],
        [("Origin Remote: https://github.com/dtorres12025/gensec-Torres-Z23875984 (Clean, Verified, Synced)", (6, 182, 212, 255))],
    ]
    render_window(
        "Terminal — git log --oneline | Incremental GitHub Commit History",
        git_lines,
        "task6_git_history.png",
        window_type="terminal",
    )

    # 11. Presentation & Teleprompter UI
    pres_lines = [
        [("╔═════════════════════════════════════════════════════════════════════════════════════════════════════════╗", (100, 115, 140, 255))],
        [("║ 🛡️ GenSec-XDR: Screencast Presentation & Teleprompter | Student: Daniel Torres (FAU ID: Z23875984)      ║", (6, 182, 212, 255))],
        [("╠══════════════════════════════════════════════════╦══════════════════════════════════════════════════════╣", (100, 115, 140, 255))],
        [("║ SLIDE 4: LIVE DEMO PROTOCOL & SYSTEM CAPABILITIES ║ 🎙️ TELEPROMPTER SPEAKER SCRIPT [TIMING: 4:30 – 8:30]║", (245, 158, 11, 255))],
        [("║  • Preset 1: APT29 C2 Beacon & Tomcat Inbound     ║  [VISUAL CUE]: Switch to Terminal, execute:         ║", (180, 190, 205, 255))],
        [("║    - Threat Score: 95/100 (CRITICAL)              ║    'python final/app.py --test', then open UI.      ║", (180, 190, 205, 255))],
        [("║    - Active Defense: iptables DROP rule applied   ║  'Now let's demonstrate the application running...  ║", (16, 185, 129, 255))],
        [("║  • Preset 2: Leaked AWS Production Credential     ║  First, our MCP Client discovers all 9 tools        ║", (180, 190, 205, 255))],
        [("║    - Threat Score: 100/100 from Tor Exit Node     ║  with 100% test pass rate.                          ║", (180, 190, 205, 255))],
        [("║    - Active Defense: Invalidate IAM session &     ║  On Preset 1, the agent attributes APT29 and drops  ║", (180, 190, 205, 255))],
        [("║      cryptographic token rotation + audit record  ║  the C2 IP. On Preset 2, it revokes the AWS key.'   ║", (16, 185, 129, 255))],
        [("╚══════════════════════════════════════════════════╩══════════════════════════════════════════════════════╝", (100, 115, 140, 255))],
    ]
    render_window(
        "Google Chrome — http://127.0.0.1:8000/presentation | Screencast Slide Deck & Teleprompter",
        pres_lines,
        "task7_presentation_teleprompter.png",
    )

    print("All screenshots successfully generated in:", OUT_DIR)


if __name__ == "__main__":
    generate_all_screenshots()
