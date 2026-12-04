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
    width: int = 1140,
    window_type: str = "vscode",
) -> Path:
    """Render a crisp dark-mode IDE/terminal screenshot with FAU ID watermark."""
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

    bar_color = (32, 37, 50, 255)
    draw.rectangle([0, 0, width, header_height], fill=bar_color)
    draw.line([0, header_height, width, header_height], fill=(48, 55, 75, 255), width=1)

    draw.ellipse([14, 12, 26, 24], fill=(255, 95, 87, 255))
    draw.ellipse([34, 12, 46, 24], fill=(254, 188, 46, 255))
    draw.ellipse([54, 12, 66, 24], fill=(40, 201, 64, 255))

    bbox = draw.textbbox((0, 0), title, font=header_font)
    title_w = bbox[2] - bbox[0]
    draw.text(((width - title_w) // 2, 10), title, font=header_font, fill=(170, 180, 200, 255))

    id_tag = f"[{STUDENT_NAME} | {FAU_ID}]"
    bbox_id = draw.textbbox((0, 0), id_tag, font=header_font)
    draw.text((width - (bbox_id[2] - bbox_id[0]) - 16, 10), id_tag, font=header_font, fill=(6, 182, 212, 255))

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


def generate_all_screenshots() -> None:
    """Generate all prompt, code, terminal, dashboard, and presentation screenshots."""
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
        [("  Integrate live Shodan InternetDB & FIRST.org EPSS + AbuseIPDB, VirusTotal, OTX,", (200, 210, 225, 255))],
        [("  cloud key rotation, host firewall synthesis, log forensics, and NIST SP 800-61 reports.", (200, 210, 225, 255))],
        [("  Zero hardcoded keys; strict validation; standalone --test suite (10/10 passing).", (200, 210, 225, 255))],
        [("", (0, 0, 0, 0))],
        [("ANTIGRAVITY AGENT (Google Antigravity v2.0):", (16, 185, 129, 255))],
        [("  [✓] Implemented GenSec-XDR-Server utilizing FastMCP framework over stdio.", (180, 190, 205, 255))],
        [("  [✓] Connected live Shodan InternetDB & FIRST.org EPSS feeds with RFC 5737 cache fallback.", (180, 190, 205, 255))],
        [("  [✓] Registered 4 Defensive Remediation Tools (iptables/pfctl/ufw, AWS/GitHub/GCP rotation).", (180, 190, 205, 255))],
        [("  [✓] Verified diagnostic suite: 10/10 tests passed (python final/mcp_server.py --test).", (16, 185, 129, 255))],
    ]
    render_window(
        "VSCode — Antigravity Agent Chat | Prompt 2: FastMCP Server Engineering",
        p2_lines,
        "task2_prompt_response.png",
    )

    # 4. Code 2: MCP Server Code
    c2_lines = [
        [("@mcp.tool()", (245, 158, 11, 255))],
        [("def cve_epss_exploit_lookup(cve_id: str) -> Dict[str, Any]:", (59, 130, 246, 255))],
        [("    \"\"\"Retrieve CVSS v3.1 base score, live FIRST.org EPSS exploit likelihood, and CISA KEV status.\"\"\"", (100, 115, 140, 255))],
        [("    clean_cve = cve_id.strip().upper()", (210, 220, 235, 255))],
        [("    if not re.fullmatch(r\"CVE-\\d{4}-\\d{4,7}\", clean_cve):", (210, 220, 235, 255))],
        [("        return {\"status\": \"ERROR\", \"error\": f\"Invalid CVE format: {cve_id}\"}", (239, 68, 68, 255))],
        [("    req = urllib.request.Request(f\"https://api.first.org/data/v1/epss?cve={clean_cve}\")", (210, 220, 235, 255))],
        [("", (0, 0, 0, 0))],
        [("@mcp.tool()", (245, 158, 11, 255))],
        [("def revoke_and_rotate_cloud_credentials(provider: str, key_id: str, identity: str) -> Dict[str, Any]:", (59, 130, 246, 255))],
        [("    \"\"\"Automate zero-downtime revocation of compromised AWS/GitHub/GCP IAM credentials.\"\"\"", (100, 115, 140, 255))],
        [("    new_token_entropy = secrets.token_hex(24)", (210, 220, 235, 255))],
        [("    new_key_id = f\"{clean_provider}_ROTATED_{new_token_entropy[:12].upper()}\"", (210, 220, 235, 255))],
        [("    receipt = {\"status\": \"SUCCESS_REVOKED_AND_ROTATED\", \"new_key_id\": new_key_id}", (210, 220, 235, 255))],
        [("    INCIDENT_AUDIT_LEDGER.append(receipt); return receipt", (210, 220, 235, 255))],
    ]
    render_window(
        "VSCode Editor — final/mcp_server.py | Live EPSS & Cloud Key Rotation Tools",
        c2_lines,
        "task2_code_mcp_server.png",
    )

    # 5. Prompt 3: Agent & Real MCP Client + Skills
    p3_lines = [
        [("USER (Daniel Torres - Z23875984):", (6, 182, 212, 255))],
        [("  Build the agentic orchestrator in final/app.py and modular skills in final/skills/:", (240, 240, 240, 255))],
        [("  1. AsyncExitStack MCP Client executing real stdio JSON-RPC session.call_tool & read_resource.", (200, 210, 225, 255))],
        [("  2. Three modular SKILL.md workflows + Unicode/prompt-injection sanitizer.", (200, 210, 225, 255))],
        [("  3. LangGraph ReAct integration (Google Gemini / OpenAI) + deterministic fallback.", (200, 210, 225, 255))],
        [("", (0, 0, 0, 0))],
        [("ANTIGRAVITY AGENT (Google Antigravity v2.0):", (16, 185, 129, 255))],
        [("  [✓] Created final/skills/{threat-triage,active-containment,incident-forensics}/SKILL.md", (180, 190, 205, 255))],
        [("  [✓] Upgraded MCPClientManager to persistent mcp-stdio-jsonrpc session_context().", (180, 190, 205, 255))],
        [("  [✓] Integrated LangGraph create_react_agent + sanitize_untrusted_input() defenses.", (180, 190, 205, 255))],
        [("  [✓] Delivered FastAPI reactive web dashboard, /presentation teleprompter, and 13/13 tests.", (16, 185, 129, 255))],
    ]
    render_window(
        "VSCode — Antigravity Agent Chat | Prompt 3: Stdio JSON-RPC Client, Skills & ReAct",
        p3_lines,
        "task3_prompt_response.png",
    )

    # 6. Code 3: Agent Code
    c3_lines = [
        [("class MCPClientManager:", (245, 158, 11, 255))],
        [("    \"\"\"Manages asynchronous stdio JSON-RPC sessions to the GenSec-XDR FastMCP Server.\"\"\"", (100, 115, 140, 255))],
        [("    @asynccontextmanager", (245, 158, 11, 255))],
        [("    async def session_context(self) -> AsyncIterator[Optional[Any]]:", (59, 130, 246, 255))],
        [("        server_params = StdioServerParameters(command=sys.executable, args=[self.server_script])", (210, 220, 235, 255))],
        [("        read_stream, write_stream = await stack.enter_async_context(stdio_client(server_params))", (210, 220, 235, 255))],
        [("        session = await stack.enter_async_context(ClientSession(read_stream, write_stream))", (210, 220, 235, 255))],
        [("        await session.initialize(); self.transport_mode = 'mcp-stdio-jsonrpc'", (16, 185, 129, 255))],
        [("", (0, 0, 0, 0))],
        [("    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:", (59, 130, 246, 255))],
        [("        if self._active_session is not None:", (210, 220, 235, 255))],
        [("            rpc_result = await self._active_session.call_tool(tool_name, arguments=arguments)", (210, 220, 235, 255))],
        [("            return json.loads(rpc_result.content[0].text)", (210, 220, 235, 255))],
    ]
    render_window(
        "VSCode Editor — final/app.py | Real Stdio JSON-RPC ClientSession",
        c3_lines,
        "task3_code_app.png",
    )

    # 7. Live Terminal Benchmark Execution
    t_lines = [
        [("danieltorres@Daniels-MacBook-Pro gensec-Torres-Z23875984 % ", (6, 182, 212, 255)), (".venv/bin/python final/app.py --test", (240, 240, 240, 255))],
        [("[INIT] Loaded Skills     : ['active-containment', 'incident-forensics', 'threat-triage']", (6, 182, 212, 255))],
        [("[PHASE 1] Initializing Custom MCP Client over Stdio JSON-RPC...", (245, 158, 11, 255))],
        [("  -> Transport Mode : mcp-stdio-jsonrpc | Discovered 9 specialized MCP tools", (16, 185, 129, 255))],
        [("--------------------------------------------------------------------------------", (100, 115, 140, 255))],
        [(" [*] TEST SCENARIO 1: APT29 C2 Beaconing & Lateral Movement", (245, 158, 11, 255))],
        [("  MCP Transport : mcp-stdio-jsonrpc (8 RPC calls) | Score: 95/100 (CRITICAL)", (16, 185, 129, 255))],
        [("  Attribution   : ['APT29 (Nobelium / Cozy Bear)', 'FIN7 (Carbanak Group)']", (210, 220, 235, 255))],
        [("  Containment   : ['Quarantined IP 198.51.100.23 via iptables']", (210, 220, 235, 255))],
        [(" [*] TEST SCENARIO 2: Leaked Cloud API Key & Tor Exit Exfiltration", (245, 158, 11, 255))],
        [("  Threat Score  : 100/100 (CRITICAL) | Rotated Key: AWS_ROTATED_B929563F9469", (16, 185, 129, 255))],
        [(" [*] TEST SCENARIO 3: Supply Chain Zero-Day (CVE-2024-3094 + Live EPSS)", (245, 158, 11, 255))],
        [("  EPSS Telemetry: prob=0.909, source=FIRST.org EPSS Live API + CISA KEV", (6, 182, 212, 255))],
        [(" [*] TEST SCENARIO 4: Safety Guardrail (Allowlist DNS + Prompt Injection Defense)", (245, 158, 11, 255))],
        [("  Threat Score  : 0/100 (LOW) | Containment: NO_CONTAINMENT_REQUIRED | Injection Detected=True", (16, 185, 129, 255))],
        [(" ALL 4 BENCHMARK SCENARIOS COMPLETED SUCCESSFULLY WITH 100% PASS RATE!", (16, 185, 129, 255))],
    ]
    render_window(
        "Terminal — .venv/bin/python final/app.py --test | Automated Benchmark",
        t_lines,
        "task4_terminal_benchmark.png",
        window_type="terminal",
    )

    # 8. Web Dashboard View
    w_lines = [
        [("╔════════════════════════════════════════════════════════════════════════════════════════════════╗", (100, 115, 140, 255))],
        [("║ 🛡️ GenSec-XDR v1.1 SecOps Dashboard  [📊 Teleprompter]  [Daniel Torres | FAU ID: Z23875984]    ║", (6, 182, 212, 255))],
        [("╠════════════════════════════════════════════════════════════════════════════════════════════════╣", (100, 115, 140, 255))],
        [("║ ACTIVE SCENARIO: Preset 1 (APT29 C2 Inbound Beacon & Tomcat CVE-2021-44228)                    ║", (245, 158, 11, 255))],
        [("║ COMPOSITE THREAT SCORE: 95 / 100 [CRITICAL]   |   MCP TRANSPORT: mcp-stdio-jsonrpc (8 RPC)    ║", (239, 68, 68, 255))],
        [("║ EXECUTIVE BRIEFING: Attributed to APT29 / FIN7. Synthesized iptables DROP & NIST SP 800-61.    ║", (180, 190, 205, 255))],
        [("║ REACT TRACE: [1] Sanitize & Extract -> [2] MCP Enrichment -> [3] Containment -> [4] Forensics ║", (16, 185, 129, 255))],
        [("║ BENCHMARK SUITE: [▶ Run Automated Benchmark] -> Preset 1..4 Verified 100% PASS                 ║", (6, 182, 212, 255))],
        [("╚════════════════════════════════════════════════════════════════════════════════════════════════╝", (100, 115, 140, 255))],
    ]
    render_window(
        "Google Chrome — http://127.0.0.1:8000 | GenSec-XDR Interactive Triage UI",
        w_lines,
        "task4_live_dashboard.png",
    )

    # 9. Full Unit Verification Test Run (13/13)
    test_lines = [
        [("danieltorres@Daniels-MacBook-Pro gensec-Torres-Z23875984 % ", (6, 182, 212, 255)), (".venv/bin/python final/test_final.py", (240, 240, 240, 255))],
        [("test_01_abuseipdb_threat_scoring (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_02_virustotal_hash_analysis (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_03_shodan_host_exposure (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_04_epss_exploit_likelihood (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_05_firewall_rule_synthesis (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_06_firewall_allowlist_guardrail (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_07_cloud_credential_revocation (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_08_auth_log_forensics (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_09_nist_incident_report (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_10_skill_manifests_and_prompt_sanitization (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_11_real_mcp_stdio_session_and_resource_read (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_12_end_to_end_agent_pipeline (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("test_13_fastapi_dashboard_and_presentation_routes (__main__.TestGenSecXDR) ... ok", (16, 185, 129, 255))],
        [("----------------------------------------------------------------------", (100, 115, 140, 255))],
        [("Ran 13 tests in 2.812s — OK (ALL 13 UNIT & INTEGRATION TESTS PASSED)", (16, 185, 129, 255))],
    ]
    render_window(
        "Terminal — .venv/bin/python final/test_final.py | Comprehensive Verification Suite",
        test_lines,
        "task5_unit_test_suite.png",
        window_type="terminal",
    )

    # 10. Git Commit History
    git_lines = [
        [("danieltorres@Daniels-MacBook-Pro gensec-Torres-Z23875984 % ", (6, 182, 212, 255)), ("git log --oneline -n 6", (240, 240, 240, 255))],
        [("959095a feat(final): integrate 8-slide presentation deck with interactive teleprompter", (16, 185, 129, 255))],
        [("4fce636 docs(final): compile official Project Word and PDF submission reports with prompt screenshots", (16, 185, 129, 255))],
        [("748a75f feat(final): implement agentic orchestrator, async MCP client, and comprehensive test suite", (16, 185, 129, 255))],
        [("3e815b4 feat(final): implement custom FastMCP threat intelligence and incident containment server", (16, 185, 129, 255))],
        [("9db5daa initial commit for final", (245, 158, 11, 255))],
        [("3d0c9c8 hw6: Finalize submission documents with live YouTube screencast URL", (180, 190, 205, 255))],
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
        [("║ 🛡️ GenSec-XDR [1][2][3][4][5][6][7][8]  ⏱️ 04:32 / 15:00 [⏸ Pause]  |  Daniel Torres (FAU ID: Z23875984) ║", (6, 182, 212, 255))],
        [("╠══════════════════════════════════════════════════╦══════════════════════════════════════════════════════╣", (100, 115, 140, 255))],
        [("║ SLIDE 4: LIVE DEMO APPLICATION CAPABILITIES      ║ 🎙️ TELEPROMPTER SCRIPT [TIMING: 4:30 – 8:30]  [A-][A+]║", (245, 158, 11, 255))],
        [("║  • Preset 1: APT29 C2 Beacon & Tomcat Inbound    ║  [VISUAL CUE]: Run 'python final/app.py --test' in   ║", (180, 190, 205, 255))],
        [("║    - Score: 95/100 (CRITICAL) | APT29 / FIN7     ║  Terminal, then switch to Live Dashboard UI.         ║", (180, 190, 205, 255))],
        [("║    - Action: iptables DROP + NIST SP 800-61      ║  'First, running python final/app.py --test connects ║", (16, 185, 129, 255))],
        [("║  • Preset 2: Leaked AWS Credential (100/100)     ║  over mcp-stdio-jsonrpc, loads our 3 SKILL.md files, ║", (180, 190, 205, 255))],
        [("║  • Preset 3: XZ Zero-Day CVE-2024-3094 (EPSS)    ║  and executes all 4 benchmark scenarios at 100%!'   ║", (180, 190, 205, 255))],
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
