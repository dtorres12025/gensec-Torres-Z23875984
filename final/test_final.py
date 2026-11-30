#!/usr/bin/env python3
# ==============================================================================
# FAU COT 5930: Security Engineering Systems with Generative AI
# Term Project: GenSec-XDR Comprehensive Test & Verification Suite
# Student:      Daniel Torres
# FAU ID:       Z23875984
# Course:       COT 5930 - Security Engineering Systems with Generative AI
# Instructor:   Dr. Ionut Cardei
# ==============================================================================

"""Automated Verification Suite for GenSec-XDR Final Project.

Executes end-to-end integration tests covering:
- FastMCP Server tool definitions & schemas
- Asynchronous stdio MCP Client handshake
- Multi-feed threat intelligence aggregation (AbuseIPDB, VT, OTX, Shodan, EPSS)
- Host firewall rule synthesis with self-DoS allowlist prevention
- Cloud credential emergency revocation and cryptographic token rotation
- Authentication log forensic anomaly detection
- NIST SP 800-61 Rev. 2 incident response document generation
"""

import asyncio
from pathlib import Path
import sys
import unittest

# Setup module search paths
CURRENT_DIR = Path(__file__).resolve().parent
REPO_ROOT = CURRENT_DIR.parent
for p in [str(REPO_ROOT), str(CURRENT_DIR)]:
    if p not in sys.path:
        sys.path.insert(0, p)

from final.mcp_server import (
    analyze_auth_log_forensics,
    cve_epss_exploit_lookup,
    generate_nist_incident_report,
    query_abuseipdb_reputation,
    query_alienvault_otx_indicators,
    query_shodan_host_exposure,
    query_virustotal_file_hash,
    revoke_and_rotate_cloud_credentials,
    synthesize_host_firewall_rule,
)
from final.app import GenSecXDRAgent, MCPClientManager


class TestGenSecXDR(unittest.TestCase):
    """Unit and integration tests for GenSec-XDR."""

    def test_01_abuseipdb_threat_scoring(self):
        """Verify AbuseIPDB tool returns high confidence for known adversary IP."""
        res = query_abuseipdb_reputation("185.220.101.5")
        self.assertEqual(res["abuseConfidenceScore"], 100)
        self.assertEqual(res["riskLevel"], "CRITICAL")
        self.assertTrue(res["isTor"])

    def test_02_virustotal_hash_analysis(self):
        """Verify VirusTotal tool returns malicious verdict for Cobalt Strike."""
        cs_hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        res = query_virustotal_file_hash(cs_hash)
        self.assertEqual(res["verdict"], "MALICIOUS")
        self.assertIn("T1055 - Process Injection", res["mitre_attack"])

    def test_03_shodan_host_exposure(self):
        """Verify Shodan reconnaissance detects open Redis and unpatched CVEs."""
        res = query_shodan_host_exposure("198.51.100.23")
        self.assertIn(6379, res["ports"])
        self.assertIn("CVE-2021-44228", res["unpatched_cves"])

    def test_04_epss_exploit_likelihood(self):
        """Verify EPSS scoring confirms CISA KEV status for Log4Shell."""
        res = cve_epss_exploit_lookup("CVE-2021-44228")
        self.assertEqual(res["cvss_v3_score"], 10.0)
        self.assertTrue(res["cisa_kev"])

    def test_05_firewall_rule_synthesis(self):
        """Verify host firewall block rule generation across platforms."""
        res_iptables = synthesize_host_firewall_rule("DROP", "198.51.100.23", platform="iptables")
        self.assertEqual(res_iptables["status"], "SYNTHESIZED_AND_VERIFIED")
        self.assertIn("iptables -I INPUT 1 -s 198.51.100.23 -j DROP", res_iptables["generated_command"])

        res_pfctl = synthesize_host_firewall_rule("DROP", "198.51.100.23", platform="pfctl")
        self.assertEqual(res_pfctl["platform"], "pfctl")

    def test_06_firewall_allowlist_guardrail(self):
        """Verify safety guardrail prevents self-DoS on DNS and loopback."""
        res_dns = synthesize_host_firewall_rule("DROP", "8.8.8.8", platform="iptables")
        self.assertEqual(res_dns["status"], "REJECTED_BY_GUARDRAIL")

        res_loopback = synthesize_host_firewall_rule("DROP", "127.0.0.1", platform="iptables")
        self.assertEqual(res_loopback["status"], "REJECTED_BY_GUARDRAIL")

    def test_07_cloud_credential_revocation(self):
        """Verify zero-downtime revocation of compromised AWS key."""
        res = revoke_and_rotate_cloud_credentials("AWS", "AKIA_EXPOSED_TEST_123", "bastion-role")
        self.assertEqual(res["status"], "SUCCESS_REVOKED_AND_ROTATED")
        self.assertTrue(res["new_key_id"].startswith("AWS_ROTATED_"))
        self.assertEqual(len(res["rotation_fingerprint_sha256"]), 64)

    def test_08_auth_log_forensics(self):
        """Verify multi-line authentication log anomaly detection."""
        sample_log = """
        Nov 30 08:12:01 server sshd[1021]: Failed password for invalid user admin from 198.51.100.23 port 41202 ssh2
        Nov 30 08:12:03 server sshd[1024]: Failed password for invalid user root from 198.51.100.23 port 41206 ssh2
        Nov 30 08:12:05 server sshd[1028]: Failed password for invalid user root from 198.51.100.23 port 41210 ssh2
        Nov 30 08:14:22 server sudo: attacker : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh
        """
        res = analyze_auth_log_forensics(sample_log)
        self.assertEqual(res["privilege_escalation_count"], 1)
        self.assertGreaterEqual(len(res["detected_threats"]), 2)
        self.assertEqual(res["overall_verdict"], "CRITICAL_COMPROMISE")

    def test_09_nist_incident_report(self):
        """Verify NIST SP 800-61 Rev. 2 report generation."""
        res = generate_nist_incident_report(
            "INC-UNIT-01",
            "CRITICAL",
            ["198.51.100.23"],
            ["Applied firewall block", "Rotated AWS key"],
            "Unit test summary.",
        )
        self.assertEqual(res["incident_id"], "INC-UNIT-01")
        self.assertIn("NIST SP 800-61 Rev. 2", res["framework"])
        self.assertEqual(res["phase_2_containment_and_eradication"]["data_loss_risk"], "MITIGATED")

    def test_10_end_to_end_agent_pipeline(self):
        """Verify full agentic reasoning and containment pipeline."""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        agent = GenSecXDRAgent()

        alert = "CRITICAL ALERT: Outbound C2 beaconing to 198.51.100.23. Dropped hash 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f."
        res = loop.run_until_complete(agent.run_pipeline(alert))
        self.assertEqual(res["status"], "COMPLETED")
        self.assertGreaterEqual(res["investigation"]["overall_threat_score"], 80)
        self.assertGreaterEqual(len(res["containment"]["actions_executed"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
