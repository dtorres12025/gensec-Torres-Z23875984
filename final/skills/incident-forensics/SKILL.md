---
name: incident-forensics
description: Multi-line authentication log forensics and automated NIST SP 800-61 Rev. 2 incident handling report synthesis.
---

# Log Forensics & NIST SP 800-61 Reporting Skill

## Purpose
Correlate host authentication/web access logs with threat intelligence findings and synthesize audit-ready incident documentation.

## Protocol
1. **Forensic Log Inspection**: When host telemetry logs are available, invoke `analyze_auth_log_forensics` via MCP to identify SSH brute-force bursts (>=3 failures per source IP), anomalous `sudo` privilege escalations, and path traversal/shell injection payloads.
2. **Evidence Consolidation**: Combine enriched IOCs, active firewall rule IDs, and credential rotation audit IDs.
3. **NIST SP 800-61 Rev. 2 Synthesis**: Invoke `generate_nist_incident_report` via MCP to document Preparation & Detection, Containment & Eradication, Post-Incident Lessons Learned, and NIST SP 800-53 control mappings.
