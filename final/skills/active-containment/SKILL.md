---
name: active-containment
description: Policy-driven host firewall quarantine synthesis and zero-downtime cloud credential revocation with strict allowlist safety guardrails.
---

# Active Containment & Credential Rotation Skill

## Purpose
Contain confirmed high-risk adversary infrastructure and leaked cloud secrets while preventing self-denial-of-service against critical network infrastructure.

## Protocol
1. **Threshold Gate**: Only quarantine IP addresses whose AbuseIPDB confidence score meets or exceeds 50, or whose composite risk is `HIGH`/`CRITICAL`.
2. **Allowlist Guardrail Verification**: Never block loopback (`127.0.0.1`, `::1`), RFC 1918 private gateways unless explicitly authorized, or critical DNS resolvers (`8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`).
3. **Platform-Native Firewall Synthesis**: Dispatch `synthesize_host_firewall_rule` over MCP for `iptables`, `pfctl`, `ufw`, or `windows`.
4. **Cloud Credential Rotation**: For every leaked token (`AWS`, `GitHub`, `GCP`), dispatch `revoke_and_rotate_cloud_credentials` to terminate active sessions and issue a cryptographically rotated replacement identifier with SHA-256 audit proof.
