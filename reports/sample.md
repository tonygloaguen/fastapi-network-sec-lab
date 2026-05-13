# Network Security Audit Report

## Executive Summary

- Authorized hosts observed: **2**
- Open services reviewed: **3**
- Scan command context: `nmap -sV --version-light -T2 -oX reports/sample.xml 192.0.2.0/24`

This report supports defensive hardening. It does not prove exploitability; findings must be validated against business context and asset ownership.

## Severity Overview

| Severity | Count |
| --- | ---: |
| Critical | 0 |
| High | 1 |
| Medium | 0 |
| Low | 1 |
| Info | 1 |

## Detailed Findings

### 1. TELNET open on 23/tcp

- Host: `192.0.2.20`
- Port: `23/tcp`
- Severity: **High**
- Observation: Telnet exposes credentials and sessions in clear text.
- Recommendation: Disable Telnet and use SSH with strong authentication and restricted administration sources.

### 2. HTTP open on 80/tcp

- Host: `192.0.2.10`
- Port: `80/tcp`
- Severity: **Low**
- Observation: HTTP does not protect confidentiality or integrity in transit.
- Recommendation: Prefer HTTPS, redirect clear-text traffic, and apply current web hardening guidance.

### 3. SSH open on 22/tcp

- Host: `192.0.2.10`
- Port: `22/tcp`
- Severity: **Info**
- Observation: Open service discovered during authorized inventory.
- Recommendation: Keep SSH patched, disable password login where possible, use MFA or strong keys, and restrict administration sources.

## General Recommendations

- Maintain an explicit asset inventory and scan authorization record.
- Expose only services with a validated business need.
- Apply vendor security updates and remove unsupported software.
- Restrict administration services with segmentation, VPN, MFA, and allow lists.
- Use firewall rules to limit inbound access to required sources and ports.
- Segment user, server, and administration networks to reduce lateral movement risk.
- Centralize logs and review unusual access attempts.
- Align hardening work with ANSSI hygiene guidance and CIS benchmarks where applicable.

## Scope Notice

This audit must only be run against systems explicitly owned or authorized by the operator.
