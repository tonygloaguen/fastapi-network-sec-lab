"""Recommendation helpers for defensive network audit findings."""

from __future__ import annotations


SERVICE_RECOMMENDATIONS = {
    "ssh": "Keep SSH patched, disable password login where possible, use MFA or strong keys, and restrict administration sources.",
    "http": "Prefer HTTPS, redirect clear-text traffic, and apply current web hardening guidance.",
    "https": "Keep TLS certificates valid, disable obsolete protocols, and review exposed web application paths.",
    "ssl/http": "Keep TLS certificates valid, disable obsolete protocols, and review exposed web application paths.",
    "smb": "Restrict SMB to trusted internal networks, disable legacy SMB versions, and monitor file share access.",
    "microsoft-ds": "Restrict SMB to trusted internal networks, disable legacy SMB versions, and monitor file share access.",
    "rdp": "Restrict RDP through VPN, MFA, allow lists, and monitoring. Avoid direct Internet exposure.",
    "ms-wbt-server": "Restrict RDP through VPN, MFA, allow lists, and monitoring. Avoid direct Internet exposure.",
    "ftp": "Replace FTP with SFTP or FTPS, or restrict it to trusted networks with logging enabled.",
    "telnet": "Disable Telnet and use SSH with strong authentication and restricted administration sources.",
}

PORT_RECOMMENDATIONS = {
    21: SERVICE_RECOMMENDATIONS["ftp"],
    22: SERVICE_RECOMMENDATIONS["ssh"],
    23: SERVICE_RECOMMENDATIONS["telnet"],
    80: SERVICE_RECOMMENDATIONS["http"],
    443: SERVICE_RECOMMENDATIONS["https"],
    445: SERVICE_RECOMMENDATIONS["smb"],
    3389: SERVICE_RECOMMENDATIONS["rdp"],
}

GENERAL_RECOMMENDATIONS = [
    "Maintain an explicit asset inventory and scan authorization record.",
    "Expose only services with a validated business need.",
    "Apply vendor security updates and remove unsupported software.",
    "Restrict administration services with segmentation, VPN, MFA, and allow lists.",
    "Use firewall rules to limit inbound access to required sources and ports.",
    "Segment user, server, and administration networks to reduce lateral movement risk.",
    "Centralize logs and review unusual access attempts.",
    "Align hardening work with ANSSI hygiene guidance and CIS benchmarks where applicable.",
]


def recommendation_for(service: str, port: int, severity: str) -> str:
    """Return a practical hardening recommendation for a finding."""
    service_key = service.lower()
    if severity == "Critical":
        return "Validate the NSE result, patch the affected component, and reduce exposure immediately."
    if service_key in SERVICE_RECOMMENDATIONS:
        return SERVICE_RECOMMENDATIONS[service_key]
    if port in PORT_RECOMMENDATIONS:
        return PORT_RECOMMENDATIONS[port]
    return "Confirm business need, restrict exposure with firewall rules, patch regularly, and monitor access."
