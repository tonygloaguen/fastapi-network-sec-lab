"""Simple, explainable severity rules for defensive network audits."""

from __future__ import annotations

from dataclasses import dataclass

from scanner.recommendations import recommendation_for


SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")


@dataclass(frozen=True)
class Finding:
    host: str
    port: int
    protocol: str
    service: str
    severity: str
    title: str
    description: str
    recommendation: str


INSECURE_SERVICES = {
    "telnet": ("High", "Telnet exposes credentials and sessions in clear text."),
    "ftp": ("Medium", "FTP usually exposes credentials and data in clear text."),
    "http": ("Low", "HTTP does not protect confidentiality or integrity in transit."),
    "smtp": ("Low", "SMTP should be reviewed for relay and transport security."),
}

SENSITIVE_PORTS = {
    21: ("Medium", "FTP service exposed."),
    23: ("High", "Telnet service exposed."),
    445: ("Medium", "SMB service exposed."),
    3389: ("High", "Remote Desktop service exposed."),
    5900: ("High", "VNC remote administration service exposed."),
}

VULN_KEYWORDS = ("vuln", "cve", "exploit", "backdoor")


def classify_port(port: dict) -> Finding:
    """Return one finding for an open port using transparent defensive rules."""
    service = (port.get("service") or "unknown").lower()
    port_id = int(port["port"])
    script_text = " ".join(
        f"{script.get('id', '')} {script.get('output', '')}"
        for script in port.get("scripts", [])
    ).lower()

    severity = "Info"
    reason = "Open service discovered during authorized inventory."

    if any(keyword in script_text for keyword in VULN_KEYWORDS):
        severity = "Critical"
        reason = "Nmap NSE output contains vulnerability-oriented indicators."
    elif service in INSECURE_SERVICES:
        severity, reason = INSECURE_SERVICES[service]
    elif port_id in SENSITIVE_PORTS:
        severity, reason = SENSITIVE_PORTS[port_id]

    return Finding(
        host=str(port.get("host", "unknown")),
        port=port_id,
        protocol=str(port.get("protocol", "tcp")),
        service=service,
        severity=severity,
        title=f"{service.upper()} open on {port_id}/{port.get('protocol', 'tcp')}",
        description=reason,
        recommendation=recommendation_for(service, port_id, severity),
    )


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    """Count findings by severity level."""
    return {
        severity: sum(1 for finding in findings if finding.severity == severity)
        for severity in SEVERITY_ORDER
    }
