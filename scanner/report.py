"""Markdown report generation for authorized Nmap audits."""

from __future__ import annotations

from pathlib import Path

from scanner.recommendations import GENERAL_RECOMMENDATIONS
from scanner.severity import Finding, SEVERITY_ORDER, classify_port, summarize_findings


def build_findings(parsed_scan: dict) -> list[Finding]:
    """Build sorted findings from parsed Nmap scan data."""
    findings: list[Finding] = []
    for host in parsed_scan.get("hosts", []):
        for port in host.get("ports", []):
            findings.append(classify_port(port))
    return sorted(findings, key=lambda item: SEVERITY_ORDER.index(item.severity))


def generate_markdown(parsed_scan: dict) -> str:
    """Generate a readable Markdown report from parsed scan data."""
    findings = build_findings(parsed_scan)
    summary = summarize_findings(findings)
    host_count = len(parsed_scan.get("hosts", []))
    open_ports = len(findings)

    lines = [
        "# Network Security Audit Report",
        "",
        "## Executive Summary",
        "",
        f"- Authorized hosts observed: **{host_count}**",
        f"- Open services reviewed: **{open_ports}**",
        f"- Scan command context: `{parsed_scan.get('args', 'n/a') or 'n/a'}`",
        "",
        "This report supports defensive hardening. It does not prove exploitability; findings must be validated against business context and asset ownership.",
        "",
        "## Severity Overview",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]

    for severity in SEVERITY_ORDER:
        lines.append(f"| {severity} | {summary[severity]} |")

    lines.extend(["", "## Detailed Findings", ""])
    if not findings:
        lines.append("No open services were found in the provided Nmap XML.")
    else:
        for index, finding in enumerate(findings, start=1):
            lines.extend(
                [
                    f"### {index}. {finding.title}",
                    "",
                    f"- Host: `{finding.host}`",
                    f"- Port: `{finding.port}/{finding.protocol}`",
                    f"- Severity: **{finding.severity}**",
                    f"- Observation: {finding.description}",
                    f"- Recommendation: {finding.recommendation}",
                    "",
                ]
            )

    lines.extend(["## General Recommendations", ""])
    lines.extend(f"- {recommendation}" for recommendation in GENERAL_RECOMMENDATIONS)
    lines.extend(
        [
            "",
            "## Scope Notice",
            "",
            "This audit must only be run against systems explicitly owned or authorized by the operator.",
        ]
    )

    return "\n".join(lines) + "\n"


def write_markdown_report(parsed_scan: dict, output_path: str | Path) -> None:
    """Write a generated Markdown report to disk."""
    report_path = Path(output_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(generate_markdown(parsed_scan), encoding="utf-8")
