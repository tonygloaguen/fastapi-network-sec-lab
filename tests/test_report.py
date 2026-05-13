from scanner.parser import parse_nmap_xml
from scanner.report import build_findings, generate_markdown


def test_build_findings_classifies_insecure_services() -> None:
    parsed = parse_nmap_xml("reports/sample.xml")
    findings = build_findings(parsed)

    severities = {finding.port: finding.severity for finding in findings}
    assert severities[23] == "High"
    assert severities[80] == "Low"
    assert severities[22] == "Info"


def test_generate_markdown_contains_summary_and_recommendations() -> None:
    parsed = parse_nmap_xml("reports/sample.xml")
    markdown = generate_markdown(parsed)

    assert "# Network Security Audit Report" in markdown
    assert "| High | 1 |" in markdown
    assert "Telnet" in markdown
    assert "ANSSI" in markdown
    assert "CIS benchmarks" in markdown
