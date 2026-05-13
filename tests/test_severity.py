from scanner.severity import classify_port, summarize_findings


def test_classify_port_detects_critical_nse_vulnerability_output() -> None:
    finding = classify_port(
        {
            "host": "192.0.2.10",
            "port": 443,
            "protocol": "tcp",
            "service": "https",
            "scripts": [{"id": "vulners", "output": "CVE reference found"}],
        }
    )

    assert finding.severity == "Critical"
    assert "patch" in finding.recommendation.lower()


def test_classify_port_covers_common_defensive_recommendations() -> None:
    services = [
        ("ssh", 22, "Info", "SSH"),
        ("http", 80, "Low", "HTTPS"),
        ("https", 443, "Info", "TLS"),
        ("microsoft-ds", 445, "Medium", "SMB"),
        ("ms-wbt-server", 3389, "High", "RDP"),
        ("ftp", 21, "Medium", "FTP"),
        ("telnet", 23, "High", "Telnet"),
    ]

    for service, port, severity, recommendation_keyword in services:
        finding = classify_port(
            {
                "host": "192.0.2.10",
                "port": port,
                "protocol": "tcp",
                "service": service,
                "scripts": [],
            }
        )

        assert finding.severity == severity
        assert recommendation_keyword.lower() in finding.recommendation.lower()


def test_summarize_findings_returns_all_expected_levels() -> None:
    findings = [
        classify_port({"host": "192.0.2.10", "port": 23, "protocol": "tcp", "service": "telnet"}),
        classify_port({"host": "192.0.2.10", "port": 80, "protocol": "tcp", "service": "http"}),
    ]

    assert summarize_findings(findings) == {
        "Critical": 0,
        "High": 1,
        "Medium": 0,
        "Low": 1,
        "Info": 0,
    }
