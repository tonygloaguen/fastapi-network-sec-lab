from pathlib import Path

from scanner.parser import parse_nmap_xml


def test_parse_nmap_xml_extracts_open_ports_and_scripts() -> None:
    result = parse_nmap_xml(Path("reports/sample.xml"))

    assert result["scanner"] == "nmap"
    assert len(result["hosts"]) == 2

    first_host = result["hosts"][0]
    assert first_host["address"] == "192.0.2.10"
    assert first_host["hostnames"] == ["lab-web.local"]
    assert len(first_host["ports"]) == 2

    ssh = first_host["ports"][0]
    assert ssh["port"] == 22
    assert ssh["protocol"] == "tcp"
    assert ssh["service"] == "ssh"
    assert ssh["product"] == "OpenSSH"

    http = first_host["ports"][1]
    assert http["scripts"] == [
        {
            "id": "http-title",
            "output": "Internal training portal",
        }
    ]


def test_parse_nmap_xml_ignores_closed_ports() -> None:
    result = parse_nmap_xml(Path("reports/sample.xml"))
    ports = [port["port"] for host in result["hosts"] for port in host["ports"]]

    assert 25 not in ports
