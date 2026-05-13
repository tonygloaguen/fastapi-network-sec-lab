"""Nmap XML parser using defusedxml."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from defusedxml import ElementTree


def parse_nmap_xml(xml_path: str | Path) -> dict[str, Any]:
    """Parse Nmap XML safely and return hosts with open ports only."""
    tree = ElementTree.parse(str(xml_path))
    root = tree.getroot()

    return {
        "scanner": root.attrib.get("scanner", "nmap"),
        "args": root.attrib.get("args", ""),
        "start": root.attrib.get("startstr", ""),
        "hosts": [_parse_host(host) for host in root.findall("host") if _is_up(host)],
    }


def _is_up(host: ElementTree.Element) -> bool:
    """Return whether an Nmap host element should be included."""
    status = host.find("status")
    return status is None or status.attrib.get("state") == "up"


def _parse_host(host: ElementTree.Element) -> dict[str, Any]:
    """Extract host address, hostnames, and open ports."""
    address = host.find("address")
    hostnames = [
        hostname.attrib.get("name", "")
        for hostname in host.findall("./hostnames/hostname")
        if hostname.attrib.get("name")
    ]
    ip = address.attrib.get("addr", "unknown") if address is not None else "unknown"

    ports = []
    for port in host.findall("./ports/port"):
        state = port.find("state")
        if state is not None and state.attrib.get("state") != "open":
            continue
        ports.append(_parse_port(port, ip))

    return {
        "address": ip,
        "hostnames": hostnames,
        "ports": ports,
    }


def _parse_port(port: ElementTree.Element, host_address: str) -> dict[str, Any]:
    """Extract normalized open port details from an Nmap port element."""
    service = port.find("service")
    return {
        "host": host_address,
        "port": int(port.attrib["portid"]),
        "protocol": port.attrib.get("protocol", "tcp"),
        "service": _service_attr(service, "name", "unknown"),
        "product": _service_attr(service, "product", ""),
        "version": _service_attr(service, "version", ""),
        "extrainfo": _service_attr(service, "extrainfo", ""),
        "scripts": [
            {
                "id": script.attrib.get("id", ""),
                "output": script.attrib.get("output", ""),
            }
            for script in port.findall("script")
        ],
    }


def _service_attr(service: ElementTree.Element | None, name: str, default: str) -> str:
    """Read a service attribute with a fallback value."""
    if service is None:
        return default
    return service.attrib.get(name, default)
