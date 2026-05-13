"""Controlled defensive Nmap runner and Markdown report CLI."""

from __future__ import annotations

import argparse
import shutil
# Bandit exception: subprocess is required to run Nmap with a fixed argv list.
import subprocess  # nosec B404
from pathlib import Path

from scanner.parser import parse_nmap_xml
from scanner.report import write_markdown_report


PROFILES = {
    "safe": ["-sV", "--version-light", "-T2"],
    "default": ["-sV", "-sC", "-T3"],
    "vuln": ["-sV", "--script", "vuln", "-T2"],
}

NMAP_TIMEOUT_SECONDS = 900


def build_nmap_command(target: str, profile: str, xml_output: Path) -> list[str]:
    """Build a controlled Nmap argv list without shell execution."""
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    validated_target = validate_target(target)
    return ["nmap", *PROFILES[profile], "-oX", str(xml_output), "--", validated_target]


def validate_target(target: str) -> str:
    """Validate that the target is explicit and cannot be parsed as an option."""
    normalized_target = target.strip()
    if not normalized_target:
        raise ValueError("A non-empty authorized target is required.")
    if normalized_target.startswith("-"):
        raise ValueError("The target must be a host, IP address, or CIDR range, not an option.")
    return normalized_target


def run_nmap(target: str, profile: str, xml_output: str | Path) -> None:
    """Run Nmap for an explicitly provided authorized target."""
    if shutil.which("nmap") is None:
        raise RuntimeError("nmap is not installed or not available in PATH.")

    xml_path = Path(xml_output)
    xml_path.parent.mkdir(parents=True, exist_ok=True)
    command = build_nmap_command(target, profile, xml_path)
    # The command is a fixed argv list and never uses shell=True.
    # Bandit exception: fixed argv, no shell, explicit target separator.
    subprocess.run(command, check=True, timeout=NMAP_TIMEOUT_SECONDS)  # nosec B603


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments for the defensive audit command."""
    parser = argparse.ArgumentParser(
        description="Run an authorized defensive Nmap audit and generate a Markdown report."
    )
    parser.add_argument("--target", required=True, help="Authorized host or CIDR range to scan.")
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default="safe",
        help="Scan profile. The default safe profile avoids aggressive options.",
    )
    parser.add_argument("--xml-output", default="reports/audit.xml", help="Nmap XML output path.")
    parser.add_argument("--md-output", default="reports/audit.md", help="Markdown report output path.")
    return parser.parse_args()


def main() -> int:
    """Run the audit CLI and generate the Markdown report."""
    args = parse_args()
    run_nmap(args.target, args.profile, args.xml_output)
    parsed = parse_nmap_xml(args.xml_output)
    write_markdown_report(parsed, args.md_output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
