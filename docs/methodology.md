# Methodology

## 1. Scope confirmation

Before running the tool, confirm that the target belongs to an authorized scope:

- personal lab network;
- local virtual machines;
- training environment;
- professional asset with explicit written approval.

The target is provided manually through `--target`. The project does not include target discovery outside the provided scope.

## 2. Controlled collection

The CLI launches Nmap through fixed profiles:

| Profile | Purpose | Risk posture |
| --- | --- | --- |
| `safe` | Light service/version inventory | Default and conservative |
| `default` | Standard service/version inventory | Still non-aggressive |
| `vuln` | Defensive NSE vulnerability checks | Requires stronger authorization |

The XML output is the evidence source. It can be archived and re-parsed without scanning again.

## 3. Secure parsing

`scanner/parser.py` uses `defusedxml.ElementTree` instead of the standard XML parser. The parser extracts:

- host addresses and hostnames;
- open ports only;
- protocol, service, product and version;
- NSE script identifiers and outputs.

Closed ports are ignored in the findings to keep the report focused.

## 4. Severity model

The project uses transparent rules rather than opaque scoring:

- `Critical`: NSE output contains vulnerability-oriented terms such as CVE or exploit.
- `High`: clear-text administration or remote administration exposure, such as Telnet, RDP or VNC.
- `Medium`: sensitive services that often require restriction, such as FTP or SMB.
- `Low`: clear-text web or review-needed services such as HTTP or SMTP.
- `Info`: open service inventory with no stronger rule matched.

These rules are intentionally simple. They support discussion and can be replaced later by CVSS, asset criticality or CMDB context.

## 5. Reporting

The Markdown report contains:

- an executive summary;
- a severity overview table;
- detailed findings;
- practical recommendations;
- a scope and ethics notice.

Recommendations are inspired by common ANSSI hygiene principles and CIS hardening themes: least exposure, patching, segmentation, secure administration, monitoring and inventory.

## 6. Validation applicative

The repository includes unit tests for parsing and report generation. CI runs the Makefile targets `make lint`, `make security` and `make test`; it does not launch Nmap and therefore does not scan external targets.

## 7. DevSecOps pipeline

Phase 3 adds a small DevSecOps chain focused on demonstrable controls:

- Ruff for Python code quality;
- Pytest for parser, report, severity and FastAPI tests;
- Bandit for Python static security analysis;
- Gitleaks for secret detection;
- Trivy for filesystem vulnerability scanning with `CRITICAL,HIGH` blocking;
- Syft for SBOM generation.

The GitHub Actions workflows run on `ubuntu-24.04` with Python 3.12 where Python execution is required. They do not install or run Nmap, do not scan network targets and do not require custom GitHub secrets.
