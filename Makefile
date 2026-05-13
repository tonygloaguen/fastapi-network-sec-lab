.PHONY: install lint security test ci run dev scan-local gitleaks trivy sbom devsecops sample-report

PYTHON ?= python3

install:
	$(PYTHON) -m pip install -r requirements.txt

lint:
	$(PYTHON) -m ruff check .

security:
	$(PYTHON) -m bandit -r scanner app

test:
	$(PYTHON) -m pytest -v

ci: lint security test

run:
	$(PYTHON) -m uvicorn app.main:app --host 127.0.0.1 --port 8000

dev:
	$(PYTHON) -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

scan-local:
	$(PYTHON) -m scanner.audit --target 127.0.0.1 --profile safe --xml-output reports/local.xml --md-output reports/local.md

gitleaks:
	@if command -v gitleaks >/dev/null 2>&1; then \
		gitleaks dir . --config .gitleaks.toml --redact --verbose; \
	else \
		echo "ERROR: gitleaks is not installed. Install it before running this target."; \
		exit 127; \
	fi

trivy:
	@if command -v trivy >/dev/null 2>&1; then \
		trivy fs --scanners vuln --severity CRITICAL,HIGH --exit-code 1 --ignore-unfixed .; \
	else \
		echo "ERROR: trivy is not installed. Install it before running this target."; \
		exit 127; \
	fi

sbom:
	@if command -v syft >/dev/null 2>&1; then \
		syft . -o spdx-json=sbom.spdx.json; \
	else \
		echo "ERROR: syft is not installed. Install it before running this target."; \
		exit 127; \
	fi

devsecops: ci gitleaks trivy sbom

sample-report:
	$(PYTHON) -c "from scanner.parser import parse_nmap_xml; from scanner.report import write_markdown_report; write_markdown_report(parse_nmap_xml('reports/sample.xml'), 'reports/sample.md')"
