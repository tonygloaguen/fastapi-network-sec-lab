from fastapi.testclient import TestClient

from app.main import app
from app.services.audit_service import ScanResult


client = TestClient(app)


def test_healthcheck() -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "network-sec-lab"}


def test_dashboard_and_new_scan_pages_render() -> None:
    dashboard = client.get("/")
    form = client.get("/scans/new")

    assert dashboard.status_code == 200
    assert "Dashboard" in dashboard.text
    assert form.status_code == 200
    assert "Nouveau scan" in form.text


def test_create_scan_redirects_to_result(monkeypatch) -> None:
    submitted = []

    def fake_create_scan_job(target: str, profile: str = "safe") -> ScanResult:
        assert target == "127.0.0.1"
        assert profile == "safe"
        return ScanResult(
            scan_id="scan_20260513_120000",
            target=target,
            profile=profile,
            status="queued",
            logs=["[INFO] Job créé"],
            xml_report="reports/scan_20260513_120000.xml",
            markdown_report="reports/scan_20260513_120000.md",
            json_report="reports/scan_20260513_120000.json",
            findings=[],
            progress=0,
        )

    def fake_submit_scan_job(scan_id: str) -> None:
        submitted.append(scan_id)

    monkeypatch.setattr("app.routes.scans.create_scan_job", fake_create_scan_job)
    monkeypatch.setattr("app.routes.scans.submit_scan_job", fake_submit_scan_job)

    response = client.post(
        "/scans",
        data={"target": "127.0.0.1", "profile": "safe"},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/scans/scan_20260513_120000"
    assert submitted == ["scan_20260513_120000"]


def test_scan_status_endpoint_returns_json(monkeypatch) -> None:
    status = {
        "scan_id": "scan_20260513_120000",
        "target": "127.0.0.1",
        "profile": "safe",
        "status": "running",
        "progress": 25,
        "logs": ["[INFO] Job créé", "[INFO] Lancement du scan Nmap..."],
        "findings": [],
        "xml_report": "reports/scan_20260513_120000.xml",
        "markdown_report": "reports/scan_20260513_120000.md",
        "json_report": "reports/scan_20260513_120000.json",
        "error": "",
    }
    monkeypatch.setattr("app.routes.scans.load_scan_status", lambda scan_id: status)

    response = client.get("/api/scans/scan_20260513_120000/status")

    assert response.status_code == 200
    assert response.json()["progress"] == 25
    assert response.json()["logs"][0] == "[INFO] Job créé"


def test_scan_result_terminal_is_log_display_not_command_field(monkeypatch) -> None:
    status = {
        "scan_id": "scan_20260513_120000",
        "target": "127.0.0.1",
        "profile": "safe",
        "status": "running",
        "progress": 25,
        "logs": ["[INFO] Job créé", "[INFO] Lancement du scan Nmap..."],
        "findings": [],
        "xml_report": "reports/scan_20260513_120000.xml",
        "markdown_report": "reports/scan_20260513_120000.md",
        "json_report": "reports/scan_20260513_120000.json",
        "error": "",
    }
    monkeypatch.setattr("app.routes.scans.load_scan_status", lambda scan_id: status)

    response = client.get("/scans/scan_20260513_120000")

    assert response.status_code == 200
    assert 'id="scan-terminal"' in response.text
    assert "[INFO] Job créé" in response.text
    assert 'name="command"' not in response.text
    assert "<textarea" not in response.text


def test_reports_page_and_sample_report_render() -> None:
    reports = client.get("/reports")
    sample = client.get("/reports/sample.md")
    download = client.get("/download/sample.md")

    assert reports.status_code == 200
    assert "Rapports" in reports.text
    assert sample.status_code == 200
    assert "Network Security Audit Report" in sample.text
    assert download.status_code == 200
    assert "Network Security Audit Report" in download.text
