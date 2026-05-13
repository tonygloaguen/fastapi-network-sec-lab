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
    def fake_run_controlled_audit(target: str, profile: str = "safe") -> ScanResult:
        assert target == "127.0.0.1"
        assert profile == "safe"
        return ScanResult(
            scan_id="scan_20260513_120000",
            target=target,
            profile=profile,
            status="completed",
            logs=[],
            xml_report="reports/scan_20260513_120000.xml",
            markdown_report="reports/scan_20260513_120000.md",
            json_report="reports/scan_20260513_120000.json",
            findings=[],
        )

    monkeypatch.setattr("app.routes.scans.run_controlled_audit", fake_run_controlled_audit)

    response = client.post(
        "/scans",
        data={"target": "127.0.0.1", "profile": "safe"},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/scans/scan_20260513_120000"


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
