from pathlib import Path

from app.services import audit_service


def test_run_controlled_audit_generates_reports_from_existing_engine(monkeypatch, tmp_path: Path) -> None:
    sample_xml = Path("reports/sample.xml").read_text(encoding="utf-8")
    monkeypatch.setattr(audit_service, "REPORTS_DIR", tmp_path)

    def fake_run_nmap(target: str, profile: str, xml_output: str | Path) -> None:
        assert target == "127.0.0.1"
        assert profile == "safe"
        Path(xml_output).write_text(sample_xml, encoding="utf-8")

    monkeypatch.setattr(audit_service, "run_nmap", fake_run_nmap)

    result = audit_service.run_controlled_audit("127.0.0.1")

    assert result.status == "completed"
    assert Path(result.xml_report).exists()
    assert Path(result.markdown_report).exists()
    assert Path(result.json_report).exists()
    assert "[INFO] Validation de la cible..." in result.logs
    assert any("Rapport généré" in line for line in result.logs)


def test_run_controlled_audit_reports_missing_nmap_cleanly(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(audit_service, "REPORTS_DIR", tmp_path)

    def fake_run_nmap(target: str, profile: str, xml_output: str | Path) -> None:
        raise RuntimeError("nmap is not installed or not available in PATH.")

    monkeypatch.setattr(audit_service, "run_nmap", fake_run_nmap)

    result = audit_service.run_controlled_audit("127.0.0.1")

    assert result.status == "failed"
    assert "nmap is not installed" in result.error
    assert Path(result.json_report).exists()
    assert not Path(result.markdown_report).exists()

