import json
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


def test_create_scan_job_persists_initial_status(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(audit_service, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(audit_service, "generate_scan_id", lambda now=None: "scan_20260513_120000")

    result = audit_service.create_scan_job("127.0.0.1", "vuln")
    status = audit_service.load_scan_status(result.scan_id)

    assert result.scan_id == "scan_20260513_120000"
    assert status is not None
    assert status["status"] == "queued"
    assert status["progress"] == 0
    assert status["profile"] == "vuln"
    assert status["logs"] == ["[INFO] Job créé"]
    assert Path(status["json_report"]).exists()


def test_load_and_update_scan_status_json(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(audit_service, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(audit_service, "generate_scan_id", lambda now=None: "scan_20260513_120001")
    result = audit_service.create_scan_job("127.0.0.1", "unknown")

    updated = audit_service.update_scan_status(
        result.scan_id,
        status="running",
        progress=25,
        append_logs=["[INFO] Lancement du scan Nmap..."],
    )
    loaded = audit_service.load_scan_status(result.scan_id)

    assert updated is not None
    assert loaded is not None
    assert loaded["profile"] == "safe"
    assert loaded["status"] == "running"
    assert loaded["progress"] == 25
    assert loaded["logs"][-1] == "[INFO] Lancement du scan Nmap..."


def test_run_scan_job_updates_status_without_real_nmap(monkeypatch, tmp_path: Path) -> None:
    sample_xml = Path("reports/sample.xml").read_text(encoding="utf-8")
    monkeypatch.setattr(audit_service, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(audit_service, "generate_scan_id", lambda now=None: "scan_20260513_120002")

    def fake_run_nmap(target: str, profile: str, xml_output: str | Path) -> None:
        assert target == "127.0.0.1"
        assert profile == "safe"
        Path(xml_output).write_text(sample_xml, encoding="utf-8")

    monkeypatch.setattr(audit_service, "run_nmap", fake_run_nmap)
    result = audit_service.create_scan_job("127.0.0.1", "safe")

    audit_service.run_scan_job(result.scan_id)
    status = audit_service.load_scan_status(result.scan_id)

    assert status is not None
    assert status["status"] == "completed"
    assert status["progress"] == 100
    assert status["findings"]
    assert "[OK] Scan terminé" in status["logs"]
    assert any("Rapport généré" in line for line in status["logs"])
    assert Path(status["markdown_report"]).exists()


def test_run_scan_job_failure_keeps_readable_progress(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(audit_service, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(audit_service, "generate_scan_id", lambda now=None: "scan_20260513_120003")
    result = audit_service.create_scan_job("8.8.8.8", "safe")

    audit_service.run_scan_job(result.scan_id)
    status = audit_service.load_scan_status(result.scan_id)

    assert status is not None
    assert status["status"] == "failed"
    assert status["progress"] >= 10
    assert "IPv4 publique refusée" in status["error"]
    assert any(line.startswith("[ERROR]") for line in status["logs"])


def test_recover_interrupted_scans_marks_only_active_jobs(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(audit_service, "REPORTS_DIR", tmp_path)
    expected_error = "Le serveur a été arrêté avant la fin du scan."
    expected_log = "[WARN] Scan marqué interrupted au redémarrage de l’application."

    def write_status(scan_id: str, status: str) -> tuple[dict[str, object], Path]:
        data: dict[str, object] = {
            "scan_id": scan_id,
            "target": "127.0.0.1",
            "profile": "safe",
            "status": status,
            "progress": 25,
            "logs": [f"[INFO] état initial {status}"],
            "xml_report": (tmp_path / f"{scan_id}.xml").as_posix(),
            "markdown_report": (tmp_path / f"{scan_id}.md").as_posix(),
            "json_report": (tmp_path / f"{scan_id}.json").as_posix(),
            "error": "",
            "findings": [],
        }
        path = tmp_path / f"{scan_id}.json"
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return data, path

    running, running_path = write_status("scan_20260513_120010", "running")
    pending, pending_path = write_status("scan_20260513_120011", "pending")
    queued, queued_path = write_status("scan_20260513_120012", "queued")
    completed, completed_path = write_status("scan_20260513_120013", "completed")
    failed, failed_path = write_status("scan_20260513_120014", "failed")
    xml_path = tmp_path / "scan_20260513_120010.xml"
    md_path = tmp_path / "scan_20260513_120010.md"
    xml_path.write_text("<nmaprun />", encoding="utf-8")
    md_path.write_text("# Rapport existant", encoding="utf-8")

    recovered = audit_service.recover_interrupted_scans()

    assert recovered == 3
    for original, path in (
        (running, running_path),
        (pending, pending_path),
        (queued, queued_path),
    ):
        loaded = json.loads(path.read_text(encoding="utf-8"))
        assert loaded["status"] == "interrupted"
        assert loaded["error"] == expected_error
        assert loaded["logs"][:-1] == original["logs"]
        assert loaded["logs"][-1] == expected_log
        assert loaded["xml_report"] == original["xml_report"]
        assert loaded["markdown_report"] == original["markdown_report"]
        assert loaded["json_report"] == original["json_report"]

    assert json.loads(completed_path.read_text(encoding="utf-8")) == completed
    assert json.loads(failed_path.read_text(encoding="utf-8")) == failed
    assert xml_path.exists()
    assert md_path.exists()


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
