"""Controlled audit orchestration for the FastAPI interface."""

from __future__ import annotations

import json
import re
# Bandit exception: subprocess exceptions are caught from the existing scanner engine.
import subprocess  # nosec B404
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from scanner.audit import PROFILES, run_nmap
from scanner.parser import parse_nmap_xml
from scanner.report import build_findings, write_markdown_report

from app.services.validation_service import validate_scan_target


REPORTS_DIR = Path("reports")
_STATUS_LOCK = threading.Lock()
_EXECUTOR = ThreadPoolExecutor(max_workers=2)
_RECOVERABLE_STATUSES = {"pending", "queued", "running"}
_INTERRUPTED_LOG = "[WARN] Scan marqué interrupted au redémarrage de l’application."
_INTERRUPTED_ERROR = "Le serveur a été arrêté avant la fin du scan."


@dataclass(frozen=True)
class ScanResult:
    """Result metadata for one web-triggered scan."""

    scan_id: str
    target: str
    profile: str
    status: str
    logs: list[str]
    xml_report: str
    markdown_report: str
    json_report: str
    error: str = ""
    findings: list[dict[str, Any]] | None = None
    progress: int = 100


def generate_scan_id(now: datetime | None = None) -> str:
    """Generate a simple timestamp-based scan identifier."""
    current = now or datetime.now()
    return f"scan_{current:%Y%m%d_%H%M%S}"


def create_scan_job(target: str, profile: str = "safe") -> ScanResult:
    """Create a persisted scan job and return immediately with its identifier."""
    scan_id = _next_scan_id()
    xml_path = REPORTS_DIR / f"{scan_id}.xml"
    md_path = REPORTS_DIR / f"{scan_id}.md"
    json_path = REPORTS_DIR / f"{scan_id}.json"
    selected_profile = profile if profile in PROFILES else "safe"
    result = ScanResult(
        scan_id=scan_id,
        target=target.strip(),
        profile=selected_profile,
        status="queued",
        progress=0,
        logs=["[INFO] Job créé"],
        xml_report=xml_path.as_posix(),
        markdown_report=md_path.as_posix(),
        json_report=json_path.as_posix(),
        findings=[],
    )
    _write_scan_metadata(result)
    return result


def submit_scan_job(scan_id: str) -> None:
    """Submit a persisted scan job to the local worker pool."""
    _EXECUTOR.submit(run_scan_job, scan_id)


def run_scan_job(scan_id: str) -> None:
    """Run a persisted scan job and update its JSON status throughout execution."""
    status = load_scan_status(scan_id)
    if status is None:
        return

    target = str(status.get("target", "")).strip()
    selected_profile = status.get("profile") if status.get("profile") in PROFILES else "safe"
    xml_path = REPORTS_DIR / f"{scan_id}.xml"
    md_path = REPORTS_DIR / f"{scan_id}.md"

    try:
        update_scan_status(
            scan_id,
            status="running",
            progress=10,
            append_logs=["[INFO] Validation de la cible..."],
        )
        validation = validate_scan_target(target)
        if not validation.accepted:
            _fail_scan_job(scan_id, validation.message)
            return

        normalized_target = validation.target
        update_scan_status(
            scan_id,
            target=normalized_target,
            append_logs=[
                f"[OK] Cible autorisée : {normalized_target}",
                f"[INFO] Profil sélectionné : {selected_profile}",
            ],
        )
        update_scan_status(
            scan_id,
            progress=25,
            append_logs=["[INFO] Lancement du scan Nmap..."],
        )

        run_nmap(normalized_target, selected_profile, xml_path)

        update_scan_status(scan_id, progress=60, append_logs=["[OK] Scan terminé"])
        update_scan_status(scan_id, progress=75, append_logs=["[INFO] Parsing XML..."])
        parsed = parse_nmap_xml(xml_path)
        service_count = sum(len(host.get("ports", [])) for host in parsed.get("hosts", []))
        update_scan_status(
            scan_id,
            append_logs=[
                f"[OK] Services extraits : {service_count}",
                "[INFO] Classification des findings...",
            ],
        )

        findings = [asdict(finding) for finding in build_findings(parsed)]
        update_scan_status(
            scan_id,
            findings=findings,
            append_logs=[f"[OK] Findings classifiés : {len(findings)}"],
        )
        write_markdown_report(parsed, md_path)
        update_scan_status(
            scan_id,
            progress=90,
            append_logs=[f"[OK] Rapport généré : {md_path.as_posix()}"],
        )
        update_scan_status(
            scan_id,
            status="completed",
            progress=100,
            error="",
            xml_report=xml_path.as_posix(),
            markdown_report=md_path.as_posix(),
        )
    except RuntimeError as exc:
        _fail_scan_job(scan_id, str(exc))
    except subprocess.TimeoutExpired:
        _fail_scan_job(scan_id, "Le scan Nmap a dépassé le délai autorisé.")
    except subprocess.CalledProcessError as exc:
        _fail_scan_job(scan_id, f"Nmap a terminé avec un code d'erreur {exc.returncode}.")
    except Exception as exc:  # noqa: BLE001
        _fail_scan_job(scan_id, f"Erreur pendant le scan : {exc}")


def load_scan_status(scan_id: str) -> dict[str, Any] | None:
    """Load a persisted scan status JSON by identifier."""
    if not _is_safe_scan_id(scan_id):
        return None
    path = REPORTS_DIR / f"{scan_id}.json"
    with _STATUS_LOCK:
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))


def update_scan_status(
    scan_id: str,
    *,
    append_logs: list[str] | None = None,
    **changes: Any,
) -> dict[str, Any] | None:
    """Update a persisted scan status JSON with a simple process-local lock."""
    if not _is_safe_scan_id(scan_id):
        return None

    path = REPORTS_DIR / f"{scan_id}.json"
    with _STATUS_LOCK:
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        data.update(changes)
        if append_logs:
            data.setdefault("logs", [])
            data["logs"].extend(append_logs)
        _write_status_dict(data)
        return data


def recover_interrupted_scans() -> int:
    """Mark non-terminal persisted scan jobs as interrupted after an app restart."""
    recovered = 0
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    with _STATUS_LOCK:
        for path in REPORTS_DIR.glob("scan_*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue

            if data.get("status") not in _RECOVERABLE_STATUSES:
                continue

            logs = data.setdefault("logs", [])
            if not isinstance(logs, list):
                logs = [str(logs)]
                data["logs"] = logs
            logs.append(_INTERRUPTED_LOG)
            data["status"] = "interrupted"
            data["error"] = _INTERRUPTED_ERROR
            _write_status_file(path, data)
            recovered += 1
    return recovered


def run_controlled_audit(target: str, profile: str = "safe") -> ScanResult:
    """Run the controlled audit workflow and persist display metadata."""
    scan_id = _next_scan_id()
    xml_path = REPORTS_DIR / f"{scan_id}.xml"
    md_path = REPORTS_DIR / f"{scan_id}.md"
    json_path = REPORTS_DIR / f"{scan_id}.json"
    logs: list[str] = []
    normalized_target = target.strip()
    selected_profile = profile if profile in PROFILES else "safe"

    _log(logs, "INFO", "Validation de la cible...")
    validation = validate_scan_target(target)
    if not validation.accepted:
        _log(logs, "ERROR", validation.message)
        result = _result(scan_id, normalized_target, selected_profile, "failed", logs, xml_path, md_path, json_path, validation.message)
        _write_scan_metadata(result)
        return result

    normalized_target = validation.target
    _log(logs, "OK", f"Cible autorisée : {normalized_target}")
    _log(logs, "INFO", f"Profil sélectionné : {selected_profile}")
    _log(logs, "INFO", "Lancement du scan Nmap...")

    try:
        run_nmap(normalized_target, selected_profile, xml_path)
    except RuntimeError as exc:
        return _failed_result(scan_id, normalized_target, selected_profile, logs, xml_path, md_path, json_path, str(exc))
    except subprocess.TimeoutExpired:
        return _failed_result(scan_id, normalized_target, selected_profile, logs, xml_path, md_path, json_path, "Le scan Nmap a dépassé le délai autorisé.")
    except subprocess.CalledProcessError as exc:
        message = f"Nmap a terminé avec un code d'erreur {exc.returncode}."
        return _failed_result(scan_id, normalized_target, selected_profile, logs, xml_path, md_path, json_path, message)

    _log(logs, "OK", "Scan terminé")
    _log(logs, "INFO", "Parsing XML...")
    parsed = parse_nmap_xml(xml_path)
    service_count = sum(len(host.get("ports", [])) for host in parsed.get("hosts", []))
    _log(logs, "OK", f"Services extraits : {service_count}")
    _log(logs, "INFO", "Classification des findings...")
    findings = [asdict(finding) for finding in build_findings(parsed)]
    _log(logs, "OK", f"Findings classifiés : {len(findings)}")
    write_markdown_report(parsed, md_path)
    _log(logs, "OK", f"Rapport généré : {md_path.as_posix()}")

    result = ScanResult(
        scan_id=scan_id,
        target=normalized_target,
        profile=selected_profile,
        status="completed",
        logs=logs,
        xml_report=xml_path.as_posix(),
        markdown_report=md_path.as_posix(),
        json_report=json_path.as_posix(),
        findings=findings,
    )
    _write_scan_metadata(result)
    return result


def load_scan_result(scan_id: str) -> dict[str, Any] | None:
    """Load persisted scan metadata by identifier."""
    return load_scan_status(scan_id)


def list_scan_results() -> list[dict[str, Any]]:
    """List persisted scan metadata files, newest first."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    results = []
    for path in REPORTS_DIR.glob("scan_*.json"):
        try:
            with _STATUS_LOCK:
                results.append(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            continue
    return sorted(results, key=lambda item: item.get("scan_id", ""), reverse=True)


def _failed_result(
    scan_id: str,
    target: str,
    profile: str,
    logs: list[str],
    xml_path: Path,
    md_path: Path,
    json_path: Path,
    message: str,
) -> ScanResult:
    """Persist and return a failed scan result."""
    _log(logs, "ERROR", message)
    result = _result(scan_id, target, profile, "failed", logs, xml_path, md_path, json_path, message)
    _write_scan_metadata(result)
    return result


def _result(
    scan_id: str,
    target: str,
    profile: str,
    status: str,
    logs: list[str],
    xml_path: Path,
    md_path: Path,
    json_path: Path,
    error: str = "",
) -> ScanResult:
    """Build scan result metadata for success or failure paths."""
    return ScanResult(
        scan_id=scan_id,
        target=target,
        profile=profile,
        status=status,
        logs=logs,
        xml_report=xml_path.as_posix(),
        markdown_report=md_path.as_posix(),
        json_report=json_path.as_posix(),
        error=error,
        findings=[],
    )


def _next_scan_id() -> str:
    """Return a timestamp scan id, avoiding collisions inside the same second."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    scan_id = generate_scan_id()
    if not (REPORTS_DIR / f"{scan_id}.json").exists():
        return scan_id

    suffix = 2
    while (REPORTS_DIR / f"{scan_id}_{suffix}.json").exists():
        suffix += 1
    return f"{scan_id}_{suffix}"


def _write_scan_metadata(result: ScanResult) -> None:
    """Write scan metadata as JSON for the web interface."""
    with _STATUS_LOCK:
        _write_status_dict(asdict(result))


def _write_status_dict(data: dict[str, Any]) -> None:
    """Write scan status metadata as JSON for the web interface."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    path = Path(data["json_report"])
    _write_status_file(path, data)


def _write_status_file(path: Path, data: dict[str, Any]) -> None:
    """Write scan status metadata to a specific JSON file."""
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _log(logs: list[str], level: str, message: str) -> None:
    """Append one terminal-style log line."""
    logs.append(f"[{level}] {message}")


def _is_safe_scan_id(scan_id: str) -> bool:
    """Return whether a scan id can map to a local metadata file."""
    return re_match_scan_id(scan_id)


def re_match_scan_id(scan_id: str) -> bool:
    """Validate scan id shape without accepting path separators."""
    return bool(re.fullmatch(r"scan_\d{8}_\d{6}(?:_\d+)?", scan_id))


def _fail_scan_job(scan_id: str, message: str) -> None:
    """Mark a persisted scan job as failed with a readable error."""
    current = load_scan_status(scan_id) or {}
    progress = max(int(current.get("progress", 0)), 10)
    update_scan_status(
        scan_id,
        status="failed",
        progress=progress,
        error=message,
        append_logs=[f"[ERROR] {message}"],
    )
