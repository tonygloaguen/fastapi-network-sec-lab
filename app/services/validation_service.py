"""Validation helpers for authorized audit targets."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass


DANGEROUS_TARGET_CHARS = set(" ;|&`$<>\\\"'(){}[]\n\r\t")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


@dataclass(frozen=True)
class TargetValidationResult:
    """Structured result returned by target validation."""

    accepted: bool
    target: str
    message: str


def validate_scan_target(target: str) -> TargetValidationResult:
    """Validate a user-provided scan target for the controlled audit routine."""
    normalized = target.strip()
    if not normalized:
        return TargetValidationResult(False, "", "La cible ne peut pas être vide.")

    if normalized.startswith("-"):
        return TargetValidationResult(False, normalized, "La cible ne peut pas commencer par une option.")

    if any(char in DANGEROUS_TARGET_CHARS for char in normalized):
        return TargetValidationResult(
            False,
            normalized,
            "La cible contient des caractères non autorisés.",
        )

    if normalized == "localhost":
        return TargetValidationResult(True, normalized, "Cible locale autorisée.")

    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        return _validate_hostname(normalized)

    if ip.version != 4:
        return TargetValidationResult(False, normalized, "Seules les IPv4 sont acceptées dans cette phase.")

    if ip.is_loopback or ip.is_private:
        return TargetValidationResult(True, normalized, "IPv4 locale ou privée autorisée.")

    return TargetValidationResult(
        False,
        normalized,
        "IPv4 publique refusée : documentez le périmètre et utilisez une cible autorisée.",
    )


def require_valid_target(target: str) -> str:
    """Return a normalized target or raise a readable validation error."""
    result = validate_scan_target(target)
    if not result.accepted:
        raise ValueError(result.message)
    return result.target


def _validate_hostname(target: str) -> TargetValidationResult:
    """Validate a simple hostname without shell metacharacters."""
    if HOSTNAME_RE.fullmatch(target) is None:
        return TargetValidationResult(False, target, "Hostname invalide ou trop complexe.")
    return TargetValidationResult(True, target, "Hostname simple autorisé.")

