import pytest

from app.services.validation_service import validate_scan_target


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1",
        "localhost",
        "192.168.1.10",
        "10.0.0.5",
        "172.16.0.2",
        "lab-host",
        "lab-host.local",
    ],
)
def test_validate_scan_target_accepts_authorized_shapes(target: str) -> None:
    result = validate_scan_target(target)

    assert result.accepted is True
    assert result.target == target


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "-oX",
        "127.0.0.1;id",
        "host && whoami",
        "host`id`",
        "host/name",
        "2001:db8::1",
        "8.8.8.8",
    ],
)
def test_validate_scan_target_rejects_unsafe_or_out_of_scope_values(target: str) -> None:
    result = validate_scan_target(target)

    assert result.accepted is False
    assert result.message

