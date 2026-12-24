import subprocess
from types import SimpleNamespace

import pytest

from app import collectors
from app.collectors import ScanUnavailable, scan


def runner(stdout="", code=0, raises=None):
    def run(command, **kwargs):
        calls.append((command, kwargs))
        if raises:
            raise raises
        return SimpleNamespace(stdout=stdout, returncode=code)
    calls = run.calls = []
    return run


def test_macos_and_nmcli_use_fixed_commands_without_shell():
    for source, command in (("macos", collectors.MACOS_CMD), ("nmcli", collectors.NMCLI_CMD)):
        run = runner("output")
        assert scan(source, run) == (source, "output")
        assert run.calls[0][0] == command and run.calls[0][1].get("shell") in (None, False)
        assert run.calls[0][1]["timeout"] > 0


@pytest.mark.parametrize("kwargs", [{"raises": FileNotFoundError()}, {"raises": subprocess.TimeoutExpired("x", 1)},
                                    {"raises": PermissionError()}, {"code": 1}])
def test_failures_become_safe_messages(kwargs):
    with pytest.raises(ScanUnavailable) as caught:
        scan("nmcli", runner(**kwargs))
    assert "Traceback" not in str(caught.value) and len(str(caught.value)) < 120


def test_unknown_source_and_output_cap():
    with pytest.raises(ScanUnavailable):
        scan("bluetooth", runner())
    assert len(scan("nmcli", runner("x" * (collectors.MAX_OUTPUT + 10)))[1]) == collectors.MAX_OUTPUT


def test_detect_source_on_this_machine():
    assert collectors.detect_source() in (None, "macos", "nmcli")
