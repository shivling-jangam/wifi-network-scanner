"""Run the operating system's own Wi-Fi listing (read-only, fixed arguments, no shell, time limits)."""

import shutil
import subprocess
import sys

MAX_OUTPUT = 5_000_000
MACOS_CMD = ["system_profiler", "SPAirPortDataType", "-json"]
NMCLI_CMD = ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "no"]


class ScanUnavailable(Exception):
    """The system scan could not be run. The message is safe to show."""


def detect_source() -> str | None:
    if sys.platform == "darwin" and shutil.which("system_profiler"):
        return "macos"
    if shutil.which("nmcli"):
        return "nmcli"
    return None


def _run(command: list[str], timeout: int, runner=subprocess.run) -> str:
    try:
        result = runner(command, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError:
        raise ScanUnavailable(f"{command[0]} was not found on this system.")
    except subprocess.TimeoutExpired:
        raise ScanUnavailable("The system scan took too long and was stopped.")
    except OSError:
        raise ScanUnavailable("The system scan could not be started.")
    if result.returncode != 0:
        raise ScanUnavailable("The system scan failed. Check that Wi-Fi is turned on.")
    return result.stdout[:MAX_OUTPUT]


def scan(source: str | None = None, runner=subprocess.run) -> tuple[str, str]:
    """Return (source, raw_text). Raises ScanUnavailable."""
    source = source or detect_source()
    if source == "macos":
        return source, _run(MACOS_CMD, 90, runner)
    if source == "nmcli":
        return source, _run(NMCLI_CMD, 30, runner)
    raise ScanUnavailable("No supported Wi-Fi scanner found (needs macOS system_profiler or Linux NetworkManager nmcli).")
