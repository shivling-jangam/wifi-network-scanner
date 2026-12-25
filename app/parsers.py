"""Turn operating-system Wi-Fi scan output into normalised network records.

All text from the air (network names) is untrusted: it is stripped of control characters and length-limited here.
"""

import csv
import io
import json
import re
import unicodedata

MAX_NETWORKS = 2000
MAX_TEXT_BYTES = 5_000_000
REDACTED = {"<redacted>", "redacted"}
BSSID_RE = re.compile(r"^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)


def sanitize_text(value: object, limit: int = 64) -> str:
    """Remove control/format characters and cap length. Safe for terminals and logs."""
    if not isinstance(value, str):
        return ""
    cleaned = "".join(c for c in value if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co"))
    return cleaned.strip()[:limit]


def normalize_security(raw: object) -> str:
    """Map a raw security string to open, wep, wpa, wpa/wpa2, wpa2, wpa2/wpa3, wpa3, owe, enterprise or unknown."""
    if not isinstance(raw, str):
        return "unknown"
    text = raw.lower().strip()
    for prefix in ("spairport_security_mode_", "pairport_security_mode_"):
        text = text.removeprefix(prefix)
    if text in ("", "unknown"):
        return "unknown"
    if text in ("none", "open", "--") or text.startswith("none"):
        return "open"
    if "enterprise" in text or "802.1x" in text or "eap" in text:
        return "enterprise"
    if "owe" in text:
        return "owe"
    if "wep" in text:
        return "wep"
    wpa3 = "wpa3" in text or "sae" in text
    wpa2 = "wpa2" in text or "rsn" in text
    wpa1 = bool(re.search(r"wpa(?![23])", text))
    if wpa3 and (wpa2 or "transition" in text):
        return "wpa2/wpa3"
    if wpa3:
        return "wpa3"
    if wpa2 and wpa1:
        return "wpa/wpa2"
    if wpa2:
        return "wpa2"
    if wpa1:
        return "wpa"
    return "unknown"


def band_from_channel(channel: int | None) -> str | None:
    if channel is None:
        return None
    return "2.4GHz" if 1 <= channel <= 14 else "5GHz" if 32 <= channel <= 177 else None


def band_from_mhz(mhz: int | None) -> str | None:
    if mhz is None:
        return None
    return "2.4GHz" if mhz < 3000 else "5GHz" if mhz < 5925 else "6GHz"


def _int(value, low, high):
    try:
        number = int(str(value).strip().split()[0])
    except (ValueError, IndexError):
        return None
    return number if low <= number <= high else None


def _ssid_fields(raw: object) -> tuple[str, str]:
    ssid = sanitize_text(raw)
    if ssid.lower() in REDACTED:
        return "", "redacted"
    return (ssid, "visible") if ssid else ("", "hidden")


def make_network(ssid=None, bssid=None, channel=None, band=None, width=None, signal_dbm=None, signal_estimated=False,
                 security=None, phy=None, connected=False, raw_security=None) -> dict:
    name, visibility = _ssid_fields(ssid)
    bssid = bssid.strip().lower().replace("-", ":") if isinstance(bssid, str) and BSSID_RE.match(bssid.strip()) else None
    channel = _int(channel, 1, 233)
    return {"ssid": name, "ssid_visibility": visibility, "bssid": bssid, "channel": channel,
            "band": band or band_from_channel(channel), "width_mhz": _int(width, 5, 320),
            "signal_dbm": _int(signal_dbm, -120, 0), "signal_estimated": bool(signal_estimated),
            "security": normalize_security(security), "phy": sanitize_text(phy, 20) or None,
            "connected": bool(connected), "raw_security": sanitize_text(raw_security or security, 40) or None}


def _channel_info(text: object):
    """'36 (5GHz, 80MHz)' -> (36, '5GHz', 80)."""
    if not isinstance(text, str):
        return None, None, None
    channel = _int(text, 1, 233)
    squashed = text.lower().replace(" ", "")
    band = ("2.4GHz" if ("2.4ghz" in squashed or "2ghz" in squashed) else "5GHz" if "5ghz" in squashed
            else "6GHz" if "6ghz" in squashed else None)
    width = re.search(r"(\d+)\s*MHz", text)
    return channel, band, int(width.group(1)) if width else None


def _from_profiler_entry(entry: dict, connected: bool) -> dict:
    channel, band, width = _channel_info(entry.get("spairport_network_channel"))
    signal = entry.get("spairport_signal_noise")
    return make_network(ssid=entry.get("_name"), channel=channel, band=band, width=width,
                        signal_dbm=signal.split("dBm")[0] if isinstance(signal, str) else None,
                        security=entry.get("spairport_security_mode"), phy=entry.get("spairport_network_phymode"),
                        connected=connected)


def parse_system_profiler(text: str) -> tuple[list[dict], list[str]]:
    """Parse `system_profiler SPAirPortDataType -json`. Tolerant of key differences between macOS versions."""
    notes = []
    try:
        data = json.loads(text[:MAX_TEXT_BYTES])
    except (ValueError, TypeError):
        return [], ["The scan output was not valid JSON."]
    networks = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "spairport_current_network_information" and isinstance(value, dict):
                    has_network_data = any(
                        value.get(field)
                        for field in (
                            "_name",
                            "spairport_network_channel",
                            "spairport_security_mode",
                            "spairport_network_phymode",
                            "spairport_signal_noise",
                        )
                    )
                    if has_network_data:
                        networks.append(_from_profiler_entry(value, True))
                elif "wireless_networks" in key and isinstance(value, list):
                    networks.extend(_from_profiler_entry(v, False) for v in value if isinstance(v, dict))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    if not networks:
        keys = sorted({k for k in (data[0].keys() if isinstance(data, list) and data and isinstance(data[0], dict) else
                                   data.keys() if isinstance(data, dict) else [])})[:10]
        notes.append("No networks were found in the scan output. The Wi-Fi radio may be off, or this macOS version "
                     f"uses a different layout (top-level keys: {', '.join(map(sanitize_text, keys)) or 'none'}).")
    if networks and all(n["ssid_visibility"] == "redacted" for n in networks):
        notes.append("macOS hid all network names. Grant Location Services access to your terminal to see them.")
    return networks[:MAX_NETWORKS], notes


def split_terse(line: str) -> list[str]:
    """Split an `nmcli -t` line on ':' honouring backslash escapes."""
    fields, current, escaped = [], [], False
    for char in line:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
    fields.append("".join(current))
    return fields


def parse_nmcli(text: str) -> tuple[list[dict], list[str]]:
    """Parse `nmcli -t -f SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY dev wifi list`."""
    networks, bad = [], 0
    for line in (text or "")[:MAX_TEXT_BYTES].splitlines():
        fields = split_terse(line)
        if len(fields) != 6:
            bad += 1 if line.strip() else 0
            continue
        ssid, bssid, chan, freq, signal, security = fields
        percent = _int(signal, 0, 100)
        networks.append(make_network(
            ssid=ssid, bssid=bssid, channel=chan, band=band_from_mhz(_int(freq, 1000, 8000)),
            signal_dbm=(percent // 2 - 100) if percent is not None else None, signal_estimated=True,
            security=security.strip() or "none", raw_security=security))
    notes = [f"{bad} line(s) could not be parsed."] if bad else []
    return networks[:MAX_NETWORKS], notes


def parse_csv(text: str) -> tuple[list[dict], list[str]]:
    """Columns: ssid,bssid,channel,band,signal_dbm,security (header required, extra columns ignored)."""
    networks, bad = [], 0
    reader = csv.DictReader(io.StringIO((text or "")[:MAX_TEXT_BYTES]))
    for row in reader:
        if len(networks) >= MAX_NETWORKS:
            break
        if not isinstance(row, dict) or not (row.get("security") or "").strip():
            bad += 1
            continue
        networks.append(make_network(ssid=row.get("ssid"), bssid=row.get("bssid"), channel=row.get("channel"),
                                     band=(row.get("band") or None), signal_dbm=row.get("signal_dbm"),
                                     security=row.get("security")))
    return networks, ([f"{bad} row(s) skipped (missing security value)."] if bad else [])
