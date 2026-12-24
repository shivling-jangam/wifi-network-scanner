"""Rule-based analysis of normalised Wi-Fi networks. Pure functions; no system access."""

from collections import Counter

INTERPRETATION = (
    "This is an analysis of the scan results your computer already collected. It cannot see passwords, encryption "
    "quality beyond the advertised security type, or devices on the network, and it cannot prove a network is safe "
    "or that a duplicate name is an attack. Findings about networks you do not own are informational.")
LIMITATIONS = [
    "Passive only: no frames are captured or sent, and no network is joined or tested.",
    "Security type is what the access point advertises; it says nothing about password strength.",
    "Scan results depend on your operating system and can be incomplete or cached.",
    "Duplicate network names are normal for mesh systems and extenders; a mismatch is a prompt to check, not proof of attack.",
]
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
OWN_SEVERITY = {"open": "high", "wep": "high", "wpa": "medium", "wpa/wpa2": "medium", "wpa2/wpa3": "info"}
WEAK_TEXT = {
    "open": ("net_open", "No encryption: anyone nearby can read traffic that is not otherwise protected.",
             "Turn on WPA2 or WPA3 with a strong passphrase in your router settings."),
    "wep": ("net_wep", "WEP can be broken in minutes.", "Switch to WPA2 or WPA3; replace the router if it cannot."),
    "wpa": ("net_wpa1", "Original WPA (TKIP) is obsolete.", "Switch to WPA2-AES or WPA3."),
    "wpa/wpa2": ("net_wpa_mixed", "Mixed WPA/WPA2 mode keeps the obsolete WPA option available.",
                 "Set the router to WPA2-AES only, or WPA2/WPA3."),
    "wpa2/wpa3": ("net_wpa3_transition", "WPA2/WPA3 transition mode lets devices fall back to WPA2.",
                  "Use WPA3-only once all your devices support it."),
}
WEAK_SIGNAL_DBM = -75
CHANNELS_24 = (1, 6, 11)


def finding(fid, severity, title, subject, evidence, recommendation):
    return {"id": fid, "severity": severity, "title": title, "subject": subject[:80] or "(hidden network)",
            "evidence": evidence[:200], "recommendation": recommendation}


def _label(n: dict) -> str:
    return n["ssid"] or ("(redacted network)" if n["ssid_visibility"] == "redacted" else "(hidden network)")


def channel_usage(networks: list[dict]) -> dict:
    usage: dict[str, Counter] = {}
    for n in networks:
        if n["channel"] and n["band"]:
            usage.setdefault(n["band"], Counter())[n["channel"]] += 1
    return {band: dict(sorted(counts.items())) for band, counts in usage.items()}


def recommend_24ghz_channel(networks: list[dict]) -> int | None:
    on_24 = [n["channel"] for n in networks if n["band"] == "2.4GHz" and n["channel"]]
    if not on_24:
        return None
    return min(CHANNELS_24, key=lambda c: (sum(1 for o in on_24 if abs(o - c) <= 4), c))


def _congestion(own: dict, networks: list[dict]) -> tuple[int, int]:
    others = [n for n in networks if n is not own and n["channel"] and n["band"] == own["band"]]
    same = sum(1 for n in others if n["channel"] == own["channel"])
    overlap = sum(1 for n in others if own["band"] == "2.4GHz" and 0 < abs(n["channel"] - own["channel"]) <= 4)
    return same, overlap


def analyze(networks: list[dict], own_ssids=None, notes=None, source="unknown") -> dict:
    """Return a report dict. `own_ssids` are networks you own: only those get high-severity findings."""
    own_names = {s.strip() for s in (own_ssids or []) if isinstance(s, str) and s.strip()}
    findings, own_found = [], set()

    by_ssid: dict[str, list[dict]] = {}
    for n in networks:
        if n["ssid"]:
            by_ssid.setdefault(n["ssid"], []).append(n)

    for ssid in sorted(own_names & set(by_ssid)):
        group = by_ssid[ssid]
        own_found.add(ssid)
        securities = {n["security"] for n in group if n["security"] != "unknown"}
        if len(securities) <= 1:  # a name clash is reported once below, not as "your network is weak"
            for security in securities:
                weak = WEAK_TEXT.get(security)
                if weak:
                    fid, why, fix = weak
                    raw = next(n["raw_security"] for n in group if n["security"] == security)
                    findings.append(finding(fid + "_own", OWN_SEVERITY[security], f"Your network '{ssid}' uses weak security",
                                            ssid, f"advertised security: {raw or security}. {why}", fix))
        for band in sorted({n["band"] for n in group if n["band"]}):
            strongest = max((n for n in group if n["band"] == band), key=lambda n: n["signal_dbm"] if n["signal_dbm"] is not None else -999)
            if strongest["signal_dbm"] is not None and strongest["signal_dbm"] < WEAK_SIGNAL_DBM:
                findings.append(finding("own_weak_signal", "low", f"Weak signal for '{ssid}' on {band}", ssid,
                                        f"{strongest['signal_dbm']} dBm", "Move closer, reposition the router, or add an access point."))
            if strongest["channel"]:
                same, overlap = _congestion(strongest, networks)
                if same + overlap >= 4:
                    hint = recommend_24ghz_channel(networks) if band == "2.4GHz" else None
                    findings.append(finding("own_channel_congestion", "low", f"Crowded channel for '{ssid}' on {band}", ssid,
                                            f"channel {strongest['channel']}: {same} on the same channel, {overlap} overlapping",
                                            f"Try channel {hint}." if hint else "Try a less used channel or enable auto-channel."))

    for n in networks:
        if n["ssid"] in own_names and n["ssid"]:
            continue
        if n["security"] == "open":
            findings.append(finding("net_open_nearby", "info", "Open network nearby", _label(n), "no encryption advertised",
                                    "Avoid joining unknown open networks, or use a VPN if you must."))
        elif n["security"] == "wep":
            findings.append(finding("net_wep_nearby", "info", "Network using obsolete WEP nearby", _label(n),
                                    "advertised security: WEP", "Do not join it; if you know the owner, tell them to upgrade."))

    for ssid, group in by_ssid.items():
        securities = sorted({n["security"] for n in group if n["security"] != "unknown"})
        if len(securities) > 1:
            mine = ssid in own_names
            has_open = "open" in securities
            findings.append(finding("ssid_security_mismatch", "high" if mine and has_open else "medium",
                                    "Same network name with different security types", ssid,
                                    "advertised: " + ", ".join(securities) + f" ({len(group)} entries)",
                                    "If this is your network, check for an unknown access point copying its name (possible 'evil twin') "
                                    "or a misconfigured extender. Do not join the open one."))
        elif len(group) > 1 and ssid in own_names:
            findings.append(finding("own_multiple_access_points", "info", f"'{ssid}' is advertised by {len(group)} access points",
                                    ssid, "same security type", "Normal for mesh systems and extenders. Confirm you know each one."))

    redacted = sum(1 for n in networks if n["ssid_visibility"] == "redacted")
    hidden = sum(1 for n in networks if n["ssid_visibility"] == "hidden")
    if redacted:
        findings.append(finding("ssids_redacted", "info", "Some network names are hidden by the operating system",
                                f"{redacted} network(s)", "names shown as redacted",
                                "On macOS, allow Location Services for your terminal so names are visible."))
    for name in sorted(own_names - own_found):
        findings.append(finding("own_network_not_visible", "info", f"'{name}' was not found in the scan", name,
                                "not present in scan results", "It may be out of range, hidden, or the scan list is incomplete."))

    findings.sort(key=lambda f: (SEVERITY_RANK[f["severity"]], f["id"], f["subject"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_RANK}
    return {
        "status": "completed", "method": "os_scan_results_analysis", "source": source,
        "summary": {"networks": len(networks), "by_security": dict(Counter(n["security"] for n in networks)),
                    "by_band": dict(Counter(n["band"] or "unknown" for n in networks)), "hidden_networks": hidden,
                    "redacted_networks": redacted, "own_networks_found": len(own_found), "findings": len(findings),
                    "by_severity": counts, "recommended_24ghz_channel": recommend_24ghz_channel(networks)},
        "networks": networks, "channel_usage": channel_usage(networks), "findings": findings,
        "notes": list(notes or []), "interpretation": INTERPRETATION, "limitations": LIMITATIONS,
    }


def redact_bssids(report: dict) -> dict:
    """Return a copy of the report with the last three BSSID octets masked (for screenshots and sharing)."""
    copy = {**report, "networks": [dict(n) for n in report["networks"]]}
    for n in copy["networks"]:
        if n.get("bssid"):
            n["bssid"] = ":".join(n["bssid"].split(":")[:3] + ["xx"] * 3)
    return copy


def network_keys(report: dict) -> set[str]:
    return {f"{n['ssid'] or n['ssid_visibility']}|{n['security']}|{n['bssid'] or ''}" for n in report["networks"]}
