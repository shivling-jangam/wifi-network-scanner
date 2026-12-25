import json

import pytest

from app import parsers
from app.parsers import (make_network, normalize_security, parse_csv, parse_nmcli, parse_system_profiler,
                         sanitize_text, split_terse)

PROFILER = json.dumps({"SPAirPortDataType": [{"spairport_airport_interfaces": [{
    "_name": "en0",
    "spairport_current_network_information": {
        "_name": "HomeNet", "spairport_network_channel": "36 (5GHz, 80MHz)", "spairport_network_phymode": "802.11ax",
        "spairport_security_mode": "spairport_security_mode_wpa2_personal", "spairport_signal_noise": "-55 dBm / -92 dBm"},
    "spairport_airport_other_local_wireless_networks": [
        {"_name": "Neighbor", "spairport_network_channel": "6 (2GHz, 20MHz)", "spairport_security_mode": "spairport_security_mode_wpa3_personal",
         "spairport_signal_noise": "-70 dBm / -92 dBm"},
        {"_name": "<redacted>", "spairport_network_channel": "1 (2GHz, 20MHz)", "spairport_security_mode": "spairport_security_mode_none"},
        "garbage", {"_name": "Odd", "spairport_security_mode": "spairport_security_mode_something_new"}]}]}]})

NMCLI = (r"Home\:Net:AA\:BB\:CC\:11\:22\:33:6:2437 MHz:78:WPA2" "\n" r":11\:22\:33\:44\:55\:66:36:5180 MHz:40:WPA2 WPA3" "\n"
         r"Cafe:10\:20\:30\:40\:50\:60:1:2412 MHz:60:--" "\nbroken line\n")


@pytest.mark.parametrize("raw, expected", [
    ("spairport_security_mode_none", "open"), ("--", "open"), ("none", "open"), ("Open", "open"),
    ("spairport_security_mode_wep", "wep"), ("WEP", "wep"),
    ("spairport_security_mode_wpa_personal", "wpa"), ("WPA1", "wpa"),
    ("spairport_security_mode_wpa2_personal", "wpa2"), ("WPA2", "wpa2"), ("RSN", "wpa2"),
    ("WPA1 WPA2", "wpa/wpa2"), ("spairport_security_mode_wpa_wpa2_personal", "wpa/wpa2"),
    ("spairport_security_mode_wpa3_personal", "wpa3"), ("WPA3", "wpa3"), ("SAE", "wpa3"),
    ("WPA2 WPA3", "wpa2/wpa3"), ("spairport_security_mode_wpa3_transition", "wpa2/wpa3"),
    ("pairport_security_mode_wpa3_transition", "wpa2/wpa3"),
    ("WPA2 802.1X", "enterprise"), ("spairport_security_mode_wpa2_enterprise", "enterprise"),
    ("OWE", "owe"), ("", "unknown"), ("mystery", "unknown"), (None, "unknown"), (5, "unknown"),
])
def test_normalize_security(raw, expected):
    assert normalize_security(raw) == expected


def test_sanitize_blocks_control_characters_and_limits_length():
    assert sanitize_text("Net\x1b[31m\nwork\u202e") == "Net[31mwork"
    assert len(sanitize_text("x" * 500)) == 64 and sanitize_text(None) == "" and sanitize_text(5) == ""


def test_hostile_ssid_stays_inert_text():
    net = make_network(ssid="<script>alert(1)</script>\r\n[x](javascript:1)", security="wpa2")
    assert "\n" not in net["ssid"] and "\r" not in net["ssid"] and net["ssid_visibility"] == "visible"


def test_make_network_validates_fields():
    net = make_network(ssid="A", bssid="AA-BB-CC-11-22-33", channel="999", signal_dbm="+30", width="80 MHz", security="wpa2")
    assert net["bssid"] == "aa:bb:cc:11:22:33" and net["channel"] is None and net["signal_dbm"] is None and net["width_mhz"] == 80
    assert make_network(bssid="not-a-mac")["bssid"] is None and make_network(ssid="")["ssid_visibility"] == "hidden"
    assert make_network(ssid="<redacted>")["ssid_visibility"] == "redacted"


def test_parse_system_profiler():
    networks, notes = parse_system_profiler(PROFILER)
    by_name = {n["ssid"] or n["ssid_visibility"]: n for n in networks}
    home = by_name["HomeNet"]
    assert (home["channel"], home["band"], home["width_mhz"], home["signal_dbm"], home["security"], home["connected"]) == \
           (36, "5GHz", 80, -55, "wpa2", True)
    assert by_name["Neighbor"]["band"] == "2.4GHz" and by_name["Neighbor"]["security"] == "wpa3"
    assert by_name["redacted"]["security"] == "open" and by_name["Odd"]["security"] == "unknown"
    assert len(networks) == 4 and notes == []


def test_system_profiler_problem_cases():
    assert parse_system_profiler("not json")[0] == []
    networks, notes = parse_system_profiler('{"SPAirPortDataType": [{"something_new": {}}]}')
    assert networks == [] and "different layout" in notes[0]
    all_redacted = json.dumps({"x": {"spairport_airport_other_local_wireless_networks": [{"_name": "<redacted>"}]}})
    assert "Location Services" in parse_system_profiler(all_redacted)[1][0]
    assert parse_system_profiler(None)[0] == []


def test_parse_nmcli_handles_escaped_colons_and_bad_lines():
    networks, notes = parse_nmcli(NMCLI)
    assert [n["ssid"] for n in networks] == ["Home:Net", "", "Cafe"]
    assert networks[0]["bssid"] == "aa:bb:cc:11:22:33" and networks[0]["band"] == "2.4GHz"
    assert networks[0]["signal_dbm"] == -61 and networks[0]["signal_estimated"] is True
    assert networks[1]["security"] == "wpa2/wpa3" and networks[1]["band"] == "5GHz" and networks[1]["ssid_visibility"] == "hidden"
    assert networks[2]["security"] == "open" and "1 line" in notes[0]
    assert split_terse(r"a\\b:c\:d:") == ["a\\b", "c:d", ""]


def test_parse_csv_and_limits():
    text = "ssid,bssid,channel,band,signal_dbm,security\nA,aa:bb:cc:dd:ee:ff,6,,-50,wpa2\nB,,,,,\n,,,,,open\nC,x,1,2.4GHz,-60,WPA3\n"
    networks, notes = parse_csv(text)
    assert [n["security"] for n in networks] == ["wpa2", "open", "wpa3"] and "1 row" in notes[0]
    assert networks[0]["band"] == "2.4GHz" and networks[2]["bssid"] is None
    assert parse_csv("")[0] == [] and parse_csv(None)[0] == []
    many = "ssid,security\n" + "".join(f"n{i},wpa2\n" for i in range(parsers.MAX_NETWORKS + 50))
    assert len(parse_csv(many)[0]) == parsers.MAX_NETWORKS

def test_parse_system_profiler_ignores_empty_connected_interface():
    data = json.loads(PROFILER)
    interfaces = data["SPAirPortDataType"][0]["spairport_airport_interfaces"]

    interfaces.append({
        "_name": "en1",
        "spairport_current_network_information": {},
        "spairport_airport_other_local_wireless_networks": [],
    })

    networks, notes = parse_system_profiler(json.dumps(data))

    assert len(networks) == 4
    assert sum(network["connected"] for network in networks) == 1
