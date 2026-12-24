import pytest

from app.analyzer import analyze, network_keys, recommend_24ghz_channel, redact_bssids
from app.parsers import make_network


def net(ssid="HomeNet", security="wpa2", channel=6, band="2.4GHz", signal=-50, bssid=None, vis=None):
    n = make_network(ssid=ssid, bssid=bssid, channel=channel, band=band, signal_dbm=signal, security=security)
    return n


def ids(report):
    return [f["id"] for f in report["findings"]]


@pytest.mark.parametrize("security, expected_id, severity", [
    ("open", "net_open_own", "high"), ("wep", "net_wep_own", "high"), ("wpa", "net_wpa1_own", "medium"),
    ("wpa/wpa2", "net_wpa_mixed_own", "medium"), ("wpa2/wpa3", "net_wpa3_transition_own", "info"),
])
def test_own_network_weak_security(security, expected_id, severity):
    report = analyze([net(security=security)], ["HomeNet"])
    finding = next(f for f in report["findings"] if f["id"] == expected_id)
    assert finding["severity"] == severity and "HomeNet" in finding["title"]


@pytest.mark.parametrize("security", ["wpa2", "wpa3", "enterprise", "owe", "unknown"])
def test_good_or_unknown_own_security_has_no_weak_finding(security):
    assert analyze([net(security=security)], ["HomeNet"])["findings"] == []


def test_neighbours_get_info_only():
    report = analyze([net("Cafe", "open"), net("Old", "wep"), net("Mine", "wpa2")], ["Mine"])
    assert {f["severity"] for f in report["findings"]} == {"info"}
    assert sorted(ids(report)) == ["net_open_nearby", "net_wep_nearby"]


def test_survey_without_own_names_never_reports_high():
    report = analyze([net("A", "open"), net("A", "wpa2", bssid="aa:bb:cc:dd:ee:ff")])
    assert report["summary"]["by_severity"]["high"] == 0 and "ssid_security_mismatch" in ids(report)


def test_evil_twin_pattern_is_one_clear_finding():
    report = analyze([net(security="wpa2"), net(security="open", bssid="de:ad:be:ef:00:01")], ["HomeNet"])
    assert ids(report).count("ssid_security_mismatch") == 1 and "net_open_own" not in ids(report)
    assert report["findings"][0]["severity"] == "high" and "evil twin" in report["findings"][0]["recommendation"]


def test_mesh_with_same_security_is_info_only():
    report = analyze([net(channel=1), net(channel=11, bssid="aa:bb:cc:dd:ee:01")], ["HomeNet"])
    assert ids(report) == ["own_multiple_access_points"]


def test_signal_and_congestion_reported_once_per_band():
    crowd = [net(f"N{i}", channel=6 + (i % 3)) for i in range(5)]
    report = analyze([net(signal=-80, channel=6), net(signal=-85, channel=6, bssid="aa:bb:cc:dd:ee:01")] + crowd, ["HomeNet"])
    assert ids(report).count("own_weak_signal") == 1 and ids(report).count("own_channel_congestion") == 1
    assert next(f for f in report["findings"] if f["id"] == "own_weak_signal")["evidence"] == "-80 dBm"
    assert "Try channel 1" in next(f for f in report["findings"] if f["id"] == "own_channel_congestion")["recommendation"]
    assert "own_weak_signal" not in ids(analyze([net(signal=-60)], ["HomeNet"]))


def test_recommended_channel_and_usage():
    networks = [net(f"N{i}", channel=c) for i, c in enumerate([1, 1, 2, 6, 6, 5])]
    assert recommend_24ghz_channel(networks) == 11 and recommend_24ghz_channel([net(channel=36, band="5GHz")]) is None
    report = analyze(networks + [net("X", channel=36, band="5GHz")])
    assert report["channel_usage"]["2.4GHz"][1] == 2 and report["channel_usage"]["5GHz"] == {36: 1}


def test_own_network_not_visible_and_redacted_notice():
    report = analyze([net("Other")], ["Ghost"])
    assert "own_network_not_visible" in ids(report)
    redacted = analyze([make_network(ssid="<redacted>", security="wpa2")])
    assert ids(redacted) == ["ssids_redacted"] and redacted["summary"]["redacted_networks"] == 1


def test_empty_input_and_bad_own_values():
    report = analyze([], [None, "", 5, "  "])
    assert report["summary"]["networks"] == 0 and report["findings"] == [] and report["summary"]["recommended_24ghz_channel"] is None


def test_report_text_and_redaction_helpers():
    report = analyze([net(bssid="aa:bb:cc:11:22:33")], ["HomeNet"])
    assert "cannot prove" in report["interpretation"] and report["limitations"][0].startswith("Passive only")
    masked = redact_bssids(report)
    assert masked["networks"][0]["bssid"] == "aa:bb:cc:xx:xx:xx" and report["networks"][0]["bssid"] == "aa:bb:cc:11:22:33"
    assert network_keys(report) == {"HomeNet|wpa2|aa:bb:cc:11:22:33"}
