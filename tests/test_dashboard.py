from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def test_sample_mode_renders_and_hides_bssids():
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception and [m.value for m in at.metric] == ["11", "2", "4", "1 / 0"]
    assert "Synthetic demo data" in at.info[0].value
    frame = at.dataframe[-1].value
    assert all(b is None or str(b).endswith("xx:xx:xx") for b in frame["bssid"])


def test_scan_now_shows_friendly_error_when_unavailable(monkeypatch):
    from app import collectors
    monkeypatch.setattr(collectors.shutil, "which", lambda name: None)
    at = AppTest.from_file(APP, default_timeout=60).run()
    at.radio[0].set_value("Scan now").run()
    at.button(key="scan_button").click().run()
    assert not at.exception and "No supported Wi-Fi scanner" in at.error[0].value
