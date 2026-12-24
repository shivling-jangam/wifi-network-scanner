import json
from pathlib import Path

import pytest

from app import cli
from app.cli import main

DATA = Path(__file__).resolve().parents[1] / "sample_data"
CSV = str(DATA / "sample_scan.csv")


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_file_analysis_text_output(capsys):
    code, out, _ = run(capsys, "--file", CSV, "--format", "csv", "--own", "HomeNet")
    assert code == 0 and "ssid_security_mismatch" in out and "Networks: 11" in out and "cannot prove" in out


def test_json_output_and_bssid_hiding(capsys):
    code, out, _ = run(capsys, "--file", CSV, "--format", "csv", "--json", "--hide-bssid")
    data = json.loads(out)
    assert code == 0 and data["status"] == "completed" and "aa:bb:cc:11:22:33" not in out
    assert any(n["bssid"] == "aa:bb:cc:xx:xx:xx" for n in data["networks"])


def test_baseline_flow_detects_new_network(tmp_path, capsys):
    base = tmp_path / "base.json"
    assert run(capsys, "--file", CSV, "--format", "csv", "--save-baseline", str(base))[0] == 0
    code, out, _ = run(capsys, "--file", CSV, "--format", "csv", "--compare", str(base))
    assert code == 0 and "0 new, 0 gone" in out
    smaller = tmp_path / "smaller.csv"
    smaller.write_text("\n".join(Path(CSV).read_text().splitlines()[:5]) + "\n")
    code, out, _ = run(capsys, "--file", str(smaller), "--format", "csv", "--compare", str(base))
    assert "0 new, 7 gone" in out


def test_errors_are_clean(tmp_path, capsys):
    assert run(capsys, "--file", str(tmp_path / "missing.csv"), "--format", "csv")[0] == 1
    (tmp_path / "bad.json").write_text("{}")
    assert run(capsys, "--file", CSV, "--format", "csv", "--compare", str(tmp_path / "bad.json"))[0] == 1
    assert run(capsys, "--file", CSV, "--format", "csv", "--compare", str(tmp_path / "none.json"))[0] == 1
    with pytest.raises(SystemExit):
        main(["--file", CSV])  # --format required
    with pytest.raises(SystemExit):
        main(["--fil", CSV, "--format", "csv"])  # abbreviations are disabled


def test_live_scan_without_scanner_fails_cleanly(monkeypatch, capsys):
    monkeypatch.setattr(cli, "scan", lambda: (_ for _ in ()).throw(cli.ScanUnavailable("No supported Wi-Fi scanner found.")))
    code, out, _ = run(capsys)
    assert code == 1 and "No supported Wi-Fi scanner" in out


def test_system_profiler_file_roundtrip(tmp_path, capsys):
    from tests.test_parsers import PROFILER
    path = tmp_path / "sp.json"
    path.write_text(PROFILER)
    code, out, _ = run(capsys, "--file", str(path), "--format", "system_profiler", "--own", "HomeNet")
    assert code == 0 and "Networks: 4" in out and "ssids_redacted" in out
