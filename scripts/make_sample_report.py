"""Regenerate sample_data/sample_report.json from the synthetic CSV (own network: HomeNet)."""

import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))

from app.cli import build_report  # noqa: E402

report = build_report((root / "sample_data" / "sample_scan.csv").read_text(), "csv", ["HomeNet"], "synthetic-demo")
report["scanned_at"] = "2026-12-24T00:00:00+00:00"
(root / "sample_data" / "sample_report.json").write_text(json.dumps(report, indent=2) + "\n")
print(report["summary"])
