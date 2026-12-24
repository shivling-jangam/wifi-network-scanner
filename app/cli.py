"""Command line: python -m app.cli [--own SSID ...] [--file FILE --format csv|nmcli|system_profiler]"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from app.analyzer import analyze, network_keys, redact_bssids
from app.collectors import ScanUnavailable, scan
from app.parsers import MAX_TEXT_BYTES, parse_csv, parse_nmcli, parse_system_profiler

PARSERS = {"csv": parse_csv, "nmcli": parse_nmcli, "system_profiler": parse_system_profiler}
SOURCE_PARSER = {"macos": "system_profiler", "nmcli": "nmcli"}


def build_report(text: str, fmt: str, own=None, source=None) -> dict:
    networks, notes = PARSERS[fmt](text)
    report = analyze(networks, own, notes, source or fmt)
    report["scanned_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return report


def load_baseline(path) -> set[str]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8")[:1_000_000])
        return {k for k in data["keys"] if isinstance(k, str)}
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("Baseline file is missing or not valid.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Passive review of nearby Wi-Fi networks (reads OS scan results only).",
                                     allow_abbrev=False)
    parser.add_argument("--own", action="append", default=[], help="name of a network you own (repeatable)")
    parser.add_argument("--file")
    parser.add_argument("--format", choices=sorted(PARSERS), help="format of --file")
    parser.add_argument("--hide-bssid", action="store_true", help="mask BSSIDs in the output")
    parser.add_argument("--save-baseline")
    parser.add_argument("--compare")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.file:
            if not args.format:
                parser.error("--format is required with --file")
            path = Path(args.file)
            if not path.is_file():
                raise ScanUnavailable("Input file not found.")
            text, source, fmt = path.read_text(encoding="utf-8", errors="replace")[:MAX_TEXT_BYTES], "file", args.format
        else:
            source, text = scan()
            fmt = SOURCE_PARSER[source]
        report = build_report(text, fmt, args.own, source)
        diff = None
        if args.compare:
            old = load_baseline(args.compare)
            current = network_keys(report)
            diff = {"new": sorted(current - old), "gone": sorted(old - current)}
        if args.save_baseline:
            Path(args.save_baseline).write_text(json.dumps(
                {"created": report["scanned_at"], "keys": sorted(network_keys(report))}, indent=2), encoding="utf-8")
    except (ScanUnavailable, ValueError) as error:
        print(f"Error: {error}")
        return 1
    if args.hide_bssid:
        report = redact_bssids(report)

    if args.json:
        print(json.dumps({**report, "baseline_diff": diff}, indent=2))
        return 0
    s = report["summary"]
    print(f"Networks: {s['networks']}  Security: {s['by_security']}  Bands: {s['by_band']}")
    print(f"Findings: {s['findings']} {s['by_severity']}  Suggested 2.4 GHz channel: {s['recommended_24ghz_channel']}")
    for f in report["findings"]:
        print(f"[{f['severity'].upper():6}] {f['id']}: {f['subject']}")
    for note in report["notes"]:
        print("Note:", note)
    if diff:
        print(f"Since baseline: {len(diff['new'])} new, {len(diff['gone'])} gone")
        for key in diff["new"]:
            print("  NEW", key)
    print(report["interpretation"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
