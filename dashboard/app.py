"""Streamlit dashboard: python -m streamlit run dashboard/app.py
Passive: it only reads scan results your operating system provides."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from app.analyzer import redact_bssids  # noqa: E402
from app.cli import SOURCE_PARSER, build_report  # noqa: E402
from app.collectors import ScanUnavailable, scan  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "sample_report.json"
MAX_BYTES = 1_000_000

st.set_page_config(page_title="Wi-Fi Network Scanner", layout="wide")
st.title("Wi-Fi Network Scanner")
st.caption("Passive review of nearby networks from your operating system's scan results. It sends and captures nothing, "
           "joins no network, and its strongest findings apply only to networks you list as your own.")

mode = st.radio("Mode", ["Sample report (synthetic)", "Scan now", "Analyze a saved file"], horizontal=True)
own_text = st.text_input("Your network name(s), comma separated", "HomeNet" if mode.startswith("Sample") else "", key="own")
hide = st.checkbox("Hide the last half of each BSSID (good for screenshots)", True, key="hide")
own = [x.strip() for x in own_text.split(",") if x.strip()]
report = None

if mode.startswith("Sample"):
    report = json.loads(SAMPLE.read_text(encoding="utf-8"))
    st.info("Synthetic demo data. Nothing here comes from your surroundings.")
elif mode == "Scan now":
    if st.button("Run scan", key="scan_button"):
        try:
            source, text = scan()
            st.session_state["report"] = build_report(text, SOURCE_PARSER[source], own, source)
        except ScanUnavailable as error:
            st.session_state.pop("report", None)
            st.error(str(error))
    report = st.session_state.get("report")
    if report is None:
        st.info("Click Run scan. On macOS the first scan can take 10-20 seconds.")
else:
    fmt = st.selectbox("File format", ["csv", "nmcli", "system_profiler"], key="fmt")
    upload = st.file_uploader("Scan file", key="upload")
    if upload is not None:
        if upload.size > MAX_BYTES:
            st.error("File is too large (limit 1 MB).")
        else:
            report = build_report(upload.getvalue().decode("utf-8", errors="replace"), fmt, own, "file")

if report:
    if hide:
        report = redact_bssids(report)
    s = report["summary"]
    cols = st.columns(4)
    cols[0].metric("Networks", s["networks"])
    cols[1].metric("Open", s["by_security"].get("open", 0))
    cols[2].metric("Findings", s["findings"])
    cols[3].metric("High / medium", f"{s['by_severity']['high']} / {s['by_severity']['medium']}")
    for note in report["notes"]:
        st.warning(note)

    st.subheader("Findings")
    if report["findings"]:
        st.dataframe(pd.DataFrame(report["findings"])[["severity", "id", "subject", "evidence"]],
                     width="stretch", hide_index=True)
        for f in report["findings"]:
            with st.expander(f"{f['severity']} - {f['id']} - {f['subject']}"):
                st.write(f["title"])
                st.write(f"**What to do:** {f['recommendation']}")
    else:
        st.success("No findings. This does not prove the networks are safe.")

    left, right = st.columns(2)
    left.subheader("Security types")
    left.bar_chart(pd.Series(s["by_security"], name="networks"))
    right.subheader("Channel usage")
    for band, usage in report["channel_usage"].items():
        right.caption(band)
        right.bar_chart(pd.Series({str(k): v for k, v in usage.items()}, name="networks"))
    if s["recommended_24ghz_channel"]:
        st.caption(f"Least crowded of channels 1, 6, 11 on 2.4 GHz: {s['recommended_24ghz_channel']}")

    st.subheader("Networks")
    st.dataframe(pd.DataFrame(report["networks"]).drop(columns=["raw_security", "signal_estimated"]),
                 width="stretch", hide_index=True)
    st.download_button("Download report (JSON)", json.dumps(report, indent=2), file_name="wifi-scan.json", key="download")
    st.caption(report["interpretation"])
