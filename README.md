# Wi-Fi Network Scanner

[![Wi-Fi Network Scanner CI](https://github.com/shivling-jangam/wifi-network-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/shivling-jangam/wifi-network-scanner/actions/workflows/ci.yml)


A defensive, **passive** portfolio project. It reads the list of nearby Wi-Fi networks that your operating system has
already collected, and reviews it for weak or suspicious settings: open or WEP/WPA networks, a network name that appears
with different security types (a possible "evil twin"), weak signal, crowded channels, and unknown new networks since a
baseline. Its strongest findings apply only to networks **you name as your own**; everything else is informational.

**What it does not do:** it never sends or captures Wi-Fi frames, uses monitor mode, joins any network, tests or cracks
passwords, or probes devices. It only parses text from `system_profiler` (macOS), `nmcli` (Linux) or a file you provide.

## Live Demo

[Open the Wi-Fi Network Scanner dashboard](https://wifi-network-scanner-jetopgsosjf3jnkfpufart.streamlit.app)

## Dashboard Screenshot

![Wi-Fi Network Scanner dashboard using synthetic sample data](docs/images/wifi-scanner-dashboard.png)

## Architecture
```text
system_profiler / nmcli / saved file -> parsers (sanitised network records) -> analyzer (rules) -> CLI / Streamlit dashboard
```
Network names come from the air and are treated as untrusted: control characters are stripped and lengths capped before
anything is printed, stored or shown.

## Setup (macOS)
```bash
brew install python@3.12
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
```

## Run
```bash
python -m app.cli --own "MyHomeWiFi"                         # scan now (macOS or Linux with NetworkManager)
python -m app.cli --own "MyHomeWiFi" --hide-bssid            # mask BSSIDs before sharing a screenshot
python -m app.cli --save-baseline data/known.json            # remember the networks around you today
python -m app.cli --compare data/known.json                  # later: which networks are new or gone?
python -m app.cli --file sample_data/sample_scan.csv --format csv --own HomeNet    # analyse a file
python -m streamlit run dashboard/app.py                     # dashboard (starts with a synthetic demo report)
```
File formats: `csv` (columns `ssid,bssid,channel,band,signal_dbm,security`), `nmcli` (output of
`nmcli -t -f SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY dev wifi list`) and `system_profiler` (JSON from
`system_profiler SPAirPortDataType -json`). On macOS the first live scan can take 10-20 seconds.
Since macOS 14 network names may show as redacted unless your terminal is allowed to use **Location Services**
(System Settings > Privacy & Security > Location Services).

## Findings
| Severity | Examples |
|---|---|
| high | Your network is open or WEP; your network name is also advertised as an open network (possible evil twin) |
| medium | Your network uses WPA1 or mixed WPA/WPA2; the same name with different security types elsewhere |
| low | Weak signal, crowded channel (with a suggested 2.4 GHz channel from 1, 6, 11) |
| info | Open or WEP networks nearby, WPA2/WPA3 transition mode, mesh access points, hidden or redacted names |

## Privacy
Nearby network names and BSSIDs can reveal where you are. Reports stay on your computer; use `--hide-bssid` (default in the
dashboard) before sharing screenshots or committing reports.

## Limitations
- The macOS parser follows the `system_profiler` layout I know; **Apple changes it between versions and I could not test it on a real Mac.** If no networks are found, the tool says so and shows the top-level keys it saw. The CSV and nmcli paths are the reliable fallbacks.
- `system_profiler` gives no BSSID, so duplicate-name checks rely on separate entries with the same name; `nmcli` and CSV include BSSIDs.
- Security type is what an access point advertises. It says nothing about password strength.
- Signal from `nmcli` is estimated from a percentage and marked as such. Scan results may be cached or incomplete.
- A duplicate name is not proof of an attack (mesh systems and extenders do this).
- No WPS, firmware, router-admin or client-device checks. No detection rates are claimed.
- Verified on Linux with Python 3.12 using synthetic fixtures only.

## Future improvements
CoreWLAN integration for BSSIDs on macOS, vendor lookup from the BSSID prefix, scheduled scans with notifications, a labelled corpus of real scan outputs.


## Author

**Shivling Jangam**  
Cybersecurity Student | Aspiring SOC Analyst L1

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Profile](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
- Portfolio: [Visit Portfolio](https://shivling-jangam.lovable.app)
