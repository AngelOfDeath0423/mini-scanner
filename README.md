# MiniScanner (Python)

MiniScanner is a beginner-friendly security tool that performs:
- TCP port scanning
- Basic service fingerprinting (banner grabbing)
- Simple risk flags (severity + recommendations)
- JSON + TXT report generation
- Optional Flask dashboard (Web UI)

> For learning and lab environments only.

## Features
- Multithreaded scanning (faster than sequential scans)
- HTTP banner extraction (status + Server header)
- Findings with severity: High / Medium / Low / Info
- Exports:
  - `--out report.json`
  - `--txt report.txt`
- Web dashboard via Flask (`app.py`)

## Setup (Kali / Linux)

```bash
git clone <YOUR_REPO_URL>
cd mini-scanner
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
