# Vulnerability Scanner

A tool that identifies, evaluates, and reports security vulnerabilities in
systems, networks, and web applications — built with Python, Nmap, and the
NVD (National Vulnerability Database) API.

> **Only scan systems and networks you own or have explicit written
> authorization to test.** Scanning systems without permission may be
> illegal in your jurisdiction.

## Features

- Host discovery and port scanning (via Nmap)
- Service and version detection
- Automatic CVE lookup against the live NVD database
- Risk rating: Critical / High / Medium / Low / Info (CVSS-based)
- Remediation guidance per finding
- Reports in CSV, HTML, and PDF
- Both a CLI and a desktop GUI (Tkinter)

## Requirements

- Python 3.10+
- [Nmap](https://nmap.org/download.html) installed and on your PATH
  - Debian/Ubuntu: `sudo apt-get install nmap`
  - macOS: `brew install nmap`
  - Windows: install from nmap.org
- (Optional) A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key)
  to raise the CVE lookup rate limit from ~5/30s to ~50/30s

## Setup

```bash
pip install -r requirements.txt
```

## Usage

### GUI

```bash
python main.py gui
```

Enter a target (IP, hostname, or CIDR range), optionally set a port range
and NVD API key, then click **Run Scan**. Click any row to see remediation
steps. Use **Export Report** to save as HTML, CSV, or PDF.

### CLI

```bash
# Basic scan with CVE lookups against the NVD API
python main.py cli --target 192.168.1.10

# Scan a subnet, specific ports, skip CVE lookups (faster, offline)
python main.py cli --target 192.168.1.0/24 --ports 1-1024 --no-cve

# Full scan with a report
python main.py cli --target scanme.nmap.org --report scan.html --format html

# Use an NVD API key for faster CVE lookups
python main.py cli --target 192.168.1.10 --nvd-api-key YOUR_KEY_HERE
```

Full option list: `python main.py cli --help`

### As a library

```python
from vulnscanner.engine import run_full_scan
from vulnscanner.report import generate

result = run_full_scan(target="192.168.1.10", ports="1-1024")
print(result.summary.as_dict())
generate(result, "report.html", "html")
```

## Project layout

```
vulnscanner/
  __init__.py
  scanner.py       # Nmap wrapper: host/port/service discovery
  cve_lookup.py     # NVD REST API client
  risk.py            # CVSS score -> severity band mapping
  remediation.py      # Keyword-based remediation guidance
  engine.py             # Orchestrates scan -> CVE lookup -> scoring -> remediation
  report.py               # CSV / HTML / PDF report generation
  cli.py                    # argparse CLI
  gui.py                      # Tkinter GUI
main.py                        # Entry point (gui | cli)
requirements.txt
```

## Building a standalone executable (no Python required to run it)

For sharing with someone who doesn't have Python installed, you can bundle
the GUI into a single executable with PyInstaller. **This must be built on
the same OS you want to run it on** (a Windows .exe has to be built on
Windows, etc. — PyInstaller does not cross-compile).

**Windows:**
1. Install Python 3.10+ from python.org (check "Add python.exe to PATH")
2. Double-click `build_windows.bat` (or run it from Command Prompt)
3. Find the result at `dist\VulnScanner.exe`

**macOS / Linux:**
```bash
chmod +x build_mac_linux.sh
./build_mac_linux.sh
```
Result at `dist/VulnScanner`.

The person running the `.exe` still needs **Nmap** installed separately
(it's a system-level network tool, not something that bundles into a
Python executable) — point them to https://nmap.org/download.html.
CVE lookups still need an internet connection to reach the NVD API.

## Notes

- Nmap SYN scans (`-sS`) require root/administrator privileges. The default
  `-sV` (service/version detection) works without elevated privileges.
- The public NVD API is rate-limited without an API key
  (~5 requests per 30 seconds), so scans with many open ports and CVE
  lookups enabled can take a while. Use `--no-cve` for a fast inventory-only
  scan, or get a free API key to speed lookups up.
