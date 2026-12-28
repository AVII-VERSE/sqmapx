# SQMAPX

![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-active-brightgreen)

Lightweight async web security scanner built with Python for authorized testing and research.

> **Legal Disclaimer:** SQMAPX is intended strictly for authorized security testing, educational research, and systems you own or have explicit written permission to assess. Unauthorized use against third-party systems is illegal. See [SECURITY.md](SECURITY.md) for details.

---

## Overview

SQMAPX provides a modular, asynchronous scanning workflow powered by `httpx`, `Typer`, `Rich`, and `BeautifulSoup`. It supports both scripted CLI runs and an interactive menu-driven mode with customizable authentication headers and cookies, plus structured JSON and styled HTML reporting.

### Capabilities

- **SQL Injection (SQLi)** — error-based, boolean/union, and time-based detection with DBMS fingerprinting and blind data extraction (boolean and time-based)
- **Cross-Site Scripting (XSS)** — reflected payload checks with basic encoding and context detection
- **Command Injection** — output-based and timing-based checks
- **SSRF** — internal/local target output markers and timing probes
- **Path Traversal** — multi-depth traversal checks with encoding variants
- **Crawling & WAF Evasion** — same-host crawler for links/forms and encoding/case-swap payload variants
- **Reporting** — Rich terminal tables, JSON export, and standalone dark-mode HTML reports

---

## Project Structure

```text
sqmapx/
├── main.py                      # CLI entrypoint (Typer)
├── test_target.py               # Local intentionally vulnerable Flask lab
├── requirements.txt             # Python dependencies
└── sqmapx/
    ├── config/
    │   └── settings.yaml        # HTTP & scanner settings
    ├── payloads/
    │   └── payloads.yaml        # SQLi payloads & DB error signatures
    ├── core/
    │   ├── scanner.py           # Scan orchestrator
    │   ├── requester.py         # Async httpx client wrapper
    │   ├── crawler.py           # Same-host link & form crawler
    │   ├── parser.py            # Query param & form parser
    │   ├── detector.py          # SQLi detector
    │   ├── extractor.py         # Boolean-blind SQLi extractor
    │   ├── time_extractor.py    # Time-based SQLi extractor
    │   ├── dbms.py              # Per-DBMS SQL expression builders
    │   ├── waf.py               # WAF block detection & payload encoder
    │   ├── xss_detector.py      # Reflected XSS detector
    │   ├── cmd_detector.py      # Command injection detector
    │   ├── ssrf_detector.py     # SSRF detector
    │   ├── path_detector.py     # Path traversal detector
    │   ├── reporter.py          # HTML report generator
    │   └── interactive.py       # Interactive menu mode
    └── utils/
        ├── comparator.py        # Response similarity & length delta
        └── logger.py            # Loguru configuration
```

---

## Installation

```bash
git clone https://github.com/AVII-VERSE/sqmapx.git
cd sqmapx
python -m venv venv

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1

# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt
```

To run the local practice lab (`test_target.py`), install Flask as well:

```bash
pip install flask
```

---

## Usage

Run all commands from the repository root directory.

### CLI Mode

```bash
# Basic SQLi scan
python main.py "http://127.0.0.1:8000/artists.php?artist=1"

# Multi-module scan with crawling and HTML report
python main.py "http://127.0.0.1:8000/" --crawl --scan sqli,xss,cmd,ssrf,path -o report.html

# Verbose JSON output
python main.py "http://127.0.0.1:8000/blind.php?artist=1" -v -o report.json

# Blind SQLi data extraction
python main.py "http://127.0.0.1:8000/blind.php?artist=1" --extract tables
python main.py "http://127.0.0.1:8000/blind.php?artist=1" --extract columns -t users
python main.py "http://127.0.0.1:8000/blind.php?artist=1" --extract data -t users -c password

# Time-based extraction
python main.py "http://127.0.0.1:8000/sleep.php?artist=1" --extract version --time
```

### Interactive Mode

Launch the guided menu (also supports setting session cookies and custom headers):

```bash
python main.py --interactive
```

### CLI Options

| Flag | Description |
| --- | --- |
| `URL` | Target URL (not required with `--interactive`) |
| `--scan` | Comma-separated scan types: `sqli,xss,cmd,ssrf,path` (default: `sqli`) |
| `--crawl` | Crawl target site for additional URLs and forms |
| `--extract` | Extraction target: `version`, `user`, `dbs`, `tables`, `columns`, `data` |
| `-t`, `--table` | Table name for `columns` or `data` extraction |
| `-c`, `--column` | Column name for `data` extraction |
| `--time` | Use time-based blind extraction |
| `-o`, `--output` | Save results to `.html` or `.json` file |
| `-v`, `--verbose` | Enable debug logging |
| `-i`, `--interactive` | Launch interactive menu mode |

---

## Configuration

HTTP and scanner defaults live in [`sqmapx/config/settings.yaml`](sqmapx/config/settings.yaml):

```yaml
http:
  timeout: 15
  max_redirects: 5
  verify_ssl: false
  user_agents:
    - "..."
scanner:
  concurrency: 10
  delay: 0.3
  max_retries: 3
  error_threshold: 2.0
```

SQLi payloads and DBMS error signatures can be extended in [`sqmapx/payloads/payloads.yaml`](sqmapx/payloads/payloads.yaml).

---

## Local Testing Lab

`test_target.py` starts a local Flask + SQLite app bound to `127.0.0.1:8000` with intentionally vulnerable endpoints (`/artists.php`, `/blind.php`, `/sleep.php`, `/xss.php`, `/cmd.php`, `/ssrf.php`, `/lfi.php`) for safe testing:

```bash
python test_target.py
```

> Never expose `test_target.py` to a public network interface.

---

## Contributing

Contributions, bug reports, and improvements are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

This project is licensed under the [MIT License](LICENSE).
