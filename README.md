# SQMAPX

[![CI](https://github.com/AVII-VERSE/sqmapx/actions/workflows/ci.yml/badge.svg)](https://github.com/AVII-VERSE/sqmapx/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.1.0-blue)](https://github.com/AVII-VERSE/sqmapx/releases/tag/v0.1.0)
![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

**Lightweight async web security scanner built with Python for authorized testing and research.**

> **Legal Disclaimer:** SQMAPX is intended strictly for authorized security testing, educational research, and systems you own or have explicit written permission to assess. Unauthorized use against third-party systems is illegal. See [SECURITY.md](SECURITY.md) for details.

---

## Demo

### Terminal Output (live scan against local lab)

![SQMAPX Terminal Demo](assets/demo-terminal.svg)

### HTML Report Preview

![SQMAPX HTML Report Preview](assets/report-preview.png)

---

## Why SQMAPX?

SQMAPX is **not** meant to replace battle-tested tools like `sqlmap`. Instead, it is built as a **compact, readable, hackable async Python scanner** paired with a **built-in local vulnerable lab** — ideal for:

- **Learning** how web vulnerability detection, blind binary-search extraction, and WAF-evasion encoding work under the hood
- **CTFs & quick prototyping** where you want a clean codebase you can modify in minutes
- **Safe hands-on practice** right out of the box using `test_target.py` or `docker compose up`

### Capabilities

- **SQL Injection (SQLi)** — error-based, boolean/union, time-based, and stacked payload checks with blind extraction (`version`, `user`, `dbs`, `tables`, `columns`, `data`)
- **Cross-Site Scripting (XSS)** — reflected payload checks with surrounding-markup context detection
- **Command Injection** — output-based (baseline & word-boundary checked) and timing-based checks
- **SSRF** — internal/local response markers (reflection-scrubbed) and timing probes
- **Path Traversal** — multi-depth traversal checks with encoding variants
- **Crawling & WAF Evasion** — same-host crawler preserving `GET`/`POST` forms, plus evasion variants gated behind actual WAF blocks
- **Reporting** — Rich terminal tables, UTF-8 JSON export, and standalone dark-mode HTML reports

---

## Installation

### Option 1: Install via `pip` (recommended)

```bash
pip install "git+https://github.com/AVII-VERSE/sqmapx.git"
sqmapx --help
```

### Option 2: Clone for development & local lab

```bash
git clone https://github.com/AVII-VERSE/sqmapx.git
cd sqmapx
python -m venv venv

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1

# Linux / macOS
source venv/bin/activate

pip install -e ".[lab]"
```

### Option 3: One-Command Docker Demo

Starts the local vulnerable lab (`test_target.py`) and automatically runs a full scan against it, writing the report to `./output/report.html`:

```bash
docker compose up --build --abort-on-container-exit
```

---

## Usage

### CLI Mode

```bash
# Basic SQLi scan
sqmapx "http://127.0.0.1:8000/artists.php?artist=1"

# Multi-module scan with crawling and HTML report
sqmapx "http://127.0.0.1:8000/" --crawl --scan sqli,xss,cmd,ssrf,path -o report.html

# Verbose JSON output
sqmapx "http://127.0.0.1:8000/blind.php?artist=1" -v -o report.json

# Blind SQLi data extraction
sqmapx "http://127.0.0.1:8000/blind.php?artist=1" --extract tables
sqmapx "http://127.0.0.1:8000/blind.php?artist=1" --extract columns -t users
sqmapx "http://127.0.0.1:8000/blind.php?artist=1" --extract data -t users -c password

# Time-based extraction
sqmapx "http://127.0.0.1:8000/sleep.php?artist=1" --extract version --time
```

*(You can also run `python main.py ...` directly without installing.)*

### Interactive Mode

Launch the guided menu (supports session cookies and custom headers):

```bash
sqmapx --interactive
```

### CLI Options

| Flag | Description |
| --- | --- |
| `URL` | Target URL (not required with `--interactive`) |
| `--scan` | Comma-separated scan types: `sqli,xss,cmd,ssrf,path` (default: `sqli`) |
| `--crawl` | Crawl target site for additional URLs and `GET`/`POST` forms |
| `--extract` | Extraction target: `version`, `user`, `dbs`, `tables`, `columns`, `data` |
| `-t`, `--table` | Table name for `columns` or `data` extraction |
| `-c`, `--column` | Column name for `data` extraction |
| `--time` | Use time-based blind extraction |
| `-o`, `--output` | Save results to `.html` or `.json` file |
| `-v`, `--verbose` | Enable debug logging |
| `-i`, `--interactive` | Launch interactive menu mode |

---

## Project Structure

```text
sqmapx/
├── main.py                      # CLI entrypoint (Typer)
├── pyproject.toml               # PEP 621 packaging & console script
├── Dockerfile                   # Container image for scanner + lab
├── docker-compose.yml           # One-command lab + scan demo
├── test_target.py               # Local intentionally vulnerable Flask lab
├── assets/                      # README demo visuals
├── tests/
│   └── test_sqmapx.py           # Unit test suite
└── sqmapx/
    ├── config/settings.yaml     # HTTP & scanner settings
    ├── payloads/payloads.yaml   # SQLi payloads & DB error signatures
    ├── core/                    # Scanner, crawler, detectors, extractors, reporter
    └── utils/                   # Comparator & logging helpers
```

---

## Local Testing Lab & Tests

Run the local vulnerable lab (binds strictly to `127.0.0.1:8000` by default):

```bash
python test_target.py
```

Run the unit test suite:

```bash
python -m unittest discover -s tests -v
```

> Never expose `test_target.py` to a public network interface.

---

## Contributing

Contributions, bug reports, and ideas are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

This project is licensed under the [MIT License](LICENSE).
