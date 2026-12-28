# Security Policy

## Responsible Use

SQMAPX is built strictly for:
- Authorized penetration testing and security audits
- Educational research and local lab practice (`test_target.py`)
- Applications you own or have explicit written permission to test

Using this tool against systems without authorization is prohibited and may violate applicable laws.

## Local Test Harness Warning

`test_target.py` contains **intentionally vulnerable** endpoints (SQL injection, XSS, command injection, SSRF, and path traversal). Keep it bound strictly to `127.0.0.1` and never expose it on a public network.

## Reporting a Vulnerability

If you discover a security issue in SQMAPX itself (for example, unsafe handling in report generation or configuration parsing), please open a private report or GitHub Security Advisory on [AVII-VERSE/sqmapx](https://github.com/AVII-VERSE/sqmapx) rather than posting exploit details publicly.
