# Contributing to SQMAPX

Thank you for considering contributing to **SQMAPX**.

## Guidelines

1. **Authorized use only** — keep all examples, payloads, and test harnesses safe for local or explicitly authorized environments.
2. **Branching** — create a descriptive branch from `main` for each change (e.g., `fix/waf-double-encoding`, `feat/post-form-support`).
3. **Commits** — write clear [Conventional Commit](https://www.conventionalcommits.org/) messages (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
4. **Testing** — verify changes against the local `test_target.py` lab (never against third-party sites without permission).
5. **Clean PRs** — do not commit generated reports (`report.html`, `report.json`), databases (`*.db`), virtual environments (`venv/`), or local secrets.

## Reporting Bugs & Ideas

Open an issue describing:
- What you ran and expected behavior
- Actual behavior or traceback
- Python version and OS
