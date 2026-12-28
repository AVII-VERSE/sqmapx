import html as _html
import json
from datetime import datetime
from typing import List, Dict, Optional
from rich.console import Console
from rich.table import Table

TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SQMAPX Report — {target}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{
    font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
    margin: 0; padding: 40px; background: #0f1419; color: #e6edf3;
  }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  h1 {{ color: #58a6ff; margin: 0 0 8px 0; font-size: 28px; }}
  .meta {{ color: #8b949e; font-size: 13px; margin-bottom: 32px; }}
  .meta strong {{ color: #c9d1d9; }}
  h2 {{ color: #79c0ff; margin: 32px 0 12px; font-size: 20px;
       border-bottom: 1px solid #30363d; padding-bottom: 6px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px;
           background: #161b22; border-radius: 8px; overflow: hidden; }}
  th {{ background: #21262d; padding: 12px 14px; text-align: left;
       font-size: 13px; color: #79c0ff; text-transform: uppercase; letter-spacing: 0.5px; }}
  td {{ padding: 12px 14px; border-top: 1px solid #30363d; font-size: 14px;
       vertical-align: top; word-break: break-word; }}
  tr:hover td {{ background: #1c2128; }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 12px;
           font-size: 11px; font-weight: 600; text-transform: uppercase; }}
  .b-error {{ background: #5a1e1e; color: #ff7b72; }}
  .b-time {{ background: #5a3e1e; color: #f0b72f; }}
  .b-bool {{ background: #1e3a5a; color: #79c0ff; }}
  .b-xss {{ background: #4a3518; color: #ffa657; }}
  .b-cmd {{ background: #5a1e2e; color: #ff7b9c; }}
  .b-ssrf {{ background: #1e424a; color: #56d4dd; }}
  .b-path {{ background: #3b2a5a; color: #d2a8ff; }}
  .b-waf {{ background: #4a1e5a; color: #d2a8ff; }}
  code {{ background: #161b22; padding: 2px 6px; border-radius: 4px;
         font-family: "SF Mono", Consolas, monospace; font-size: 13px;
         color: #ffa657; }}
  .extracted {{ background: #12261a; border-left: 4px solid #3fb950;
               padding: 12px 16px; margin: 8px 0; border-radius: 4px;
               font-family: monospace; font-size: 14px; color: #7ee787; }}
  .empty {{ color: #8b949e; font-style: italic; padding: 16px;
           text-align: center; background: #161b22; border-radius: 8px; }}
  .footer {{ margin-top: 40px; color: #6e7681; font-size: 12px;
            text-align: center; padding-top: 20px;
            border-top: 1px solid #30363d; }}
</style>
</head>
<body>
<div class="container">
  <h1>SQMAPX — Vulnerability Scan Report</h1>
  <div class="meta">
    <strong>Target:</strong> {target}<br>
    <strong>Generated:</strong> {timestamp}<br>
    <strong>Findings:</strong> {finding_count} · <strong>Extracted items:</strong> {extracted_count}
  </div>

  <h2>Findings</h2>
  {findings_block}

  <h2>Extracted Data</h2>
  {extracted_block}

  <div class="footer">
    SQMAPX · Automated web security scanner · Use only on systems you own or have permission to test.
  </div>
</div>
</body>
</html>
"""


def _badge(finding: dict) -> str:
    t = str(finding.get("type", ""))
    if "error" in t:
        cls, label = "b-error", "error-based"
    elif "time" in t:
        cls, label = "b-time", "time-based"
    elif "boolean" in t:
        cls, label = "b-bool", "boolean/union"
    elif t == "xss":
        cls, label = "b-xss", "xss"
    elif t == "cmd-injection":
        cls, label = "b-cmd", "cmd-injection"
    elif t == "ssrf":
        cls, label = "b-ssrf", "ssrf"
    elif t == "path-traversal":
        cls, label = "b-path", "path-traversal"
    else:
        cls, label = "b-bool", t or "unknown"
    b = f'<span class="badge {cls}">{_html.escape(label)}</span>'
    if finding.get("waf_bypass"):
        b += ' <span class="badge b-waf">waf bypass</span>'
    return b


def _detail(finding: dict) -> str:
    bits = []
    if finding.get("db"):
        bits.append(f"DB: <code>{_html.escape(str(finding['db']))}</code>")
    if finding.get("signature"):
        bits.append(f"Signature: <code>{_html.escape(str(finding['signature']))}</code>")
    if finding.get("detection"):
        bits.append(f"Detection: <code>{_html.escape(str(finding['detection']))}</code>")
    if finding.get("context"):
        bits.append(f"Context: <code>{_html.escape(str(finding['context']))}</code>")
    if finding.get("marker"):
        bits.append(f"Marker: <code>{_html.escape(str(finding['marker']))}</code>")
    if finding.get("file"):
        bits.append(f"File: <code>{_html.escape(str(finding['file']))}</code>")
    if finding.get("delay") is not None:
        bits.append(f"Delay: <code>{finding['delay']:.2f}s</code>")
    if finding.get("similarity") is not None:
        bits.append(f"Similarity: <code>{finding['similarity']:.3f}</code>")
    if finding.get("length_delta") is not None:
        bits.append(f"Length Δ: <code>{finding['length_delta']:.3f}</code>")
    if finding.get("url"):
        method = finding.get("method", "GET")
        bits.append(f"Endpoint: <code>{_html.escape(str(method))} {_html.escape(str(finding['url']))}</code>")
    return "<br>".join(bits) or "—"


def _findings_block(findings: List[Dict]) -> str:
    if not findings:
        return '<div class="empty">No findings recorded.</div>'
    rows = []
    for f in findings:
        rows.append(
            "<tr>"
            f"<td><code>{_html.escape(str(f.get('param', '')))}</code></td>"
            f"<td>{_badge(f)}</td>"
            f"<td>{_html.escape(str(f.get('db') or '—'))}</td>"
            f"<td><code>{_html.escape(str(f.get('payload', ''))[:120])}</code></td>"
            f"<td>{_detail(f)}</td>"
            "</tr>"
        )
    return (
        "<table><thead><tr>"
        "<th>Parameter</th><th>Type</th><th>DB</th><th>Payload</th><th>Detail</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    )


def _extracted_block(extracted: List[str]) -> str:
    if not extracted:
        return '<div class="empty">No data extracted.</div>'
    return "".join(f'<div class="extracted">{_html.escape(line)}</div>' for line in extracted)


def write_html_report(path: str, target: str, findings: List[Dict],
                      extracted: List[str]) -> str:
    body = TEMPLATE.format(
        target=_html.escape(target),
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        finding_count=len(findings),
        extracted_count=len(extracted),
        findings_block=_findings_block(findings),
        extracted_block=_extracted_block(extracted),
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(body)
    return path


def render_results(console: Console, findings, extracted, xss_findings,
                   cmd_findings, ssrf_findings, path_findings):
    """Render all scan findings and extracted data as Rich tables."""
    if not (findings or xss_findings or cmd_findings or ssrf_findings or path_findings):
        console.print("[bold red]No findings.[/]")

    if findings:
        t = Table(title="SQLi Findings", show_lines=True)
        for col in ("Param", "Type", "DB", "Payload", "Detail"):
            t.add_column(col)
        for f in findings:
            t.add_row(
                f.get("param", ""), f.get("type", ""), f.get("db", "-"),
                f["payload"][:40],
                str({k: round(v, 3) if isinstance(v, float) else v
                     for k, v in f.items()
                     if k not in ("param", "type", "db", "payload")}),
            )
        console.print(t)

    if xss_findings:
        xt = Table(title="XSS Findings", show_lines=True)
        for col in ("Param", "Type", "Context", "Payload"):
            xt.add_column(col)
        for f in xss_findings:
            xt.add_row(f["param"], f["type"], f.get("context", "-"), f["payload"][:50])
        console.print(xt)

    if cmd_findings:
        ct = Table(title="Command Injection Findings", show_lines=True)
        for col in ("Param", "Type", "Detection", "Payload", "Detail"):
            ct.add_column(col)
        for f in cmd_findings:
            detail = f.get("marker") or (f"delay={f.get('delay')}s" if f.get("delay") else "-")
            ct.add_row(f["param"], f["type"], f.get("detection", "-"), f["payload"][:40], str(detail))
        console.print(ct)

    if ssrf_findings:
        st = Table(title="SSRF Findings", show_lines=True)
        for col in ("Param", "Type", "Detection", "Payload", "Detail"):
            st.add_column(col)
        for f in ssrf_findings:
            detail = f.get("marker") or (f"delay={f.get('delay')}s" if f.get("delay") else "-")
            st.add_row(f["param"], f["type"], f.get("detection", "-"), f["payload"][:40], str(detail))
        console.print(st)

    if path_findings:
        pt = Table(title="Path Traversal Findings", show_lines=True)
        for col in ("Param", "Type", "File", "Payload", "Marker"):
            pt.add_column(col)
        for f in path_findings:
            pt.add_row(f["param"], f["type"], f.get("file", "-"), f["payload"][:50], str(f.get("marker", "-")))
        console.print(pt)

    if extracted:
        console.rule("[bold green]Extracted")
        for line in extracted:
            console.print(f"  [green]{line}")


def save_report(console: Console, output: Optional[str], url: str,
                findings, extracted, xss_findings, cmd_findings,
                ssrf_findings, path_findings):
    """Save scan results to HTML or UTF-8 JSON."""
    if not output:
        return
    all_findings = findings + xss_findings + cmd_findings + ssrf_findings + path_findings
    if output.lower().endswith(".html"):
        write_html_report(output, url, all_findings, extracted)
        console.print(f"[green]HTML report -> {output}")
    else:
        with open(output, "w", encoding="utf-8") as f:
            json.dump({
                "sqli": findings,
                "xss": xss_findings,
                "cmd": cmd_findings,
                "ssrf": ssrf_findings,
                "path": path_findings,
                "extracted": extracted,
            }, f, indent=2)
        console.print(f"[green]JSON saved -> {output}")
