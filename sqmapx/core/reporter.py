import html as _html
from datetime import datetime
from typing import List, Dict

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
  <h1>SQMAPX — SQL Injection Scan Report</h1>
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
    SQMAPX · Automated SQL injection scanner · Use only on systems you own or have permission to test.
  </div>
</div>
</body>
</html>
"""

def _badge(finding: dict) -> str:
    t = finding.get("type", "")
    if "error" in t:
        cls, label = "b-error", "error-based"
    elif "time" in t:
        cls, label = "b-time", "time-based"
    elif "boolean" in t:
        cls, label = "b-bool", "boolean/union"
    else:
        cls, label = "b-bool", t or "unknown"
    b = f'<span class="badge {cls}">{label}</span>'
    if finding.get("waf_bypass"):
        b += ' <span class="badge b-waf">waf bypass</span>'
    return b

def _detail(finding: dict) -> str:
    bits = []
    if finding.get("db"):
        bits.append(f"DB: <code>{_html.escape(str(finding['db']))}</code>")
    if finding.get("signature"):
        bits.append(f"Signature: <code>{_html.escape(str(finding['signature']))}</code>")
    if finding.get("delay"):
        bits.append(f"Delay: <code>{finding['delay']:.2f}s</code>")
    if finding.get("similarity"):
        bits.append(f"Similarity: <code>{finding['similarity']:.3f}</code>")
    if finding.get("length_delta"):
        bits.append(f"Length Δ: <code>{finding['length_delta']:.3f}</code>")
    return "<br>".join(bits) or "—"

def _findings_block(findings: List[Dict]) -> str:
    if not findings:
        return '<div class="empty">No findings recorded.</div>'
    rows = []
    for f in findings:
        rows.append(
            "<tr>"
            f"<td><code>{_html.escape(str(f.get('param','')))}</code></td>"
            f"<td>{_badge(f)}</td>"
            f"<td>{_html.escape(str(f.get('db') or '—'))}</td>"
            f"<td><code>{_html.escape(str(f.get('payload',''))[:120])}</code></td>"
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
    items = "".join(f'<div class="extracted">{_html.escape(line)}</div>' for line in extracted)
    return items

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