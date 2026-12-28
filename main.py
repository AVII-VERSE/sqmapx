import typer, asyncio, json
from rich.console import Console
from rich.table import Table
from sqmapx.core.scanner import Scanner
from sqmapx.utils.logger import setup_logger
from sqmapx.core.reporter import write_html_report
from sqmapx.core.interactive import InteractiveMode

app = typer.Typer(help="SQMAPX - Advanced Vulnerability Scanner")
console = Console()

@app.command()
def scan(
    url: str = typer.Argument(None, help="Target URL (ignored in --interactive)"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    output: str = typer.Option(None, "--output", "-o"),
    extract: str = typer.Option(None, "--extract",
        help="version|user|dbs|tables|columns|data"),
    table: str = typer.Option(None, "--table", "-t", help="Table for columns/data"),
    column: str = typer.Option(None, "--column", "-c", help="Column for data"),
    crawl: bool = typer.Option(False, "--crawl", help="Crawl target for URLs and forms"),
    time_based: bool = typer.Option(False, "--time", help="Use time-based extraction"),
    scan: str = typer.Option("sqli", "--scan", help="Comma-separated: sqli,xss,cmd,ssrf,path"),
    interactive: bool = typer.Option(False, "--interactive", "-i", help="Launch interactive menu mode"),
):
    if interactive:
        asyncio.run(InteractiveMode().run())
        return
    if not url:
        typer.echo("Error: URL is required unless --interactive is set")
        raise typer.Exit(code=2)

    setup_logger(verbose)
    scan_types = [s.strip().lower() for s in scan.split(",") if s.strip()]
    console.rule("[bold cyan]SQMAPX Scanning")
    console.print(f"[dim]Target:[/] {url}")
    console.print(f"[dim]Scan types:[/] {', '.join(scan_types)}")

    scanner = Scanner(url, verbose, extract, table, column, crawl, time_based, scan_types)
    findings, extracted, xss_findings, cmd_findings, ssrf_findings, path_findings = asyncio.run(scanner.run())

    if findings:
        table_v = Table(title="SQLi Findings", show_lines=True)
        for col in ("Param", "Type", "DB", "Payload", "Detail"):
            table_v.add_column(col)
        for f in findings:
            table_v.add_row(
                f.get("param", ""), f.get("type", ""), f.get("db", "-"),
                f["payload"][:40],
                str({k: round(v, 3) if isinstance(v, float) else v
                     for k, v in f.items()
                     if k not in ("param","type","db","payload")})
            )
        console.print(table_v)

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

    if not (findings or xss_findings or cmd_findings or ssrf_findings or path_findings):
        console.print("[bold red]No findings.[/]")

    if extracted:
        console.rule("[bold green]Extracted")
        for line in extracted:
            console.print(f"  [green]{line}")

    if output:
        all_findings = findings + xss_findings + cmd_findings + ssrf_findings + path_findings
        if output.lower().endswith(".html"):
            write_html_report(output, url, all_findings, extracted)
            console.print(f"[green]HTML report -> {output}")
        else:
            with open(output, "w") as f:
                json.dump({
                    "sqli": findings, "xss": xss_findings,
                    "cmd": cmd_findings, "ssrf": ssrf_findings,
                    "path": path_findings, "extracted": extracted
                }, f, indent=2)
            console.print(f"[green]JSON saved -> {output}")

if __name__ == "__main__":
    app()