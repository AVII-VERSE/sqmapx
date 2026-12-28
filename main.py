import asyncio
import typer
from rich.console import Console
from sqmapx.core.scanner import Scanner
from sqmapx.core.reporter import render_results, save_report
from sqmapx.core.interactive import InteractiveMode
from sqmapx.utils.logger import setup_logger

app = typer.Typer(help="SQMAPX - Advanced Vulnerability Scanner")
console = Console(emoji=False)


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
    scan_types_opt: str = typer.Option("sqli", "--scan", help="Comma-separated: sqli,xss,cmd,ssrf,path"),
    interactive: bool = typer.Option(False, "--interactive", "-i", help="Launch interactive menu mode"),
):
    if interactive:
        asyncio.run(InteractiveMode().run())
        return
    if not url:
        typer.echo("Error: URL is required unless --interactive is set")
        raise typer.Exit(code=2)

    setup_logger(verbose)
    scan_types = [s.strip().lower() for s in scan_types_opt.split(",") if s.strip()]
    console.rule("[bold cyan]SQMAPX Scanning")
    console.print(f"[dim]Target:[/] {url}")
    console.print(f"[dim]Scan types:[/] {', '.join(scan_types)}")

    scanner = Scanner(url, verbose, extract, table, column, crawl, time_based, scan_types)
    findings, extracted, xss_findings, cmd_findings, ssrf_findings, path_findings = asyncio.run(scanner.run())

    render_results(console, findings, extracted, xss_findings, cmd_findings, ssrf_findings, path_findings)
    save_report(console, output, url, findings, extracted, xss_findings, cmd_findings, ssrf_findings, path_findings)


if __name__ == "__main__":
    app()
