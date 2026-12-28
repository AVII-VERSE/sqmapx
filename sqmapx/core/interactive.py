from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from sqmapx.core.scanner import Scanner
from sqmapx.core.reporter import render_results, save_report
from sqmapx.utils.logger import setup_logger

console = Console(emoji=False)

MENU = """[bold cyan]SQMAPX Interactive Mode[/bold cyan]

  [green]1[/green]  Scan single URL
  [green]2[/green]  Crawl + scan entire site
  [green]3[/green]  Extract data from known vulnerable URL
  [green]4[/green]  Time-based extraction (slow, uses SLEEP)
  [green]5[/green]  Custom (all options manually)
  [green]6[/green]  Show current auth / headers
  [green]7[/green]  Exit
"""


class InteractiveMode:
    def __init__(self):
        self.auth_cookie = None
        self.auth_header = None
        self.verbose = False
        self.scan_types = ["sqli"]

    def _ask_output(self):
        out = Prompt.ask("Save report to file (leave blank for none)", default="")
        return out.strip() or None

    def _ask_verbose(self):
        return Confirm.ask("Verbose logging?", default=False)

    def _ask_scan_types(self):
        console.print("\n[bold]Bug types:[/]")
        console.print("  [green]1[/green] sqli")
        console.print("  [green]2[/green] xss")
        console.print("  [green]3[/green] cmd")
        console.print("  [green]4[/green] ssrf")
        console.print("  [green]5[/green] path")
        console.print("  [green]6[/green] all (sqli+xss+cmd+ssrf+path)")
        choice = Prompt.ask("Choose", choices=["1", "2", "3", "4", "5", "6"], default="6")
        mapping = {
            "1": ["sqli"],
            "2": ["xss"],
            "3": ["cmd"],
            "4": ["ssrf"],
            "5": ["path"],
            "6": ["sqli", "xss", "cmd", "ssrf", "path"],
        }
        return mapping[choice]

    async def _run_scanner(self, url, extract=None, table=None, column=None,
                           crawl=False, time_based=False, output=None):
        setup_logger(self.verbose)
        scanner = Scanner(url, self.verbose, extract, table, column, crawl,
                          time_based, self.scan_types)
        if self.auth_cookie:
            scanner.set_cookie(self.auth_cookie)
        if self.auth_header:
            scanner.set_header(self.auth_header)
        console.print(Panel.fit(f"[cyan]Target:[/] {url}", border_style="cyan"))
        (findings, extracted, xss_findings, cmd_findings,
         ssrf_findings, path_findings) = await scanner.run()

        render_results(console, findings, extracted, xss_findings, cmd_findings, ssrf_findings, path_findings)
        save_report(console, output, url, findings, extracted, xss_findings, cmd_findings, ssrf_findings, path_findings)

    def _ask_extract(self):
        console.print("\n[bold]Extract options:[/]")
        console.print("  [green]0[/green] just scan (no extract)")
        console.print("  [green]1[/green] version")
        console.print("  [green]2[/green] user")
        console.print("  [green]3[/green] dbs")
        console.print("  [green]4[/green] tables")
        console.print("  [green]5[/green] columns (needs table)")
        console.print("  [green]6[/green] data (needs table + column)")
        choice = Prompt.ask("Choose", choices=["0", "1", "2", "3", "4", "5", "6"], default="0")
        mapping = {
            "0": None, "1": "version", "2": "user", "3": "dbs",
            "4": "tables", "5": "columns", "6": "data",
        }
        extract = mapping[choice]
        table = column = None
        if extract in ("columns", "data"):
            table = Prompt.ask("Table name").strip()
        if extract == "data":
            column = Prompt.ask("Column name").strip()
        return extract, table, column

    async def run(self):
        console.rule("[bold cyan]SQMAPX — Interactive Mode[/bold cyan]")
        while True:
            console.print(MENU)
            choice = Prompt.ask("Select", choices=["1", "2", "3", "4", "5", "6", "7"], default="1")

            if choice == "7":
                console.print("[yellow]Bye.[/]")
                break

            if choice == "6":
                console.print(Panel.fit(
                    f"[cyan]Cookie:[/] {self.auth_cookie or '(none)'}\n"
                    f"[cyan]Header:[/] {self.auth_header or '(none)'}\n"
                    f"[cyan]Verbose:[/] {self.verbose}\n"
                    f"[cyan]Scan types:[/] {', '.join(self.scan_types)}", title="Current auth"))
                if Confirm.ask("Set cookie now?", default=False):
                    self.auth_cookie = Prompt.ask("Cookie string (name=value; ...)").strip() or None
                if Confirm.ask("Set extra header now?", default=False):
                    h = Prompt.ask("Header (Name: value)").strip()
                    if ":" in h:
                        k, v = h.split(":", 1)
                        self.auth_header = (k.strip(), v.strip())
                if Confirm.ask("Change scan types?", default=False):
                    self.scan_types = self._ask_scan_types()
                continue

            if choice == "1":
                url = Prompt.ask("Target URL").strip()
                self.verbose = self._ask_verbose()
                self.scan_types = self._ask_scan_types()
                extract, table, column = self._ask_extract()
                out = self._ask_output()
                time_based = Confirm.ask("Use time-based extraction (slow)?", default=False) if extract else False
                await self._run_scanner(url, extract, table, column, False, time_based, out)

            elif choice == "2":
                url = Prompt.ask("Start URL (site root)").strip()
                self.verbose = self._ask_verbose()
                self.scan_types = self._ask_scan_types()
                extract, table, column = self._ask_extract()
                out = self._ask_output()
                time_based = Confirm.ask("Use time-based extraction (slow)?", default=False) if extract else False
                await self._run_scanner(url, extract, table, column, True, time_based, out)

            elif choice == "3":
                url = Prompt.ask("Vulnerable URL").strip()
                self.verbose = self._ask_verbose()
                self.scan_types = self._ask_scan_types()
                extract, table, column = self._ask_extract()
                if extract is None:
                    extract = "version"
                out = self._ask_output()
                await self._run_scanner(url, extract, table, column, False, False, out)

            elif choice == "4":
                url = Prompt.ask("Vulnerable URL").strip()
                self.verbose = self._ask_verbose()
                self.scan_types = self._ask_scan_types()
                extract, table, column = self._ask_extract()
                if extract is None:
                    extract = "version"
                out = self._ask_output()
                await self._run_scanner(url, extract, table, column, False, True, out)

            elif choice == "5":
                url = Prompt.ask("Target URL").strip()
                self.verbose = self._ask_verbose()
                self.scan_types = self._ask_scan_types()
                crawl = Confirm.ask("Crawl site?", default=False)
                extract, table, column = self._ask_extract()
                time_based = Confirm.ask("Time-based?", default=False) if extract else False
                out = self._ask_output()
                await self._run_scanner(url, extract, table, column, crawl, time_based, out)

            console.print()
