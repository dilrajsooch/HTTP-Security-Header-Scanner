from __future__ import annotations

import argparse
import asyncio
import sys

from rich.console import Console

from headscan import __version__
from headscan.analyzer import analyze
from headscan.grader import grade, grade_below
from headscan.scanner import scan
from headscan.formatters import terminal, json_fmt


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="headscan",
        description="Scan websites for HTTP security headers and grade their configuration.",
    )
    p.add_argument("urls", nargs="*", help="One or more URLs to scan")
    p.add_argument("-f", "--file", help="File containing one URL per line")
    p.add_argument("--json", dest="json_output", action="store_true", help="Output results as JSON")
    p.add_argument("-o", "--output", help="Write output to a file instead of stdout")
    p.add_argument("-c", "--concurrency", type=int, default=10, help="Max concurrent requests (default: 10)")
    p.add_argument("-t", "--timeout", type=float, default=15, help="Request timeout in seconds (default: 15)")
    p.add_argument(
        "--fail-on-grade",
        metavar="GRADE",
        choices=["A", "B", "C", "D", "F"],
        help="Exit with code 2 if any site grades below this threshold (A/B/C/D/F)",
    )
    p.add_argument(
        "--method",
        choices=["GET", "HEAD", "auto"],
        default="auto",
        help="HTTP method: GET, HEAD, or auto (HEAD with GET fallback; default: auto)",
    )
    p.add_argument("--version", action="version", version=f"headscan {__version__}")
    return p


def _collect_urls(args: argparse.Namespace) -> list[str]:
    urls: list[str] = list(args.urls or [])
    if args.file:
        with open(args.file) as fh:
            for line in fh:
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    urls.append(stripped)
    return urls


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    urls = _collect_urls(args)

    if not urls:
        parser.print_help()
        return 1

    results = asyncio.run(scan(urls, concurrency=args.concurrency, timeout=args.timeout, method=args.method))
    console = Console(stderr=True) if args.json_output else Console()
    reports = []
    exit_code = 0

    for result in results:
        if result.error:
            console.print(f"[red]Error scanning {result.url}: {result.error}[/red]")
            exit_code = 1
            continue

        findings = analyze(result.headers)
        grade_result = grade(findings)

        if args.fail_on_grade and grade_below(grade_result.letter, args.fail_on_grade):
            exit_code = 2

        if args.json_output:
            reports.append(json_fmt.build_report(result.url, findings, grade_result))
        else:
            terminal.print_report(result.url, findings, grade_result, console=console)

    if args.json_output:
        output = json_fmt.dumps(reports)
        if args.output:
            with open(args.output, "w") as fh:
                fh.write(output + "\n")
            console.print(f"[green]Report written to {args.output}[/green]")
        else:
            print(output)

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
