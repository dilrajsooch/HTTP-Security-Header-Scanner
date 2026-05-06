from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from headscan.headers import Finding, Severity
from headscan.grader import Grade


_SEVERITY_STYLES = {
    Severity.PASS: "green",
    Severity.WARN: "yellow",
    Severity.FAIL: "red",
    Severity.INFO: "dim",
}

_GRADE_COLORS = {
    "A": "bold green",
    "B": "green",
    "C": "yellow",
    "D": "red",
    "F": "bold red",
}


def _severity_badge(severity: Severity) -> Text:
    labels = {
        Severity.PASS: "PASS",
        Severity.WARN: "WARN",
        Severity.FAIL: "FAIL",
        Severity.INFO: "INFO",
    }
    return Text(labels[severity], style=_SEVERITY_STYLES[severity])


def print_report(
    url: str,
    findings: list[Finding],
    grade_result: Grade,
    console: Console | None = None,
) -> None:
    console = console or Console()

    console.print()
    console.rule(f"[bold]{url}[/bold]")

    table = Table(show_header=True, header_style="bold", expand=True)
    table.add_column("Header", style="cyan", ratio=3)
    table.add_column("Status", justify="center", ratio=1)
    table.add_column("Detail", ratio=4)
    table.add_column("Remediation", ratio=4)

    for f in findings:
        table.add_row(
            f.header,
            _severity_badge(f.severity),
            f.message,
            f.remediation or "",
        )

    console.print(table)

    grade_style = _GRADE_COLORS.get(grade_result.letter, "")
    console.print(
        f"  Grade: [{grade_style}]{grade_result.letter}[/{grade_style}]"
        f"  ({grade_result.score:.0f}/{grade_result.max_score:.0f}"
        f" — {grade_result.percentage:.0f}%)",
    )
    console.print()
