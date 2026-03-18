from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

REPORT_FILE = "threat_report.txt"

LEVEL_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green"
}

def print_threats(threats):
    if not threats:
        console.print("[green]✔ No threats detected — system looks clean[/green]")
        return

    console.print(f"\n[bold red]⚠ {len(threats)} threat(s) detected![/bold red]\n")

    table = Table(
        title="Detected Threats",
        show_header=True,
        header_style="bold magenta"
    )
    table.add_column("Level", style="red", width=10)
    table.add_column("Type", style="yellow", width=25)
    table.add_column("Time", style="cyan", width=25)
    table.add_column("Details", style="white", width=50)

    for threat in threats:
        color = LEVEL_COLORS.get(threat["level"], "white")
        table.add_row(
            f"[{color}]{threat['level']}[/{color}]",
            threat["type"],
            threat["time"],
            threat["details"]
        )

    console.print(table)

def save_report(threats):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = []
    lines.append("=" * 60)
    lines.append(f"Log Analyzer Threat Report")
    lines.append(f"Generated: {now}")
    lines.append(f"Threats Found: {len(threats)}")
    lines.append("=" * 60)
    lines.append("")

    if not threats:
        lines.append("No threats detected.")
    else:
        for i, threat in enumerate(threats, 1):
            lines.append(f"{i}. [{threat['level']}] {threat['type']}")
            lines.append(f"   Time:    {threat['time']}")
            lines.append(f"   Details: {threat['details']}")
            lines.append("")

    lines.append("=" * 60)

    with open(REPORT_FILE, "a", encoding="utf-8", errors="replace") as f:
        f.write("\n".join(lines) + "\n")

    console.print(f"[green]✔ Report saved to {REPORT_FILE}[/green]")