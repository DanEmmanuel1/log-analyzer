import sys
from rich.console import Console
from rich.panel import Panel
from log_reader import read_security_logs, read_system_logs
from threat_detector import detect_threats
from reporter import print_threats, save_report
from emailer import send_alert

console = Console()

def main():
    console.print(Panel.fit(
        "[bold cyan]Log Analyzer & Threat Detector[/bold cyan]\n"
        "[yellow]Version 1.0 — Free & Open Source[/yellow]\n"
        "[white]Analyzes Windows Event Logs for security threats[/white]",
        border_style="cyan"
    ))

    console.print("\n[bold white]Starting log analysis...[/bold white]\n")

    security_events = read_security_logs(max_events=500)
    system_events = read_system_logs(max_events=200)

    console.print("\n[bold cyan]═══ THREAT DETECTION ═══[/bold cyan]\n")
    threats = detect_threats(security_events, system_events)

    print_threats(threats)
    save_report(threats)

    if threats:
        console.print("\n[yellow]Sending email alert...[/yellow]")
        send_alert(threats)

    console.print("\n[bold green]═══ ANALYSIS COMPLETE ═══[/bold green]")
    input("\nPress Enter to exit...")

if __name__ == "__main__":
    main()