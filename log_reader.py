import win32evtlog
import win32evtlogutil
import win32con
import winerror
from datetime import datetime
from rich.console import Console

console = Console()

def read_security_logs(max_events=500):
    console.print("[yellow]Reading Windows Security Event Logs...[/yellow]")
    events = []

    try:
        hand = win32evtlog.OpenEventLog(None, "Security")
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

        total = 0
        while total < max_events:
            records = win32evtlog.ReadEventLog(hand, flags, 0)
            if not records:
                break
            for record in records:
                events.append({
                    "event_id": record.EventID & 0xFFFF,
                    "time": record.TimeGenerated.Format(),
                    "source": record.SourceName,
                    "category": record.EventCategory,
                    "data": record.StringInserts
                })
                total += 1
                if total >= max_events:
                    break

        win32evtlog.CloseEventLog(hand)
        console.print(f"[green]✔ Read {len(events)} security events[/green]")

    except Exception as e:
        console.print(f"[red]✘ Could not read logs: {e}[/red]")
        console.print("[yellow]⚠ Make sure you are running as Administrator[/yellow]")

    return events

def read_system_logs(max_events=200):
    console.print("[yellow]Reading Windows System Event Logs...[/yellow]")
    events = []

    try:
        hand = win32evtlog.OpenEventLog(None, "System")
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

        total = 0
        while total < max_events:
            records = win32evtlog.ReadEventLog(hand, flags, 0)
            if not records:
                break
            for record in records:
                events.append({
                    "event_id": record.EventID & 0xFFFF,
                    "time": record.TimeGenerated.Format(),
                    "source": record.SourceName,
                    "category": record.EventCategory,
                    "data": record.StringInserts
                })
                total += 1
                if total >= max_events:
                    break

        win32evtlog.CloseEventLog(hand)
        console.print(f"[green]✔ Read {len(events)} system events[/green]")

    except Exception as e:
        console.print(f"[red]✘ Could not read system logs: {e}[/red]")

    return events