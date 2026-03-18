import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from rich.console import Console

console = Console()

# ============================================================
SENDER_EMAIL = "emmanuelshugadan@gmail.com"
SENDER_APP_PASSWORD = "zattmchvramyebzn"
RECEIVER_EMAIL = "emmanuelshugadan@gmail.com"
# ============================================================

def send_alert(threats):
    if not threats:
        return
    try:
        msg = MIMEMultipart()
        msg["From"] = SENDER_EMAIL
        msg["To"] = RECEIVER_EMAIL
        msg["Subject"] = f"⚠ Log Analyzer ALERT — {len(threats)} Threat(s) Detected"

        lines = []
        lines.append(f"Log Analyzer detected {len(threats)} threat(s):\n")
        for i, threat in enumerate(threats, 1):
            lines.append(f"{i}. [{threat['level']}] {threat['type']}")
            lines.append(f"   Time:    {threat['time']}")
            lines.append(f"   Details: {threat['details']}")
            lines.append("")

        msg.attach(MIMEText("\n".join(lines), "plain"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(SENDER_EMAIL, SENDER_APP_PASSWORD)
            server.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())

        console.print("[green]✔ Alert email sent[/green]")
    except Exception as e:
        console.print(f"[red]✘ Email failed: {e}[/red]")