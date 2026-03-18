from collections import defaultdict
from rich.console import Console

console = Console()

# Windows Security Event IDs
FAILED_LOGIN = 4625
SUCCESSFUL_LOGIN = 4624
ACCOUNT_LOCKED = 4740
PRIVILEGE_USE = 4672
ACCOUNT_CREATED = 4720
ACCOUNT_DELETED = 4726
PASSWORD_CHANGED = 4723
AUDIT_LOG_CLEARED = 1102
SERVICE_INSTALLED = 7045

BRUTE_FORCE_THRESHOLD = 5

def detect_threats(security_events, system_events):
    threats = []
    failed_logins = defaultdict(list)

    for event in security_events:
        eid = event["event_id"]
        time = event["time"]
        data = event["data"] or []

        # Failed login attempts
        if eid == FAILED_LOGIN:
            username = data[5] if len(data) > 5 else "Unknown"
            ip = data[19] if len(data) > 19 else "Unknown"
            failed_logins[username].append({
                "time": time,
                "ip": ip
            })

        # Account locked out
        elif eid == ACCOUNT_LOCKED:
            username = data[0] if len(data) > 0 else "Unknown"
            threats.append({
                "type": "Account Lockout",
                "level": "HIGH",
                "time": time,
                "details": f"Account '{username}' was locked out"
            })

        # Privilege escalation
        elif eid == PRIVILEGE_USE:
            username = data[1] if len(data) > 1 else "Unknown"
            threats.append({
                "type": "Privilege Escalation",
                "level": "MEDIUM",
                "time": time,
                "details": f"Special privileges assigned to '{username}'"
            })

        # New account created
        elif eid == ACCOUNT_CREATED:
            username = data[0] if len(data) > 0 else "Unknown"
            threats.append({
                "type": "New Account Created",
                "level": "MEDIUM",
                "time": time,
                "details": f"New user account '{username}' was created"
            })

        # Audit log cleared
        elif eid == AUDIT_LOG_CLEARED:
            threats.append({
                "type": "Audit Log Cleared",
                "level": "CRITICAL",
                "time": time,
                "details": "Security audit log was cleared — possible cover-up attempt"
            })

    # Check for brute force
    for username, attempts in failed_logins.items():
        if len(attempts) >= BRUTE_FORCE_THRESHOLD:
            threats.append({
                "type": "Brute Force Attack",
                "level": "CRITICAL",
                "time": attempts[-1]["time"],
                "details": f"{len(attempts)} failed login attempts for '{username}'"
            })

    # Check system logs
    for event in system_events:
        eid = event["event_id"]
        time = event["time"]
        data = event["data"] or []

        if eid == SERVICE_INSTALLED:
            service = data[0] if len(data) > 0 else "Unknown"
            threats.append({
                "type": "New Service Installed",
                "level": "MEDIUM",
                "time": time,
                "details": f"New service installed: '{service}'"
            })

    return threats