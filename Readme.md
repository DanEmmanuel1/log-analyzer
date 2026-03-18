# Log Analyzer & Threat Detector

A command-line security tool built in Python that reads Windows Event Logs, detects security threats in real time, and sends email alerts when suspicious activity is found.

---

## 🔍 What It Detects

- **Brute Force Attacks** — multiple failed login attempts against an account
- **Account Lockouts** — accounts locked due to repeated failed logins
- **Privilege Escalation** — special privileges assigned to accounts
- **New Account Creation** — unexpected user accounts being created
- **Audit Log Cleared** — someone attempting to cover their tracks
- **New Services Installed** — unauthorized services added to the system

---

## 🛠️ Built With

- Python 3.14
- [pywin32](https://pypi.org/project/pywin32/) — Windows Event Log access
- [rich](https://pypi.org/project/rich/) — formatted CLI output
- [colorama](https://pypi.org/project/colorama/) — terminal colors
- Windows Event Log API — reads Security & System logs natively

---

## 🔐 Windows Event IDs Monitored

| Event ID | Description |
|----------|-------------|
| 4625 | Failed login attempt |
| 4624 | Successful login |
| 4740 | Account locked out |
| 4672 | Privilege escalation |
| 4720 | New account created |
| 4726 | Account deleted |
| 4723 | Password changed |
| 1102 | Audit log cleared |
| 7045 | New service installed |

---

## 🚀 Getting Started

### Requirements
- Windows 10/11
- Python 3.8+
- Administrator privileges (required to read Security logs)

### Installation

1. Clone the repository:
```
git clone https://github.com/DanEmmanuel1/log-analyzer.git
cd log-analyzer
```

2. Create and activate a virtual environment:
```
python -m venv venv
.\venv\Scripts\activate
```

3. Install dependencies:
```
pip install -r requirements.txt
```

4. Set up email alerts in `emailer.py`:
```python
SENDER_EMAIL = "your_gmail@gmail.com"
SENDER_APP_PASSWORD = "your_app_password"
RECEIVER_EMAIL = "your_gmail@gmail.com"
```

---

## 💻 Usage

Run as Administrator:
```
py analyzer.py
```

The tool will:
1. Read the last 500 Security events and 200 System events
2. Analyze them for known threat patterns
3. Display a color coded threat table
4. Save a full report to `threat_report.txt`
5. Email you if any threats are found

---

## 🎨 Threat Levels

| Level | Color | Description |
|-------|-------|-------------|
| CRITICAL | 🔴 Red | Immediate action required |
| HIGH | 🟠 Orange | Serious threat detected |
| MEDIUM | 🟡 Yellow | Suspicious activity |
| LOW | 🟢 Green | Minor anomaly |

---

## 📁 Project Structure
```
log-analyzer/
├── analyzer.py          # Main entry point
├── log_reader.py        # Windows Event Log reader
├── threat_detector.py   # Threat detection engine
├── reporter.py          # Report generation
├── emailer.py           # Email alert system
└── requirements.txt     # Project dependencies
```

---

## ⚠️ Disclaimer

This tool is intended for use on systems you own or have explicit permission to monitor. Unauthorized access to system logs is illegal.

---

## 👤 Author

**DanEmmanuel1**
- GitHub: [@DanEmmanuel1](https://github.com/DanEmmanuel1)