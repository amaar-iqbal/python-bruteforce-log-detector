# Python Brute Force Detection Tool (Log Analysis)

A lightweight Python script that analyzes SSH-style authentication logs and flags possible brute-force activity by counting repeated failed login attempts from the same IP address.

## Features
- Parses SSH-style auth logs (e.g., Linux `auth.log`)
- Counts failed authentication attempts per IP
- Flags IPs exceeding a configurable threshold
- Exports alerts to CSV for reporting

## Project Structure
- `detect_bruteforce.py` — detection script
- `auth.log` — log file used for analysis (real or sample)
- `alerts.csv` — generated alert report (CSV)
- `screenshots/` — evidence screenshots
- `REPORT.md` — mini incident report

## How to Run
```bash
python3 detect_bruteforce.py --log auth.log --threshold 5 --csv alerts.csv
# Mini Incident Report — Brute Force Detection (Log-Based)

## Summary
This project demonstrates a Python-based approach to detecting potential brute-force login attempts by analyzing SSH-style authentication logs and flagging repeated failed login events from the same source IP.

## Environment
- Platform: Kali/Linux (local lab)
- Log Source: SSH-style authentication log (`auth.log`)
- Tool: Custom Python script (`detect_bruteforce.py`)
- Output: Console alerts + CSV report (`alerts.csv`)

## Detection Logic
1. Read each line in the log file
2. Match failed authentication indicators (e.g., “Failed password”, “Invalid user”)
3. Extract the source IP address
4. Count failed attempts per IP
5. Trigger an alert if failures ≥ threshold

## Findings
One or more IP addresses exceeded the failed login threshold and were flagged as suspicious based on repeated authentication failures.

## Recommendations
- Enable rate limiting / account lockout policies
- Restrict SSH access using firewall allowlisting
- Disable password authentication and enforce SSH keys
- Centralize monitoring and alerting via SIEM in production environments
