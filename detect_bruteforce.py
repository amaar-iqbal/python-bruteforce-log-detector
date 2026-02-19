#!/usr/bin/env python3
"""
Brute Force Detector (SSH-style logs)
Reads a log file (default: auth.log), counts failed authentication attempts per IP,
flags IPs that exceed a threshold, and optionally exports results to CSV.

Run examples:
  python3 detect_bruteforce.py --log auth.log --threshold 5
  python3 detect_bruteforce.py --log auth.log --threshold 5 --csv alerts.csv
"""

import argparse
import re
from collections import Counter
from datetime import datetime

FAILED_PATTERNS = [
    re.compile(r"Failed password.* from (?P<ip>\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"authentication failure.*rhost=(?P<ip>\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"Invalid user .* from (?P<ip>\d+\.\d+\.\d+\.\d+)"),
]

TS_PATTERN = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


def extract_ip(line: str):
    for pat in FAILED_PATTERNS:
        m = pat.search(line)
        if m:
            return m.group("ip")
    return None


def extract_timestamp(line: str):
    m = TS_PATTERN.search(line)
    return m.group("ts") if m else "UnknownTime"


def main():
    parser = argparse.ArgumentParser(description="Detect brute-force patterns in SSH-style auth logs.")
    parser.add_argument("--log", default="auth.log", help="Path to log file (default: auth.log)")
    parser.add_argument("--threshold", type=int, default=5, help="Alert threshold for failed attempts per IP")
    parser.add_argument("--csv", default=None, help="Optional CSV output file (e.g., alerts.csv)")
    args = parser.parse_args()

    ip_counter = Counter()
    first_seen = {}
    last_seen = {}
    total_lines = 0
    matched_lines = 0

    try:
        with open(args.log, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                total_lines += 1
                ip = extract_ip(line)
                if not ip:
                    continue

                matched_lines += 1
                ip_counter[ip] += 1

                ts = extract_timestamp(line)
                if ip not in first_seen:
                    first_seen[ip] = ts
                last_seen[ip] = ts

    except FileNotFoundError:
        print(f"[!] Log file not found: {args.log}")
        print("    Tip: put your log in this folder as auth.log or pass --log /path/to/auth.log")
        return

    print("\n=== Brute Force Detection Report ===")
    print(f"Log file: {args.log}")
    print(f"Total lines read: {total_lines}")
    print(f"Failed-auth lines matched: {matched_lines}")
    print(f"Threshold: {args.threshold}\n")

    alerts = [(ip, cnt) for ip, cnt in ip_counter.items() if cnt >= args.threshold]
    alerts.sort(key=lambda x: x[1], reverse=True)

    if not alerts:
        print("No IPs exceeded the threshold. Try lowering --threshold.\n")
    else:
        print("ALERTS (possible brute force):")
        for ip, cnt in alerts:
            print(f"- {ip}: {cnt} failed attempts | first: {first_seen[ip]} | last: {last_seen[ip]}")
        print()

    if args.csv:
        with open(args.csv, "w", encoding="utf-8") as out:
            out.write("ip,failed_attempts,first_seen,last_seen,generated_at\n")
            now = datetime.utcnow().isoformat() + "Z"
            for ip, cnt in alerts:
                out.write(f"{ip},{cnt},{first_seen[ip]},{last_seen[ip]},{now}\n")
        print(f"[+] CSV exported: {args.csv}\n")

    print("Done.\n")


if __name__ == "__main__":
    main()
