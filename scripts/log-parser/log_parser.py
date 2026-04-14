#!/usr/bin/env python3
"""
========================================
SOC Automation Script: SSH Auth Log Parser
========================================
Deskripsi : Parse auth log Linux untuk mendeteksi aktivitas
            brute force, credential stuffing, dan successful
            login mencurigakan. Menghasilkan laporan + IOC list.
Author    : SOC Engineer Portfolio
Version   : 1.0
Supported : /var/log/auth.log (Ubuntu/Debian)
            /var/log/secure   (RHEL/CentOS)
========================================

Cara Penggunaan:
    # Analisis log file
    python log_parser.py --log /var/log/auth.log

    # Set threshold kustom
    python log_parser.py --log auth.log --threshold 5 --window 300

    # Simpan laporan
    python log_parser.py --log auth.log --output laporan.json --csv ioc_list.csv

    # Mode verbose (tampilkan semua detail)
    python log_parser.py --log auth.log --verbose
"""

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta


# ─────────────────────────────────────────
# REGEX PATTERNS
# ─────────────────────────────────────────
PATTERNS = {
    # Failed password for user X from IP port P
    "failed_user": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*Failed password for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)"
    ),
    # Accepted password for user X from IP port P
    "accepted": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*Accepted (?:password|publickey) for (\S+) from ([\d.]+) port (\d+)"
    ),
    # Invalid user (user does not exist)
    "invalid_user": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*Invalid user (\S+) from ([\d.]+)"
    ),
    # Connection closed without authentication
    "disconnected": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*Disconnected from ([\d.]+)"
    ),
    # Account lockout (optional, for systems with pam_tally2)
    "max_auth": re.compile(
        r"(\w{3}\s+\d+\s[\d:]+).*maximum authentication attempts exceeded.*from ([\d.]+)"
    ),
}

CURRENT_YEAR = datetime.now().year


def parse_timestamp(ts_str: str) -> datetime:
    """Parse syslog timestamp ke datetime object."""
    try:
        return datetime.strptime(f"{CURRENT_YEAR} {ts_str.strip()}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


# ─────────────────────────────────────────
# PARSER
# ─────────────────────────────────────────
def parse_log_file(log_path: str) -> dict:
    """Parse auth log file dan return structured data."""
    data = {
        "failed_logins":    [],   # list of {timestamp, user, ip, port}
        "successful_logins":[],   # list of {timestamp, user, ip, port}
        "invalid_users":    [],   # list of {timestamp, user, ip}
        "parse_errors":     0,
        "total_lines":      0,
    }

    try:
        with open(log_path, "r", errors="ignore") as f:
            for line in f:
                data["total_lines"] += 1

                m = PATTERNS["failed_user"].search(line)
                if m:
                    ts = parse_timestamp(m.group(1))
                    data["failed_logins"].append({
                        "timestamp": ts,
                        "ts_str":    m.group(1),
                        "user":      m.group(2),
                        "ip":        m.group(3),
                        "port":      m.group(4),
                    })
                    continue

                m = PATTERNS["accepted"].search(line)
                if m:
                    ts = parse_timestamp(m.group(1))
                    data["successful_logins"].append({
                        "timestamp": ts,
                        "ts_str":    m.group(1),
                        "user":      m.group(2),
                        "ip":        m.group(3),
                        "port":      m.group(4),
                    })
                    continue

                m = PATTERNS["invalid_user"].search(line)
                if m:
                    ts = parse_timestamp(m.group(1))
                    data["invalid_users"].append({
                        "timestamp": ts,
                        "ts_str":    m.group(1),
                        "user":      m.group(2),
                        "ip":        m.group(3),
                    })

    except FileNotFoundError:
        print(f"[!] File tidak ditemukan: {log_path}")
        sys.exit(1)
    except PermissionError:
        print(f"[!] Tidak ada akses baca ke: {log_path}. Coba jalankan dengan sudo.")
        sys.exit(1)

    return data


# ─────────────────────────────────────────
# ANALYSIS
# ─────────────────────────────────────────
def analyze(data: dict, threshold: int = 10, window_seconds: int = 300) -> dict:
    """Analisis data log untuk mendeteksi anomali."""
    report = {
        "stats": {},
        "brute_force_ips":    [],
        "suspicious_ips":     [],
        "compromised_accounts": [],
        "top_targeted_users": [],
        "ioc_list":           [],
    }

    # ── Basic Stats ──
    report["stats"] = {
        "total_failed_logins":      len(data["failed_logins"]),
        "total_successful_logins":  len(data["successful_logins"]),
        "total_invalid_users":      len(data["invalid_users"]),
        "unique_attacker_ips":      len(set(e["ip"] for e in data["failed_logins"])),
        "unique_targeted_users":    len(set(e["user"] for e in data["failed_logins"])),
    }

    # ── Brute Force Detection: N failures from same IP within time window ──
    ip_events = defaultdict(list)
    for event in data["failed_logins"]:
        if event["timestamp"]:
            ip_events[event["ip"]].append(event["timestamp"])

    window = timedelta(seconds=window_seconds)
    brute_force_ips = set()

    for ip, timestamps in ip_events.items():
        timestamps.sort()
        for i in range(len(timestamps)):
            # Hitung berapa event dalam window dari titik i
            count = sum(1 for t in timestamps[i:] if t - timestamps[i] <= window)
            if count >= threshold:
                brute_force_ips.add(ip)
                break

    # ── Per-IP Summary ──
    ip_fail_count  = defaultdict(int)
    ip_usernames   = defaultdict(set)
    for event in data["failed_logins"]:
        ip_fail_count[event["ip"]] += 1
        ip_usernames[event["ip"]].add(event["user"])

    for ip in brute_force_ips:
        report["brute_force_ips"].append({
            "ip":             ip,
            "total_attempts": ip_fail_count[ip],
            "unique_usernames": list(ip_usernames[ip])[:10],  # top 10
            "verdict":        "BRUTE_FORCE",
        })

    # Sort by total attempts descending
    report["brute_force_ips"].sort(key=lambda x: x["total_attempts"], reverse=True)

    # ── Other suspicious IPs (not brute force but > 5 fails) ──
    SUSPICIOUS_THRESHOLD = 5
    for ip, count in ip_fail_count.items():
        if ip not in brute_force_ips and count >= SUSPICIOUS_THRESHOLD:
            report["suspicious_ips"].append({
                "ip":             ip,
                "total_attempts": count,
                "unique_usernames": list(ip_usernames[ip])[:5],
                "verdict":        "SUSPICIOUS",
            })
    report["suspicious_ips"].sort(key=lambda x: x["total_attempts"], reverse=True)

    # ── Compromised Accounts: Successful login after failures ──
    success_ips = {e["ip"] for e in data["successful_logins"]}
    failure_ips = {e["ip"] for e in data["failed_logins"]}
    overlap_ips = success_ips & failure_ips

    for event in data["successful_logins"]:
        if event["ip"] in overlap_ips or event["ip"] in brute_force_ips:
            # Count how many failures from same IP before this success
            fail_count = sum(
                1 for f in data["failed_logins"]
                if f["ip"] == event["ip"]
                and (event["timestamp"] is None or f["timestamp"] is None
                     or f["timestamp"] < event["timestamp"])
            )
            if fail_count >= 3:
                report["compromised_accounts"].append({
                    "user":         event["user"],
                    "ip":           event["ip"],
                    "login_time":   event["ts_str"],
                    "failures_before": fail_count,
                    "severity":     "CRITICAL" if fail_count >= threshold else "HIGH",
                })

    # ── Top Targeted Usernames ──
    user_count = defaultdict(int)
    for event in data["failed_logins"]:
        user_count[event["user"]] += 1

    report["top_targeted_users"] = [
        {"username": user, "attempt_count": count}
        for user, count in sorted(user_count.items(), key=lambda x: x[1], reverse=True)[:15]
    ]

    # ── IOC List (for export / threat intel) ──
    all_malicious_ips = {e["ip"] for e in report["brute_force_ips"]}
    for event in report["compromised_accounts"]:
        all_malicious_ips.add(event["ip"])

    report["ioc_list"] = [
        {"type": "ip", "value": ip, "context": "SSH Brute Force / Credential Stuffing"}
        for ip in sorted(all_malicious_ips)
    ]

    return report


# ─────────────────────────────────────────
# OUTPUT FUNCTIONS
# ─────────────────────────────────────────
def print_report(report: dict, verbose: bool = False):
    """Print laporan ke terminal."""
    stats = report["stats"]

    print("\n" + "="*65)
    print("  SSH AUTH LOG ANALYSIS REPORT")
    print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*65)

    print("\n📊 STATISTIK UMUM")
    print(f"  Total Failed Logins      : {stats['total_failed_logins']:,}")
    print(f"  Total Successful Logins  : {stats['total_successful_logins']:,}")
    print(f"  Unique Attacker IPs      : {stats['unique_attacker_ips']:,}")
    print(f"  Unique Targeted Users    : {stats['unique_targeted_users']:,}")

    print(f"\n🔴 BRUTE FORCE IPs TERDETEKSI: {len(report['brute_force_ips'])}")
    if report["brute_force_ips"]:
        print(f"  {'IP Address':<20} {'Attempts':>10}  Usernames Tried")
        print(f"  {'─'*20:<20} {'─'*10:>10}  {'─'*20}")
        for entry in report["brute_force_ips"][:20]:
            users = ", ".join(entry["unique_usernames"][:5])
            if len(entry["unique_usernames"]) > 5:
                users += f" (+{len(entry['unique_usernames'])-5} more)"
            print(f"  {entry['ip']:<20} {entry['total_attempts']:>10,}  {users}")

    print(f"\n🟡 SUSPICIOUS IPs: {len(report['suspicious_ips'])}")
    if report["suspicious_ips"] and verbose:
        for entry in report["suspicious_ips"][:10]:
            print(f"  {entry['ip']:<20} {entry['total_attempts']:>6} attempts")

    if report["compromised_accounts"]:
        print(f"\n🚨 AKUN YANG MUNGKIN TERKOMPROMIS: {len(report['compromised_accounts'])}")
        for acc in report["compromised_accounts"]:
            sev = "🔴 CRITICAL" if acc["severity"] == "CRITICAL" else "🟠 HIGH"
            print(f"  {sev} | User: {acc['user']:<20} | IP: {acc['ip']:<18} | Time: {acc['login_time']} | Prior Fails: {acc['failures_before']}")
    else:
        print("\n✅ Tidak ditemukan akun yang terkompromis (successful login setelah banyak failure)")

    print(f"\n🎯 TOP 10 USERNAME YANG DISERANG")
    print(f"  {'Username':<25} {'Attempts':>10}")
    print(f"  {'─'*25:<25} {'─'*10:>10}")
    for entry in report["top_targeted_users"][:10]:
        print(f"  {entry['username']:<25} {entry['attempt_count']:>10,}")

    print(f"\n📋 IOC LIST ({len(report['ioc_list'])} items)")
    for ioc in report["ioc_list"]:
        print(f"  [{ioc['type'].upper()}] {ioc['value']}")

    print("\n" + "="*65)


def save_json(report: dict, path: str):
    report["generated_at"] = datetime.now().isoformat()
    with open(path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] JSON report disimpan ke: {path}")


def save_csv(ioc_list: list, path: str):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["type", "value", "context"])
        writer.writeheader()
        writer.writerows(ioc_list)
    print(f"[+] IOC CSV disimpan ke: {path}")


# ─────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="SSH Auth Log Parser — Deteksi brute force & akun terkompromis"
    )
    parser.add_argument("--log",       required=True, help="Path ke auth log file")
    parser.add_argument("--threshold", type=int, default=10,  help="Jumlah failure untuk trigger brute force (default: 10)")
    parser.add_argument("--window",    type=int, default=300, help="Time window dalam detik (default: 300 = 5 menit)")
    parser.add_argument("--output",    help="Simpan laporan ke JSON file")
    parser.add_argument("--csv",       help="Simpan IOC list ke CSV file")
    parser.add_argument("--verbose",   action="store_true", help="Tampilkan detail tambahan")
    args = parser.parse_args()

    print(f"\n[*] Parsing log: {args.log}")
    print(f"[*] Threshold  : {args.threshold} failures dalam {args.window} detik")

    data   = parse_log_file(args.log)
    report = analyze(data, threshold=args.threshold, window_seconds=args.window)

    print_report(report, verbose=args.verbose)

    if args.output:
        save_json(report, args.output)
    if args.csv:
        save_csv(report["ioc_list"], args.csv)


if __name__ == "__main__":
    main()
