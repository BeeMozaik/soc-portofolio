#!/usr/bin/env python3
"""
========================================
SOC Automation Script: IOC Checker
========================================
Deskripsi : Cek reputasi IOC (IP, Domain, Hash) secara otomatis
            menggunakan multiple threat intelligence sources.
Author    : SOC Engineer Portfolio
Version   : 1.0
Sources   : AbuseIPDB, VirusTotal (API key required)
========================================

Cara Penggunaan:
    # Cek single IOC
    python ioc_checker.py --ioc 185.220.101.47

    # Cek dari file (satu IOC per baris)
    python ioc_checker.py --file ioc_list.txt

    # Simpan hasil ke file
    python ioc_checker.py --file ioc_list.txt --output report.json

    # Set API keys via environment variable
    export ABUSEIPDB_KEY="your_api_key_here"
    export VT_KEY="your_virustotal_api_key_here"
"""

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime

try:
    import requests
    from requests.exceptions import RequestException
except ImportError:
    print("[!] requests library not found. Install: pip install requests")
    sys.exit(1)

# ─────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────
ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "YOUR_ABUSEIPDB_KEY_HERE")
VT_KEY        = os.environ.get("VT_KEY", "YOUR_VIRUSTOTAL_KEY_HERE")
REQUEST_DELAY = 1.0  # detik antar request (rate limit)

# ─────────────────────────────────────────
# HELPERS: IOC TYPE DETECTION
# ─────────────────────────────────────────
def detect_ioc_type(ioc: str) -> str:
    """Deteksi tipe IOC: ip, domain, md5, sha1, sha256, atau unknown."""
    ioc = ioc.strip()
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ioc):
        return "ip"
    if re.match(r"^[a-fA-F0-9]{32}$", ioc):
        return "md5"
    if re.match(r"^[a-fA-F0-9]{40}$", ioc):
        return "sha1"
    if re.match(r"^[a-fA-F0-9]{64}$", ioc):
        return "sha256"
    if re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$", ioc):
        return "domain"
    return "unknown"

# ─────────────────────────────────────────
# THREAT INTEL LOOKUPS
# ─────────────────────────────────────────
def check_abuseipdb(ip: str) -> dict:
    """Cek reputasi IP di AbuseIPDB."""
    result = {"source": "AbuseIPDB", "ioc": ip, "type": "ip"}

    if ABUSEIPDB_KEY == "YOUR_ABUSEIPDB_KEY_HERE":
        result["status"] = "skipped"
        result["reason"] = "API key not configured"
        return result

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=10
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})

        result["status"]              = "success"
        result["abuse_confidence"]    = data.get("abuseConfidenceScore", 0)
        result["total_reports"]       = data.get("totalReports", 0)
        result["country_code"]        = data.get("countryCode", "N/A")
        result["isp"]                 = data.get("isp", "N/A")
        result["domain"]              = data.get("domain", "N/A")
        result["last_reported"]       = data.get("lastReportedAt", "N/A")
        result["is_tor"]              = data.get("isTor", False)

        # Verdict berdasarkan confidence score
        score = result["abuse_confidence"]
        if score >= 75:
            result["verdict"] = "MALICIOUS"
        elif score >= 25:
            result["verdict"] = "SUSPICIOUS"
        else:
            result["verdict"] = "CLEAN"

    except RequestException as e:
        result["status"] = "error"
        result["error"]  = str(e)

    return result


def check_virustotal_ip(ip: str) -> dict:
    """Cek reputasi IP di VirusTotal."""
    result = {"source": "VirusTotal", "ioc": ip, "type": "ip"}

    if VT_KEY == "YOUR_VIRUSTOTAL_KEY_HERE":
        result["status"] = "skipped"
        result["reason"] = "API key not configured"
        return result

    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": VT_KEY},
            timeout=10
        )
        resp.raise_for_status()
        data = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})

        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values())

        result["status"]      = "success"
        result["malicious"]   = malicious
        result["suspicious"]  = suspicious
        result["total_av"]    = total
        result["country"]     = data.get("country", "N/A")
        result["as_owner"]    = data.get("as_owner", "N/A")

        if malicious >= 5:
            result["verdict"] = "MALICIOUS"
        elif malicious > 0 or suspicious >= 3:
            result["verdict"] = "SUSPICIOUS"
        else:
            result["verdict"] = "CLEAN"

    except RequestException as e:
        result["status"] = "error"
        result["error"]  = str(e)

    return result


def check_virustotal_hash(file_hash: str) -> dict:
    """Cek reputasi file hash di VirusTotal."""
    result = {"source": "VirusTotal", "ioc": file_hash, "type": "hash"}

    if VT_KEY == "YOUR_VIRUSTOTAL_KEY_HERE":
        result["status"] = "skipped"
        result["reason"] = "API key not configured"
        return result

    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={"x-apikey": VT_KEY},
            timeout=10
        )

        if resp.status_code == 404:
            result["status"]  = "success"
            result["verdict"] = "NOT_FOUND"
            result["reason"]  = "Hash not in VirusTotal database"
            return result

        resp.raise_for_status()
        data  = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})

        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values())

        result["status"]          = "success"
        result["malicious"]       = malicious
        result["suspicious"]      = suspicious
        result["total_av"]        = total
        result["detection_ratio"] = f"{malicious}/{total}"
        result["file_name"]       = data.get("meaningful_name", "N/A")
        result["file_type"]       = data.get("type_description", "N/A")
        result["threat_label"]    = data.get("popular_threat_classification", {}).get("suggested_threat_label", "N/A")

        if malicious >= 5:
            result["verdict"] = "MALICIOUS"
        elif malicious > 0 or suspicious >= 3:
            result["verdict"] = "SUSPICIOUS"
        else:
            result["verdict"] = "CLEAN"

    except RequestException as e:
        result["status"] = "error"
        result["error"]  = str(e)

    return result


def check_virustotal_domain(domain: str) -> dict:
    """Cek reputasi domain di VirusTotal."""
    result = {"source": "VirusTotal", "ioc": domain, "type": "domain"}

    if VT_KEY == "YOUR_VIRUSTOTAL_KEY_HERE":
        result["status"] = "skipped"
        result["reason"] = "API key not configured"
        return result

    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": VT_KEY},
            timeout=10
        )
        resp.raise_for_status()
        data  = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        total     = sum(stats.values())

        result["status"]          = "success"
        result["malicious"]       = malicious
        result["total_av"]        = total
        result["detection_ratio"] = f"{malicious}/{total}"
        result["registrar"]       = data.get("registrar", "N/A")
        result["creation_date"]   = data.get("creation_date", "N/A")
        result["categories"]      = data.get("categories", {})

        if malicious >= 3:
            result["verdict"] = "MALICIOUS"
        elif malicious > 0:
            result["verdict"] = "SUSPICIOUS"
        else:
            result["verdict"] = "CLEAN"

    except RequestException as e:
        result["status"] = "error"
        result["error"]  = str(e)

    return result

# ─────────────────────────────────────────
# MAIN CHECKER LOGIC
# ─────────────────────────────────────────
def check_ioc(ioc: str) -> dict:
    """Cek satu IOC ke semua relevant sources."""
    ioc       = ioc.strip()
    ioc_type  = detect_ioc_type(ioc)
    results   = []

    print(f"  [*] Checking {ioc} (type: {ioc_type})")

    if ioc_type == "ip":
        results.append(check_abuseipdb(ioc))
        time.sleep(REQUEST_DELAY)
        results.append(check_virustotal_ip(ioc))

    elif ioc_type in ("md5", "sha1", "sha256"):
        results.append(check_virustotal_hash(ioc))

    elif ioc_type == "domain":
        results.append(check_virustotal_domain(ioc))

    else:
        return {"ioc": ioc, "type": "unknown", "error": "Cannot determine IOC type"}

    # Aggregate verdict
    verdicts = [r.get("verdict") for r in results if "verdict" in r]
    if "MALICIOUS" in verdicts:
        overall = "MALICIOUS"
    elif "SUSPICIOUS" in verdicts:
        overall = "SUSPICIOUS"
    elif "CLEAN" in verdicts:
        overall = "CLEAN"
    else:
        overall = "UNKNOWN"

    return {
        "ioc":             ioc,
        "type":            ioc_type,
        "overall_verdict": overall,
        "checked_at":      datetime.utcnow().isoformat() + "Z",
        "results":         results
    }


def print_summary(ioc_result: dict):
    """Print ringkasan hasil ke terminal."""
    verdict_colors = {
        "MALICIOUS":  "🔴",
        "SUSPICIOUS": "🟡",
        "CLEAN":      "🟢",
        "UNKNOWN":    "⚪",
    }
    verdict = ioc_result.get("overall_verdict", "UNKNOWN")
    icon    = verdict_colors.get(verdict, "⚪")

    print(f"\n  {'─'*50}")
    print(f"  IOC     : {ioc_result['ioc']}")
    print(f"  Type    : {ioc_result['type']}")
    print(f"  Verdict : {icon} {verdict}")

    for res in ioc_result.get("results", []):
        src    = res.get("source", "?")
        status = res.get("status", "?")
        if status == "success":
            sub_verdict = res.get("verdict", "?")
            details     = ""
            if res["type"] == "ip":
                details = f"(reports: {res.get('total_reports', '?')}, country: {res.get('country_code', res.get('country', '?'))})"
            elif res["type"] == "hash":
                details = f"(detection: {res.get('detection_ratio', '?')}, name: {res.get('file_name', '?')})"
            elif res["type"] == "domain":
                details = f"(detection: {res.get('detection_ratio', '?')})"
            print(f"  {src:<15}: {sub_verdict:<12} {details}")
        elif status == "skipped":
            print(f"  {src:<15}: SKIPPED ({res.get('reason', '')})")
        else:
            print(f"  {src:<15}: ERROR ({res.get('error', '')})")

# ─────────────────────────────────────────
# CLI ENTRYPOINT
# ─────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="SOC IOC Checker — cek reputasi IP/Domain/Hash ke threat intel sources"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ioc",  help="Single IOC (IP/domain/hash)")
    group.add_argument("--file", help="File berisi daftar IOC (1 per baris)")
    parser.add_argument("--output", help="Simpan hasil ke file JSON (opsional)")
    args = parser.parse_args()

    print("\n" + "="*60)
    print("  SOC IOC Checker v1.0")
    print("="*60)

    ioc_list = []
    if args.ioc:
        ioc_list = [args.ioc]
    elif args.file:
        try:
            with open(args.file, "r") as f:
                ioc_list = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except FileNotFoundError:
            print(f"[!] File tidak ditemukan: {args.file}")
            sys.exit(1)

    print(f"\n[*] Total IOC to check: {len(ioc_list)}\n")

    all_results = []
    for ioc in ioc_list:
        result = check_ioc(ioc)
        print_summary(result)
        all_results.append(result)
        time.sleep(REQUEST_DELAY)

    # Summary stats
    total     = len(all_results)
    malicious = sum(1 for r in all_results if r.get("overall_verdict") == "MALICIOUS")
    suspicious= sum(1 for r in all_results if r.get("overall_verdict") == "SUSPICIOUS")
    clean     = sum(1 for r in all_results if r.get("overall_verdict") == "CLEAN")

    print(f"\n{'='*60}")
    print(f"  SUMMARY")
    print(f"{'='*60}")
    print(f"  Total IOC  : {total}")
    print(f"  🔴 Malicious : {malicious}")
    print(f"  🟡 Suspicious: {suspicious}")
    print(f"  🟢 Clean     : {clean}")
    print(f"{'='*60}\n")

    # Save output
    if args.output:
        report = {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "total":        total,
            "malicious":    malicious,
            "suspicious":   suspicious,
            "clean":        clean,
            "results":      all_results
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[+] Hasil disimpan ke: {args.output}\n")


if __name__ == "__main__":
    main()
