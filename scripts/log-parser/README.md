# 🤖 SSH Auth Log Parser

Script Python untuk parsing dan analisis auth log Linux secara otomatis. Mendeteksi brute force attack, credential stuffing, dan akun yang berhasil dibobol — tanpa perlu SIEM.

## Fitur

- ✅ Parse `/var/log/auth.log` (Ubuntu/Debian) & `/var/log/secure` (RHEL/CentOS)
- ✅ Deteksi Brute Force berdasarkan threshold + time window
- ✅ Identifikasi akun yang mungkin terkompromis (success after many failures)
- ✅ Top usernames yang paling banyak diserang
- ✅ Export IOC list ke CSV (siap import ke SIEM / blocklist)
- ✅ Export full report ke JSON
- ✅ **Zero dependency** kecuali Python standard library

## Setup

```bash
# Tidak perlu install library tambahan!
# Hanya butuh Python 3.7+
python --version
```

## Penggunaan

```bash
# Analisis dasar
python log_parser.py --log /var/log/auth.log

# Custom threshold (15 failure dalam 10 menit)
python log_parser.py --log /var/log/auth.log --threshold 15 --window 600

# Simpan semua output
python log_parser.py --log /var/log/auth.log --output report.json --csv ioc_list.csv

# Mode verbose
python log_parser.py --log /var/log/auth.log --verbose
```

## Contoh Output

```
=================================================================
  SSH AUTH LOG ANALYSIS REPORT
  Generated: 2025-01-15 09:30:00
=================================================================

📊 STATISTIK UMUM
  Total Failed Logins      : 1,247
  Total Successful Logins  :    12
  Unique Attacker IPs      :     5
  Unique Targeted Users    :    34

🔴 BRUTE FORCE IPs TERDETEKSI: 2
  IP Address           Attempts  Usernames Tried
  ──────────────────── ──────────  ────────────────────
  185.220.101.47           847    root, admin, ubuntu, deploy
  45.153.160.2             400    root, admin, pi, postgres

🚨 AKUN YANG MUNGKIN TERKOMPROMIS: 1
  🔴 CRITICAL | User: deploy     | IP: 185.220.101.47 | Time: Jan 15 02:45:03 | Prior Fails: 847

📋 IOC LIST (2 items)
  [IP] 185.220.101.47
  [IP] 45.153.160.2
```

## Catatan Penting

- Jalankan dengan `sudo` jika log file membutuhkan privilege root
- Untuk log yang sangat besar (>500MB), pertimbangkan untuk filter terlebih dahulu dengan `grep` sebelum parse
