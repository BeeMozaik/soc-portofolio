# 🤖 IOC Checker

Script Python untuk mengecek reputasi IOC (IP Address, Domain, File Hash) secara otomatis ke multiple threat intelligence sources.

## Fitur

- ✅ Deteksi otomatis tipe IOC (IPv4, Domain, MD5, SHA1, SHA256)
- ✅ Cek ke **AbuseIPDB** (untuk IP)
- ✅ Cek ke **VirusTotal** (untuk IP, Domain, Hash)
- ✅ Proses bulk IOC dari file
- ✅ Verdict otomatis: MALICIOUS / SUSPICIOUS / CLEAN
- ✅ Export hasil ke JSON

## Setup

```bash
# Install dependency
pip install requests

# Set API Keys (gratis, daftar di website masing-masing)
export ABUSEIPDB_KEY="your_key_here"    # https://www.abuseipdb.com/account/api
export VT_KEY="your_key_here"           # https://www.virustotal.com/gui/my-apikey
```

## Penggunaan

```bash
# Cek single IOC
python ioc_checker.py --ioc 185.220.101.47
python ioc_checker.py --ioc evil-domain.com
python ioc_checker.py --ioc a1b2c3d4e5f6789012345678abcdef01

# Cek dari file (satu IOC per baris)
python ioc_checker.py --file ioc_list.txt

# Simpan hasil ke JSON
python ioc_checker.py --file ioc_list.txt --output report.json
```

## Contoh Output

```
============================================================
  SOC IOC Checker v1.0
============================================================

[*] Total IOC to check: 3

  [*] Checking 185.220.101.47 (type: ip)

  ──────────────────────────────────────────────────
  IOC     : 185.220.101.47
  Type    : ip
  Verdict : 🔴 MALICIOUS
  AbuseIPDB      : MALICIOUS    (reports: 2847, country: DE)
  VirusTotal     : MALICIOUS    (reports: 8, country: DE)
```

## Contoh ioc_list.txt

```
# Daftar IOC dari insiden 2025-01-15
185.220.101.47
45.153.160.2
evil-domain.com
a1b2c3d4e5f6789012345678abcdef01
```
