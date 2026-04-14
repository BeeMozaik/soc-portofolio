# 🏠 Home Lab — SOC Simulation Environment

Lab simulasi SOC pribadi yang dibangun menggunakan tools open source untuk mempraktikkan detection engineering, incident response, dan threat hunting.

---

## 🗺️ Topologi Jaringan

```
                        [ Internet ]
                             |
                        [ Host OS ]
                     (VMware / VirtualBox)
                             |
              +--------------+--------------+
              |              |              |
        [Kali Linux]  [Wazuh Manager]  [ELK Stack]
        (Attacker)    (SIEM + EDR)     (Log Platform)
              |              |              |
              +------[NAT Network: 192.168.100.0/24]------+
                             |
                   [Metasploitable 3]
                     (Target / Victim)
                             |
                     [Windows 10 VM]
                  (Endpoint + Wazuh Agent)
```

---

## 🧰 Tools & Stack

| Tool | Versi | Fungsi |
|------|-------|--------|
| **Wazuh** | 4.x | SIEM, EDR, Log collector |
| **Elasticsearch** | 8.x | Search & storage engine |
| **Kibana** | 8.x | Dashboard & visualization |
| **Metasploitable 3** | latest | Vulnerable target VM |
| **Kali Linux** | 2024.x | Attacker simulation |
| **Atomic Red Team** | latest | ATT&CK technique simulation |
| **Wireshark** | 4.x | Packet capture & analysis |

---

## ⚙️ Setup Guide

### Prasyarat
- RAM minimal **16 GB** (rekomendasi 32 GB)
- Storage minimal **100 GB** free
- VMware Workstation / VirtualBox
- OS Host: Windows 10/11 atau Linux

### Langkah 1: Install Wazuh (All-in-One)

```bash
# Download Wazuh installer
curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh

# Jalankan instalasi all-in-one
sudo bash ./wazuh-install.sh -a

# Simpan credentials yang muncul di akhir instalasi!
# Default URL: https://<WAZUH_IP>:443
```

### Langkah 2: Deploy Wazuh Agent (Windows VM)

```powershell
# Download agent installer dari Wazuh Manager
# Ganti WAZUH_MANAGER_IP dengan IP Wazuh kamu
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.7.0-1.msi" -OutFile "wazuh-agent.msi"

# Install agent
.\wazuh-agent.msi WAZUH_MANAGER="192.168.100.10" WAZUH_REGISTRATION_SERVER="192.168.100.10"

# Start service
NET START WazuhSvc
```

### Langkah 3: Setup Atomic Red Team

```powershell
# Install di Windows VM (PowerShell as Admin)
Install-Module -Name invoke-atomicredteam,powershell-yaml -Force

# Import module
Import-Module invoke-atomicredteam

# Test teknik T1110.001 (Brute Force Password Guessing)
Invoke-AtomicTest T1110.001 -ShowDetails
Invoke-AtomicTest T1110.001
```

---

## 🎯 Detection Use Cases

Kumpulan custom detection rule yang sudah dibuat dan diuji di lab ini:

| ID | Use Case | Teknik MITRE | Status |
|----|----------|--------------|--------|
| UC-001 | Brute Force Login Detection | T1110.001 | ✅ Tested |
| UC-002 | Password Spray Detection | T1110.003 | ✅ Tested |
| UC-003 | Account Lockout Spike | T1110 | ✅ Tested |
| UC-004 | Suspicious PowerShell Execution | T1059.001 | ✅ Tested |
| UC-005 | New Admin Account Creation | T1136.001 | 🔧 In Progress |

---

## 📸 Screenshots

> *(Tambahkan screenshot Kibana dashboard, Wazuh alerts, dan hasil simulasi serangan di folder `screenshots/`)*

- `screenshots/wazuh-dashboard.png` — Main Wazuh dashboard
- `screenshots/kibana-auth-logs.png` — Kibana auth log visualization
- `screenshots/brute-force-alert.png` — Alert brute force terdeteksi
- `screenshots/atomic-redteam-run.png` — Atomic Red Team execution

---

## 📚 Referensi

- [Wazuh Documentation](https://documentation.wazuh.com)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [ELK Stack Docs](https://www.elastic.co/guide/index.html)
