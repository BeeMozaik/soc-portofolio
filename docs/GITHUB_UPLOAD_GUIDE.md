# 📤 Panduan Upload Portfolio ke GitHub

## Langkah 1: Buat Repository di GitHub

1. Buka [github.com](https://github.com) → Login
2. Klik tombol **"New"** atau **"+"** di pojok kanan atas
3. Isi form:
   - **Repository name:** `soc-portfolio` (atau nama lain yang kamu mau)
   - **Description:** `Blue Team / SOC Engineer Portfolio — Home Lab, CTF Write-ups & Automation Scripts`
   - **Visibility:** Public ✅ *(agar bisa dilihat recruiter)*
   - **Add README:** ❌ *(kita sudah punya README sendiri)*
4. Klik **"Create repository"**

---

## Langkah 2: Setup Git di Lokal

```bash
# Install Git (jika belum)
# Windows : https://git-scm.com/download/win
# Linux   : sudo apt install git
# Mac     : brew install git

# Set identitas Git
git config --global user.name "Nama Kamu"
git config --global user.email "email@kamu.com"
```

---

## Langkah 3: Upload Folder Portfolio

```bash
# Masuk ke folder portfolio
cd soc-portfolio

# Inisialisasi Git
git init

# Tambahkan semua file
git add .

# Commit pertama
git commit -m "🛡️ Initial commit: SOC Portfolio - Home Lab, CTF Write-ups, Scripts"

# Hubungkan ke GitHub (ganti USERNAME dengan GitHub username kamu)
git remote add origin https://github.com/USERNAME/soc-portfolio.git

# Push ke GitHub
git branch -M main
git push -u origin main
```

---

## Langkah 4: Buat Portfolio Terlihat Profesional

### A. Pin Repository di Profil GitHub
1. Buka halaman profil GitHub kamu
2. Klik **"Customize your pins"**
3. Pilih repository `soc-portfolio`
4. Klik **Save**

### B. Aktifkan GitHub Pages (opsional — buat website dari README)
1. Buka repository → **Settings** → **Pages**
2. Source: **Deploy from a branch**
3. Branch: **main** → folder: **/ (root)**
4. Klik **Save**
5. Website akan tersedia di: `https://USERNAME.github.io/soc-portfolio`

### C. Tambahkan Topics di Repository
Di halaman repository, klik ikon ⚙️ di sebelah "About":
- Tambahkan topics: `soc`, `blue-team`, `cybersecurity`, `python`, `incident-response`, `threat-hunting`, `siem`, `mitre-attck`

---

## Langkah 5: Update Portfolio Secara Berkala

Setiap kali kamu menambahkan CTF write-up baru atau script baru:

```bash
# Tambahkan file baru
git add ctf-writeups/new-challenge/README.md

# Atau tambahkan semua perubahan
git add .

# Commit dengan pesan yang deskriptif
git commit -m "📝 Add write-up: [Nama Challenge] - [Platform]"
# atau
git commit -m "🤖 Add script: [nama script] - [fungsi singkat]"

# Push ke GitHub
git push
```

---

## Tips Commit Message yang Baik

```
🛡️ Initial commit / setup besar
📝 Add write-up atau dokumentasi
🤖 Add atau update script
🔧 Fix bug atau perbaikan
📸 Add screenshots
⬆️ Update konten yang sudah ada
🗑️ Hapus file yang tidak perlu
```

---

## Hasil Akhir yang Diharapkan

Repository kamu di GitHub akan terlihat seperti ini:

```
github.com/USERNAME/soc-portfolio
│
├── README.md              ← Landing page portfolio (auto-render di GitHub)
├── homelab/
│   └── README.md          ← Dokumentasi lab setup
├── ctf-writeups/
│   ├── example-bruteforce/
│   └── example-phishing/
└── scripts/
    ├── ioc-checker/       ← Script Python siap pakai
    └── log-parser/        ← Script Python siap pakai
```

Recruiter atau hiring manager yang melihat profil GitHub kamu akan langsung bisa:
1. Melihat skill set dari README utama
2. Membaca investigasi write-up yang detail
3. Melihat kualitas kode Python kamu
4. Menilai pemahaman kamu tentang MITRE ATT&CK dan IR process
