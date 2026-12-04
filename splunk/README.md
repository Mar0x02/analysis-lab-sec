# Lab Splunk

## Requirements
- Splunk Enterprise (lisensi dev gratis, gak perlu cluster) — satu instance aja cukup.
- Beberapa GB disk kosong per dataset (dataset BOTS ukurannya multi-GB).

## Dataset
- **botsv1/** — https://github.com/splunk/botsv1 (Boss of the SOC v1)
- **botsv2/** — https://github.com/splunk/botsv2 (Boss of the SOC v2)
- **botsv3/** — https://github.com/splunk/botsv3 (Boss of the SOC v3)
- **attack_data/** — https://github.com/splunk/attack_data (dataset per-teknik yang udah dikurasi, lebih kecil/cepat buat mulai)

Masing-masing punya README sendiri dengan langkah download/import yang pasti begitu
kasusnya udah dipilih.

## Alur kerja
1. Download dataset ke `<nama-lab>/data/` (di-gitignore).
2. Import ke Splunk sebagai index sendiri (jangan ditumpuk ke `main`).
3. Kerjain soal/skenario yang udah dipublish, atau pilih satu teknik MITRE ATT&CK dari
   `attack_data` dan telusuri pakai SPL.
4. Simpan query SPL yang dipakai di `<nama-lab>/queries/`.
5. Tulis temuannya di `writeups/`.
