# botsv1

Sumber: https://github.com/splunk/botsv1

Status: **selesai** — tiga kasus:
- [Rantai infeksi ransomware Cerber (`bob.smith`)](../../writeups/botsv1-cerber-ransomware-bobsmith.md)
- [Web shell & C2 reverse shell lewat Joomla (`we1149srv`)](../../writeups/botsv1-joomla-webshell-c2.md)
- [Vulnerability scan otomatis Acunetix (`40.80.148.42`)](../../writeups/botsv1-acunetix-vulnscan-40-80-148-42.md)

## Lingkungan lab
- Laptop Windows (RAM 8GB) + VirtualBox
- VM Ubuntu Server 24.04 (4GB RAM / 2 vCPU / 25GB disk, network Bridged Adapter)
- Splunk Enterprise 10.6.2.5, jalan sebagai user non-root `splunk`
- Dataset: `botsv1-attack-only.tgz` (135MB, subset pre-indexed — bukan berarti semua
  event-nya serangan, cuma periode datanya yang dipersempit)
- Add-on terpasang: Splunk Add-on for Microsoft Windows, Splunk Add-on for Sysmon

## Jurnal setup

**1. Web UI pertama kali kebuka**
Splunk berhasil diakses dari jaringan (bukan cuma dari host sendiri) berkat network
mode Bridged — alamat VM dapet IP sendiri di jaringan.

![Splunk web login](assets/splunk-web-login.png)

**2. Home dashboard setelah login**
Apps default (Search & Reporting, Audit Trail, Data Management, dst.) sudah
tersedia, tanda instalasi Splunk-nya sehat.

![Splunk home dashboard](assets/splunk-home-dashboard.png)

**3. Install add-on — Splunk Add-on for Sysmon**
Dicari lewat Apps → Find More Apps, pastikan authornya **Splunk LLC** (resmi),
bukan app komunitas.

![Cari add-on Sysmon di Splunkbase](assets/splunkbase-sysmon-addon-search.png)

**4. Sempat salah pencet — app komunitas, bukan add-on resmi Windows**
Hasil pencarian "Windows" awalnya nyangkut ke app pihak ketiga (Sigma2SPL, Windows
Event Code Analysis) yang bukan add-on resmi buat parsing field.

![Hasil pencarian yang salah](assets/splunkbase-windows-addon-search-unofficial.png)

**5. Pencarian kepotong (0 hasil)**
Sempat ngetik "windo" doang (belum "windows" lengkap), jadi hasilnya kosong — bukan
masalah add-on-nya gak ada.

![Pencarian kata kunci belum lengkap](assets/splunkbase-windows-search-empty.png)

**6. Warning IOWait di Health Report**
Setelah restart/install add-on, Splunk sempat nge-flag warning disk I/O (IOWait) —
cuma indikator performa sesaat, bukan kehilangan data.

![Warning IOWait](assets/splunk-health-iowait-warning.png)

**7. Dataset `botsv1` berhasil ter-load**
`index=botsv1 earliest=0` mengembalikan ratusan ribu event dengan 14 sourcetype
(termasuk `fgt_traffic` dari FortiGate) — tanda app pre-indexed-nya kepasang benar.

![Pencarian botsv1 pertama](assets/botsv1-dataset-loaded-search.png)

**8. Field dari add-on udah ke-parse**
Setelah kedua add-on (Windows + Sysmon) terpasang, field seperti `EventCode`,
`Computer`, dan `dvc_nt_host` mulai muncul di panel Interesting Fields — tanda
parsing-nya aktif, siap buat query SPL yang lebih presisi.

![Field ter-parse setelah add-on terpasang](assets/botsv1-search-with-addons-parsed-fields.png)

## Selanjutnya
- `index=botsv1 | stats count by sourcetype | sort -count` buat lihat breakdown
  lengkap dan pilih teknik ATT&CK pertama yang mau ditelusuri.
- Tulis hasilnya di `writeups/` pakai `writeups/TEMPLATE.md`.
