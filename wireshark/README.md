# Lab Wireshark

## Requirements
- Wireshark (atau `tshark` buat analisis lewat CLI/scripted).

## Dataset
Gak ada satupun repo GitHub yang di-star buat project ini yang isinya PCAP, jadi
PCAP-nya harus diambil dari sumber publik lain, misalnya:
- https://www.malware-traffic-analysis.net/ — PCAP malware/C2 lengkap dengan
  writeup-nya buat dibandingkan
- https://www.netresec.com/?page=PcapFiles — daftar kurasi repo PCAP publik

## Alur kerja
1. Download PCAP kasusnya ke `data/` (di-gitignore).
2. Buka di Wireshark, pakai display filter, follow stream, export object kalau perlu.
3. Simpan display filter / command `tshark` yang bisa dipakai ulang di `filters/`.
4. Tulis temuannya di `writeups/`.
