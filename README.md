# Security Analysis Lab — Portfolio

Writeup analisis SOC/DFIR hands-on yang dibangun di atas dataset serangan publik. Tiap
lab memilih satu dataset publik, mengerjakannya pakai tool asli (Splunk, Wireshark, …),
dan mendokumentasikan temuannya sebagai writeup ala insiden.

## Lab

| Lab | Tool | Dataset | Status |
|---|---|---|---|
| [splunk/botsv1](splunk/botsv1) | Splunk | Splunk BOTS v1 | selesai — [ransomware Cerber](writeups/botsv1-cerber-ransomware-bobsmith.md), [web shell & C2 Joomla](writeups/botsv1-joomla-webshell-c2.md), [vulnerability scan Acunetix](writeups/botsv1-acunetix-vulnscan-40-80-148-42.md) |
| [splunk/botsv2](splunk/botsv2) | Splunk | Splunk BOTS v2 | belum mulai |
| [splunk/botsv3](splunk/botsv3) | Splunk | Splunk BOTS v3 | belum mulai |
| [splunk/attack_data](splunk/attack_data) | Splunk | splunk/attack_data | belum mulai |
| [wireshark](wireshark) | Wireshark | sampel PCAP publik | belum mulai |
| [windows-event-logs](windows-event-logs) | Windows Event Viewer / Splunk | EVTX-ATTACK-SAMPLES, Security-Datasets | belum mulai |

Writeup disimpan di [writeups/](writeups), satu per kasus yang selesai, ditautkan
balik ke lab-nya.

## Cara kerja satu lab

1. Pilih satu kasus/dataset di dalam folder lab.
2. Download sendiri dataset mentahnya dari sumber aslinya (lihat README lab itu) —
   data mentah gak di-commit ke repo ini.
3. Analisis pakai tool lab-nya.
4. Tulis temuannya pakai [writeups/TEMPLATE.md](writeups/TEMPLATE.md).
5. Commit.
